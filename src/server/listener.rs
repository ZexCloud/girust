//! The server's own accept loop, for plain HTTP and for HTTPS.
//!
//! Why not `axum::serve`: a server on the open internet needs a few protections it does not give.
//! Here every connection gets
//! * a **header read timeout** (a client that dribbles a request header, or sits silent on an idle
//!   keep-alive connection, is cut off; bodies are not timed, so a long git push is fine),
//! * for HTTPS a **handshake timeout** (the same value),
//! * a place under a **global connection cap** (when it is full the server stops accepting until
//!   a slot frees up, instead of running out of memory or file handles),
//! * HTTP/1.1 and HTTP/2 (ALPN on TLS), and
//! * a graceful stop: on shutdown it stops accepting and lets requests in flight finish.
//!
//! TLS certificates are read from PEM files and **reloaded when the files change** (or on SIGHUP),
//! so a renewal by certbot or acme.sh needs no restart. A replacement that does not load keeps the
//! old certificate and logs why.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use axum::{Router, extract::connect_info::ConnectInfo};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode, header};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{info, warn};

/// Limits for one listener.
#[derive(Clone, Copy, Debug)]
pub struct ListenerLimits {
    /// Longest wait for a request header (and for a TLS handshake).
    pub header_read_timeout: Duration,
    /// Most connections open at once.
    pub max_connections: usize,
}

/// Where the certificate and key live.
#[derive(Clone, Debug)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// The current TLS configuration, swapped when the files change.
pub struct TlsState {
    files: TlsFiles,
    config: RwLock<Arc<rustls::ServerConfig>>,
}

fn load_config(files: &TlsFiles) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs = CertificateDer::pem_file_iter(&files.cert)
        .with_context(|| format!("cannot read the certificate {}", files.cert.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("{} is not a PEM certificate chain", files.cert.display()))?;
    anyhow::ensure!(
        !certs.is_empty(),
        "{} contains no certificate",
        files.cert.display()
    );
    let key = PrivateKeyDer::from_pem_file(&files.key)
        .with_context(|| format!("cannot read the private key {}", files.key.display()))?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("TLS protocol versions")?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .context("the certificate and the private key do not belong together")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn stamp(p: &Path) -> Option<(SystemTime, u64)> {
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len()))
}

impl TlsState {
    /// Loads the files now; an error here stops the server from starting.
    pub fn load(files: TlsFiles) -> anyhow::Result<Arc<Self>> {
        let config = load_config(&files)?;
        Ok(Arc::new(Self {
            files,
            config: RwLock::new(config),
        }))
    }

    fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::clone(
            &self.config.read().unwrap_or_else(|e| e.into_inner()),
        ))
    }

    /// Reloads from disk. On failure the old certificate stays in use.
    pub fn reload(&self) -> anyhow::Result<()> {
        let fresh = load_config(&self.files)?;
        *self.config.write().unwrap_or_else(|e| e.into_inner()) = fresh;
        Ok(())
    }

    /// Checks the files every `every`, and reloads on SIGHUP, until `stop` is set.
    pub async fn watch(self: Arc<Self>, every: Duration, mut stop: watch::Receiver<bool>) {
        let mut last = (stamp(&self.files.cert), stamp(&self.files.key));
        #[cfg(unix)]
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        loop {
            #[cfg(unix)]
            let hangup = async {
                match hup.as_mut() {
                    Some(h) => {
                        h.recv().await;
                    }
                    None => std::future::pending().await,
                }
            };
            #[cfg(not(unix))]
            let hangup = std::future::pending::<()>();
            let forced = tokio::select! {
                () = tokio::time::sleep(every) => false,
                () = hangup => true,
                _ = stop.wait_for(|s| *s) => return,
            };
            let now = (stamp(&self.files.cert), stamp(&self.files.key));
            if !forced && now == last {
                continue;
            }
            last = now;
            match self.reload() {
                Ok(()) => info!("TLS certificate reloaded"),
                Err(e) => warn!("TLS certificate NOT reloaded, still serving the old one: {e:#}"),
            }
        }
    }
}

/// Runs one connection to completion over any byte stream.
async fn run_connection<I>(
    io: I,
    app: Router,
    peer: SocketAddr,
    limits: ListenerLimits,
    watcher: hyper_util::server::graceful::Watcher,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // the peer address is what per-client rate limits are keyed on
    let service = TowerToHyperService::new(app.map_request(move |mut req: Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        req
    }));
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout);
    builder
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    let conn = builder.serve_connection_with_upgrades(TokioIo::new(io), service);
    if let Err(e) = watcher.watch(conn.into_owned()).await {
        tracing::debug!("connection from {peer} ended: {e}");
    }
}

/// Accepts connections until `stop` is set, then waits for requests in flight.
pub async fn serve(
    listener: TcpListener,
    app: Router,
    tls: Option<Arc<TlsState>>,
    limits: ListenerLimits,
    mut stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    let graceful = GracefulShutdown::new();
    loop {
        // wait for a free slot first: when the cap is reached the kernel queues new connections
        let permit = tokio::select! {
            p = Arc::clone(&slots).acquire_owned() => p?,
            _ = stop.wait_for(|s| *s) => break,
        };
        let (stream, peer): (TcpStream, SocketAddr) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    // out of file handles and the like: back off instead of spinning
                    warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.wait_for(|s| *s) => break,
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        let watcher = graceful.watcher();
        let acceptor = tls.as_ref().map(|t| t.acceptor());
        tokio::spawn(async move {
            let _slot = permit;
            match acceptor {
                None => run_connection(stream, app, peer, limits, watcher).await,
                Some(acceptor) => {
                    match tokio::time::timeout(limits.header_read_timeout, acceptor.accept(stream))
                        .await
                    {
                        Ok(Ok(tls_stream)) => {
                            run_connection(tls_stream, app, peer, limits, watcher).await;
                        }
                        Ok(Err(e)) => tracing::debug!("TLS handshake with {peer} failed: {e}"),
                        Err(_) => tracing::debug!("TLS handshake with {peer} timed out"),
                    }
                }
            }
        });
    }
    graceful.shutdown().await;
    Ok(())
}

/// Plain-HTTP listener that sends every request to the same path on `target` (the configured
/// public address). The destination comes from the configuration, never from the request's `Host`
/// header, so it cannot be made to point somewhere else.
pub async fn serve_redirect(
    listener: TcpListener,
    target: String,
    limits: ListenerLimits,
    mut stop: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let target = Arc::new(target.trim_end_matches('/').to_string());
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    loop {
        let permit = tokio::select! {
            p = Arc::clone(&slots).acquire_owned() => p?,
            _ = stop.wait_for(|s| *s) => return Ok(()),
        };
        let (stream, _peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    warn!("redirect accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.wait_for(|s| *s) => return Ok(()),
        };
        let target = Arc::clone(&target);
        tokio::spawn(async move {
            let _slot = permit;
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let target = Arc::clone(&target);
                async move {
                    let pq = req
                        .uri()
                        .path_and_query()
                        .map_or("/", hyper::http::uri::PathAndQuery::as_str);
                    // 308 keeps the method (a POST stays a POST)
                    let resp = Response::builder()
                        .status(StatusCode::PERMANENT_REDIRECT)
                        .header(header::LOCATION, format!("{target}{pq}"))
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(String::new())
                        .unwrap_or_default();
                    Ok::<_, std::convert::Infallible>(resp)
                }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_read_timeout);
            let _ = builder
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}
