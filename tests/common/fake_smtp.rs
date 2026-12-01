//! A small SMTP server for tests: speaks enough of the protocol (EHLO, STARTTLS, AUTH PLAIN and
//! LOGIN, MAIL, RCPT, DATA, QUIT) for a real client to deliver through it, records what it was
//! given, and can run in the modes the client has to be tested against.
use std::sync::{Arc, Mutex};

use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// No TLS at all.
    Plain,
    /// Offers STARTTLS (and, when credentials are set, refuses AUTH and mail before it).
    StartTls,
    /// TLS from the first byte.
    ImplicitTls,
    /// A server that does not offer STARTTLS but would happily take credentials in the clear.
    NoStartTlsOffered,
}

#[derive(Debug, Clone)]
pub struct Received {
    pub from: String,
    pub to: Vec<String>,
    pub data: String,
    pub auth_user: Option<String>,
    pub over_tls: bool,
}

#[derive(Default)]
struct Shared {
    messages: Mutex<Vec<Received>>,
    /// Command verbs seen before any TLS was in place.
    clear_commands: Mutex<Vec<String>>,
}

pub struct FakeSmtp {
    pub port: u16,
    /// The server certificate (PEM), for clients that must trust it.
    pub cert_pem: String,
    shared: Arc<Shared>,
}

impl FakeSmtp {
    pub async fn start(mode: Mode, credentials: Option<(&str, &str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = key.cert.pem();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![key.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::try_from(key.signing_key.serialize_der())
                    .unwrap(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls_config));
        let shared = Arc::new(Shared::default());
        let creds = credentials.map(|(u, p)| (u.to_string(), p.to_string()));

        let sh = shared.clone();
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let (sh, acceptor, creds) = (sh.clone(), acceptor.clone(), creds.clone());
                tokio::spawn(async move {
                    let _ = connection(sock, mode, creds, acceptor, sh).await;
                });
            }
        });
        Self {
            port,
            cert_pem,
            shared,
        }
    }

    pub fn messages(&self) -> Vec<Received> {
        self.shared.messages.lock().unwrap().clone()
    }

    /// Waits until `n` messages have arrived.
    pub async fn wait_for(&self, n: usize) -> Vec<Received> {
        for _ in 0..200 {
            let m = self.messages();
            if m.len() >= n {
                return m;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("expected {n} message(s), got {}", self.messages().len());
    }

    /// The command verbs the server saw while the connection was not yet encrypted.
    pub fn clear_commands(&self) -> Vec<String> {
        self.shared.clear_commands.lock().unwrap().clone()
    }
}

async fn connection(
    sock: TcpStream,
    mode: Mode,
    creds: Option<(String, String)>,
    acceptor: TlsAcceptor,
    sh: Arc<Shared>,
) -> std::io::Result<()> {
    if mode == Mode::ImplicitTls {
        let mut tls = acceptor.accept(sock).await?;
        tls.write_all(b"220 localhost fake smtp\r\n").await?;
        serve(tls, mode, &creds, true, &sh).await?;
        return Ok(());
    }
    let mut sock = sock;
    sock.write_all(b"220 localhost fake smtp\r\n").await?;
    if let Some(sock) = serve(sock, mode, &creds, false, &sh).await? {
        // STARTTLS was accepted: upgrade and carry on (no new greeting)
        let tls = acceptor.accept(sock).await?;
        serve(tls, mode, &creds, true, &sh).await?;
    }
    Ok(())
}

/// Runs the command loop. Returns the stream back if the client asked for STARTTLS.
async fn serve<S>(
    stream: S,
    mode: Mode,
    creds: &Option<(String, String)>,
    tls: bool,
    sh: &Arc<Shared>,
) -> std::io::Result<Option<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut rd = BufReader::new(stream);
    let mut authed: Option<String> = None;
    let (mut from, mut to) = (String::new(), Vec::<String>::new());
    let mut line = String::new();
    loop {
        line.clear();
        if rd.read_line(&mut line).await? == 0 {
            return Ok(None);
        }
        let l = line.trim_end().to_string();
        let verb = l
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        if !tls {
            sh.clear_commands.lock().unwrap().push(verb.clone());
        }
        let must_starttls = mode == Mode::StartTls && !tls;
        match verb.as_str() {
            "EHLO" | "HELO" => {
                let mut r = String::from("250-localhost\r\n");
                if mode == Mode::StartTls && !tls {
                    r.push_str("250-STARTTLS\r\n");
                }
                if creds.is_some() && !must_starttls {
                    r.push_str("250-AUTH PLAIN LOGIN\r\n");
                }
                r.push_str("250 8BITMIME\r\n");
                rd.get_mut().write_all(r.as_bytes()).await?;
            }
            "STARTTLS" if mode == Mode::StartTls && !tls => {
                rd.get_mut()
                    .write_all(b"220 ready to start TLS\r\n")
                    .await?;
                return Ok(Some(rd.into_inner()));
            }
            "AUTH" => {
                let Some((user, pass)) = creds else {
                    rd.get_mut().write_all(b"504 no auth here\r\n").await?;
                    continue;
                };
                if must_starttls {
                    rd.get_mut()
                        .write_all(b"530 5.7.0 Must issue a STARTTLS command first\r\n")
                        .await?;
                    continue;
                }
                let mut parts = l.split_whitespace().skip(1);
                let mech = parts.next().unwrap_or("").to_ascii_uppercase();
                let b64 = base64::engine::general_purpose::STANDARD;
                let given: Option<(String, String)> = match mech.as_str() {
                    "PLAIN" => {
                        let blob = match parts.next() {
                            Some(b) => b.to_string(),
                            None => {
                                rd.get_mut().write_all(b"334 \r\n").await?;
                                let mut r = String::new();
                                rd.read_line(&mut r).await?;
                                r.trim().to_string()
                            }
                        };
                        b64.decode(blob).ok().and_then(|raw| {
                            let mut f = raw.split(|b| *b == 0);
                            f.next()?;
                            Some((
                                String::from_utf8_lossy(f.next()?).into_owned(),
                                String::from_utf8_lossy(f.next()?).into_owned(),
                            ))
                        })
                    }
                    "LOGIN" => {
                        rd.get_mut()
                            .write_all(format!("334 {}\r\n", b64.encode("Username:")).as_bytes())
                            .await?;
                        let mut u = String::new();
                        rd.read_line(&mut u).await?;
                        rd.get_mut()
                            .write_all(format!("334 {}\r\n", b64.encode("Password:")).as_bytes())
                            .await?;
                        let mut p = String::new();
                        rd.read_line(&mut p).await?;
                        let dec = |s: &str| {
                            b64.decode(s.trim())
                                .ok()
                                .map(|v| String::from_utf8_lossy(&v).into_owned())
                        };
                        dec(&u).zip(dec(&p))
                    }
                    _ => None,
                };
                if given.as_ref() == Some(&(user.clone(), pass.clone())) {
                    authed = Some(user.clone());
                    rd.get_mut()
                        .write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await?;
                } else {
                    rd.get_mut()
                        .write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                        .await?;
                }
            }
            "MAIL" | "RCPT" | "DATA" if creds.is_some() && authed.is_none() => {
                let r: &[u8] = if must_starttls {
                    b"530 5.7.0 Must issue a STARTTLS command first\r\n"
                } else {
                    b"530 5.7.0 Authentication required\r\n"
                };
                rd.get_mut().write_all(r).await?;
            }
            "MAIL" => {
                from = angle(&l);
                to.clear();
                rd.get_mut().write_all(b"250 ok\r\n").await?;
            }
            "RCPT" => {
                to.push(angle(&l));
                rd.get_mut().write_all(b"250 ok\r\n").await?;
            }
            "DATA" => {
                rd.get_mut()
                    .write_all(b"354 end with <CRLF>.<CRLF>\r\n")
                    .await?;
                let mut data = String::new();
                loop {
                    let mut d = String::new();
                    if rd.read_line(&mut d).await? == 0 {
                        return Ok(None);
                    }
                    if d == ".\r\n" {
                        break;
                    }
                    data.push_str(
                        d.strip_prefix('.')
                            .filter(|_| d.starts_with(".."))
                            .unwrap_or(&d),
                    );
                }
                sh.messages.lock().unwrap().push(Received {
                    from: from.clone(),
                    to: to.clone(),
                    data,
                    auth_user: authed.clone(),
                    over_tls: tls,
                });
                rd.get_mut().write_all(b"250 2.0.0 queued\r\n").await?;
            }
            "RSET" | "NOOP" => rd.get_mut().write_all(b"250 ok\r\n").await?,
            "QUIT" => {
                rd.get_mut().write_all(b"221 bye\r\n").await?;
                return Ok(None);
            }
            _ => rd.get_mut().write_all(b"502 not implemented\r\n").await?,
        }
    }
}

fn angle(l: &str) -> String {
    l.split('<')
        .nth(1)
        .and_then(|s| s.split('>').next())
        .unwrap_or("")
        .to_string()
}
