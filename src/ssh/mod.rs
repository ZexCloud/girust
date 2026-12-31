//! SSH transport for git (`git clone ssh://git@host:port/<namespace>/<repo>.git`).
//!
//! * Public-key authentication only. The login name must be `git`; the key is looked up by its
//!   SHA-256 fingerprint in `ssh_keys`, which gives the user and therefore the principal. From
//!   there the SAME access checks as git over HTTP apply (`check_git_access`).
//! * Only `git-upload-pack` and `git-receive-pack` can be executed. The command line is parsed
//!   strictly and **no shell is ever involved**; the repository is resolved through the database
//!   (namespace name + repository name), never by building a path from client text.
//! * A private repository the caller cannot read looks exactly like a missing one.
//! * The git child runs with the same scrubbed environment, size limit and timeout as HTTP.

mod command;
mod hostkey;
mod limits;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use russh::keys::{HashAlg, PublicKey};
use russh::server::{Auth, Handle, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::server::AppState;
use crate::server::git::auth::{GitAuth, GitAuthError, check_git_access};
use crate::server::git::handlers::{
    STORAGE_LIMIT_MESSAGE, create_repo_record, storage_limit_reached,
};
use crate::server::git::process::{
    calculate_repo_size, git_command, init_bare_repo, is_safe_git_protocol, repo_path,
};
use crate::server::ratelimit::{ClientKey, RateLimiter};
use crate::types::{Principal, SshKey};
use jiff::Timestamp;

pub use command::{ExecCommand, parse_exec_command};
pub use hostkey::load_or_create_host_key;

/// The only login name accepted; identity comes from the key, not the name.
pub const SSH_USER: &str = "git";
/// Concurrent git sessions the whole SSH server will run.
const MAX_CONCURRENT_EXECS: usize = 64;

#[derive(Debug, Clone)]
pub struct SshConfig {
    pub addr: SocketAddr,
    pub host_key_path: PathBuf,
}

/// State shared by every connection.
struct Shared {
    state: Arc<AppState>,
    /// Concurrent git sessions across the whole server.
    execs: Arc<Semaphore>,
    /// New connections per client address (checked before any handshake work is done).
    connections: RateLimiter,
    /// Connections one client address holds open at once.
    open: Arc<limits::ConnectionTracker>,
    /// Rejected authentications per client address.
    auth_failures: RateLimiter,
    /// How long a connection may stay unauthenticated.
    auth_timeout: Duration,
}

/// Runs the SSH server until the process ends or the listener fails.
///
/// Accepts connections itself (instead of using russh's accept loop) so that per-address limits
/// are applied BEFORE the expensive key exchange: a client over its connection rate or its
/// concurrent-connection cap is simply disconnected.
pub async fn serve(state: Arc<AppState>, cfg: SshConfig) -> anyhow::Result<()> {
    let host_key = load_or_create_host_key(&cfg.host_key_path)?;
    tracing::info!(
        "SSH host key fingerprint: {}",
        host_key.public_key().fingerprint(HashAlg::Sha256)
    );

    let config = Arc::new(russh::server::Config {
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        keys: vec![host_key],
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::from_secs(0)),
        max_auth_attempts: 6,
        inactivity_timeout: Some(Duration::from_secs(600)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    });

    let listener = TcpListener::bind(cfg.addr).await?;
    tracing::info!("SSH listening on {}", listener.local_addr()?);

    let l = &state.limits;
    let shared = Arc::new(Shared {
        execs: Arc::new(Semaphore::new(MAX_CONCURRENT_EXECS)),
        connections: RateLimiter::new(l.ssh_connections_per_minute, Duration::from_secs(60)),
        open: limits::ConnectionTracker::new(l.ssh_max_connections_per_client),
        auth_failures: RateLimiter::new(
            l.ssh_auth_failures_per_window,
            Duration::from_secs(l.login_failure_window_minutes * 60),
        ),
        auth_timeout: Duration::from_secs(l.ssh_auth_timeout_secs),
        state,
    });

    // forget idle clients so the limiter tables stay small
    {
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(300));
            loop {
                tick.tick().await;
                let now = std::time::Instant::now();
                shared.connections.purge(now);
                shared.auth_failures.purge(now);
            }
        });
    }

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                // e.g. out of file descriptors: back off instead of spinning or giving up
                tracing::warn!("SSH accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let client = ClientKey::from_ip(peer.ip());

        if shared
            .connections
            .check_and_record(client, std::time::Instant::now())
            .is_err()
        {
            tracing::debug!("SSH connection from {peer} refused: connection rate limit");
            continue; // dropping the stream closes it
        }
        let Some(slot) = shared.open.try_acquire(client) else {
            tracing::debug!("SSH connection from {peer} refused: too many open connections");
            continue;
        };

        tokio::spawn(handle_connection(
            Arc::clone(&config),
            Arc::clone(&shared),
            stream,
            peer,
            client,
            slot,
        ));
    }
}

async fn handle_connection(
    config: Arc<russh::server::Config>,
    shared: Arc<Shared>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    client: ClientKey,
    _slot: limits::ConnectionGuard,
) {
    // A second handle on the same socket, used to cut the connection off at the auth deadline.
    // (Dropping russh's session does not stop it, and a polite SSH disconnect is not delivered
    // while the key exchange is still pending, so the only dependable way is to shut the socket.)
    let (stream, killer) = match stream.into_std().and_then(|std| {
        let killer = std.try_clone()?;
        Ok((tokio::net::TcpStream::from_std(std)?, killer))
    }) {
        Ok(pair) => pair,
        Err(e) => {
            tracing::debug!("could not prepare SSH connection from {peer}: {e}");
            return;
        }
    };

    let authenticated = Arc::new(AtomicBool::new(false));
    let handler = Connection {
        state: Arc::clone(&shared.state),
        execs: Arc::clone(&shared.execs),
        peer: Some(peer),
        client,
        shared: Arc::clone(&shared),
        authenticated: Arc::clone(&authenticated),
        identity: None,
        channels: HashMap::new(),
    };

    // One deadline covers the whole pre-authentication phase. `run_stream` itself waits for the
    // client's version banner, so a client that connects and says nothing must be timed out there
    // too, not just after the handshake.
    let deadline = tokio::time::Instant::now() + shared.auth_timeout;
    let session =
        match tokio::time::timeout_at(deadline, russh::server::run_stream(config, stream, handler))
            .await
        {
            Ok(Ok(session)) => session,
            Ok(Err(e)) => {
                tracing::debug!("SSH handshake with {peer} failed: {e}");
                return;
            }
            Err(_) => {
                tracing::debug!("SSH handshake with {peer} timed out");
                return; // dropping the stream closes the connection
            }
        };
    tokio::pin!(session);

    // after the banner exchange: key exchange and authentication must finish by the same deadline
    tokio::select! {
        result = &mut session => {
            if let Err(e) = result {
                tracing::debug!("SSH session with {peer} ended with error: {e}");
            }
            return;
        }
        () = tokio::time::sleep_until(deadline) => {}
    }
    if !authenticated.load(Ordering::SeqCst) {
        tracing::debug!("closing unauthenticated SSH connection from {peer}");
        let _ = killer.shutdown(std::net::Shutdown::Both);
    }
    if let Err(e) = (&mut session).await {
        tracing::debug!("SSH session with {peer} ended with error: {e}");
    }
}

#[derive(Clone)]
struct Identity {
    principal: Principal,
    username: String,
    /// The key that authenticated; a deploy key narrows what this session may touch.
    key: SshKey,
}

#[derive(Default)]
struct ChannelState {
    git_protocol: Option<String>,
    stdin: Option<mpsc::Sender<Vec<u8>>>,
    started: bool,
}

struct Connection {
    state: Arc<AppState>,
    execs: Arc<Semaphore>,
    peer: Option<SocketAddr>,
    /// The client address the limits apply to.
    client: ClientKey,
    /// Shared state; holds the per-address limiters.
    shared: Arc<Shared>,
    /// Set once the client has authenticated (read by the connection's auth timeout).
    authenticated: Arc<AtomicBool>,
    identity: Option<Identity>,
    channels: HashMap<ChannelId, ChannelState>,
}

/// Maps an offered key to an active account, or `None`.
async fn identify(
    state: &Arc<AppState>,
    user: &str,
    key: &PublicKey,
) -> Option<(Identity, String)> {
    if user != SSH_USER {
        return None;
    }
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    let record = state
        .store
        .get_ssh_key_by_fingerprint(&fingerprint)
        .await
        .ok()??;
    if record.is_expired_at(Timestamp::now()) {
        return None;
    }
    let account = state.store.get_user(&record.user_id).await.ok()??;
    if !account.is_active {
        return None;
    }
    let principal = state
        .store
        .get_principal(&account.principal_id)
        .await
        .ok()??;
    Some((
        Identity {
            principal,
            username: account.username,
            key: record.clone(),
        },
        record.id,
    ))
}

impl Connection {
    fn over_failure_limit(&self) -> bool {
        self.shared
            .auth_failures
            .check(self.client, std::time::Instant::now())
            .is_err()
    }

    fn record_auth_failure(&self) {
        self.shared
            .auth_failures
            .record(self.client, std::time::Instant::now());
    }
}

impl russh::server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // A client that keeps failing is refused without any lookup (no probing which public
        // keys are registered here, and no database work on its behalf).
        if self.over_failure_limit() {
            return Ok(Auth::reject());
        }
        // Only let known keys proceed to the (expensive) signature step.
        if identify(&self.state, user, offer.public_key)
            .await
            .is_some()
        {
            Ok(Auth::Accept)
        } else {
            self.record_auth_failure();
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.over_failure_limit() {
            return Ok(Auth::reject());
        }
        match identify(&self.state, user, key.public_key).await {
            Some((identity, key_id)) => {
                if let Err(e) = self.state.store.update_ssh_key_last_used(&key_id).await {
                    tracing::warn!("failed to record SSH key use: {e}");
                }
                tracing::info!("ssh login: {} from {:?}", identity.username, self.peer);
                self.identity = Some(identity);
                self.authenticated.store(true, Ordering::SeqCst);
                Ok(Auth::Accept)
            }
            None => {
                self.record_auth_failure();
                Ok(Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // one session channel at a time per connection is plenty for git
        if !self.channels.is_empty() {
            return Ok(()); // dropping the handle rejects the channel
        }
        self.channels.insert(channel.id(), ChannelState::default());
        reply.accept().await;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // git sends GIT_PROTOCOL=version=2; every other variable is ignored
        if variable_name == "GIT_PROTOCOL"
            && is_safe_git_protocol(variable_value)
            && let Some(ch) = self.channels.get_mut(&channel)
        {
            ch.git_protocol = Some(variable_value.to_string());
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // `ssh git@host` with no command: greet and hang up (no shell access, ever)
        let name = self
            .identity
            .as_ref()
            .map_or("there", |i| i.username.as_str());
        session.channel_success(channel)?;
        session.data(
            channel,
            format!("Hi {name}! You've successfully authenticated, but girust does not provide shell access.\r\n")
                .into_bytes(),
        )?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(identity) = self.identity.clone() else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        let Some(ch) = self.channels.get_mut(&channel) else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        if ch.started {
            session.channel_failure(channel)?;
            return Ok(());
        }
        ch.started = true;
        let command = String::from_utf8_lossy(data).into_owned();
        let git_protocol = ch.git_protocol.clone();

        let (tx, rx) = mpsc::channel::<Vec<u8>>(8);
        ch.stdin = Some(tx);

        session.channel_success(channel)?;
        let handle = session.handle();

        let permit = Arc::clone(&self.execs).try_acquire_owned().ok();
        let state = Arc::clone(&self.state);
        tokio::spawn(async move {
            let outcome = match permit {
                Some(permit) => {
                    run_exec(
                        &state,
                        &identity,
                        &handle,
                        channel,
                        &command,
                        git_protocol,
                        rx,
                        permit,
                    )
                    .await
                }
                None => Err("The server is busy, try again shortly.".to_string()),
            };
            let code = match outcome {
                Ok(code) => code,
                Err(message) => {
                    let _ = handle
                        .extended_data(channel, 1, format!("girust: {message}\n").into_bytes())
                        .await;
                    1
                }
            };
            let _ = handle.exit_status_request(channel, code).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(tx) = self.channels.get(&channel).and_then(|c| c.stdin.as_ref()) {
            // a closed receiver just means git already exited
            let _ = tx.send(data.to_vec()).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(ch) = self.channels.get_mut(&channel) {
            ch.stdin = None; // closes git's stdin once the buffered data is written
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }
}

/// Validates the command, authorizes it, runs git, and returns its exit code.
/// `Err(message)` is shown to the client on stderr.
#[allow(clippy::too_many_arguments)]
async fn run_exec(
    state: &Arc<AppState>,
    identity: &Identity,
    handle: &Handle,
    channel: ChannelId,
    command: &str,
    git_protocol: Option<String>,
    mut stdin_rx: mpsc::Receiver<Vec<u8>>,
    _permit: OwnedSemaphorePermit,
) -> Result<u32, String> {
    let cmd = parse_exec_command(command)?;
    let service = cmd.service;
    let is_write = service.is_write();

    let internal = |what: &str, e: &dyn std::fmt::Display| {
        tracing::error!("ssh {what}: {e}");
        "Internal server error.".to_string()
    };

    let namespace = state
        .store
        .get_namespace_by_name(&cmd.namespace)
        .await
        .map_err(|e| internal("namespace lookup", &e))?
        .ok_or_else(|| "Repository not found.".to_string())?;
    let repo = state
        .store
        .get_repo(&namespace.id, &cmd.repo)
        .await
        .map_err(|e| internal("repo lookup", &e))?;

    let auth = GitAuth {
        principal: Some(identity.principal.clone()),
        token: None,
        ssh_key: Some(identity.key.clone()),
    };
    check_git_access(state, &auth, &namespace, repo.as_ref(), is_write)
        .await
        .map_err(|e| match e {
            GitAuthError::PermissionDenied => "Permission denied.".to_string(),
            GitAuthError::RepoNotFound | GitAuthError::NamespaceNotFound => {
                "Repository not found.".to_string()
            }
            other => internal("access check", &format!("{other:?}")),
        })?;

    // pushes to a namespace with a storage limit take turns; held until the size is recorded
    let _push_guard = if is_write {
        Some(
            state
                .storage
                .lock_push(&namespace.id, namespace.storage_limit_bytes.is_some())
                .await,
        )
    } else {
        None
    };
    if is_write && storage_limit_reached(state, &namespace).await {
        return Err(format!("{STORAGE_LIMIT_MESSAGE}."));
    }

    // push-to-create: a write to a missing repo in a namespace the user may write to
    let repo = match repo {
        Some(r) => r,
        None if is_write => create_repo_record(state, &namespace.id, &cmd.repo)
            .await
            .map_err(|e| match e {
                crate::error::Error::LimitExceeded(msg) => {
                    format!("Repository limit reached: {msg}.")
                }
                other => internal("repo creation", &other),
            })?,
        None => return Err("Repository not found.".to_string()),
    };

    let path = repo_path(&state.data_dir, &namespace.id, &cmd.repo);
    if !path.exists() {
        if !is_write {
            return Err("Repository not found.".to_string());
        }
        init_bare_repo(&path)
            .await
            .map_err(|e| internal("repo init", &e))?;
    }

    if is_write {
        state.guards.disk_ok().map_err(|e| e.message)?;
    }
    // one of the places for git transfers, held until this exchange ends
    let _slot = state.guards.git_slot().await.map_err(|e| e.message)?;

    // webhooks that want push events: the refs as they are before the push
    let hook_before = if is_write {
        crate::server::webhooks::push_snapshot(state, &repo.id, &path).await
    } else {
        None
    };

    let policy = if is_write {
        crate::server::protection::push_policy(state, Some(&identity.principal), &repo)
            .await
            .map_err(|e| e.message)?
    } else {
        None
    };

    let limits = state.git_limits;
    let mut child = {
        let mut c = git_command(service, git_protocol.as_deref());
        if let Some(p) = &policy {
            p.apply(&mut c);
        }
        c.arg(&path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        c.spawn().map_err(|e| internal("spawn git", &e))?
    };
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");

    let too_large = Arc::new(AtomicBool::new(false));

    // client -> git
    let feeder = {
        let too_large = Arc::clone(&too_large);
        let max = limits.max_body_bytes;
        tokio::spawn(async move {
            let mut total: u64 = 0;
            while let Some(chunk) = stdin_rx.recv().await {
                total += chunk.len() as u64;
                if max != 0 && total > max {
                    too_large.store(true, Ordering::SeqCst);
                    break; // dropping stdin truncates the stream; git fails on its own
                }
                if stdin.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = stdin.shutdown().await;
        })
    };

    // git -> client
    let out_handle = handle.clone();
    let out = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match stdout.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if out_handle.data(channel, buf[..n].to_vec()).await.is_err() {
                        return false; // client went away
                    }
                }
            }
        }
        true
    };
    let err_handle = handle.clone();
    let err = async move {
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = err_handle
                        .extended_data(channel, 1, buf[..n].to_vec())
                        .await;
                }
            }
        }
    };

    let exchange = async {
        let (client_alive, ()) = tokio::join!(out, err);
        let status = child.wait().await;
        (client_alive, status)
    };
    let result = tokio::time::timeout(limits.timeout, exchange).await;
    feeder.abort();

    let (client_alive, status) = match result {
        Ok(r) => r,
        Err(_) => return Err("The operation timed out.".to_string()),
    };
    if too_large.load(Ordering::SeqCst) {
        return Err("The push is larger than this server accepts.".to_string());
    }
    let code = match status {
        Ok(s) => s.code().unwrap_or(1) as u32,
        Err(e) => return Err(internal("wait for git", &e)),
    };

    if is_write && code == 0 && client_alive {
        if let Err(e) = state.store.update_repo_last_push(&repo.id).await {
            tracing::warn!("failed to update last_push_at: {e}");
        }
        if let Ok(size) = calculate_repo_size(&path).await
            && let Err(e) = state.store.update_repo_size(&repo.id, size).await
        {
            tracing::warn!("failed to update repo size: {e}");
        }
        if let Some(before) = hook_before {
            let pusher =
                crate::server::webhooks::pusher_name(state, Some(&identity.principal.id)).await;
            crate::server::webhooks::push_fire(state, &repo, &path, before, pusher).await;
        }
    }
    Ok(code)
}
