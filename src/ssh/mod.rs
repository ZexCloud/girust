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

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use russh::keys::{HashAlg, PublicKey};
use russh::server::{Auth, Handle, Msg, PublicKeyOffer, Server as _, Session, VerifiedPublicKey};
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
use crate::types::{Principal, SshKey};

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

#[derive(Clone)]
struct SshServer {
    state: Arc<AppState>,
    execs: Arc<Semaphore>,
}

/// Runs the SSH server until the process ends or the listener fails.
pub async fn serve(state: Arc<AppState>, cfg: SshConfig) -> anyhow::Result<()> {
    let host_key = load_or_create_host_key(&cfg.host_key_path)?;
    tracing::info!(
        "SSH host key fingerprint: {}",
        host_key.public_key().fingerprint(HashAlg::Sha256)
    );

    let config = russh::server::Config {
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
    };

    let listener = TcpListener::bind(cfg.addr).await?;
    tracing::info!("SSH listening on {}", listener.local_addr()?);
    let mut server = SshServer {
        state,
        execs: Arc::new(Semaphore::new(MAX_CONCURRENT_EXECS)),
    };
    server.run_on_socket(Arc::new(config), &listener).await?;
    Ok(())
}

impl russh::server::Server for SshServer {
    type Handler = Connection;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Connection {
        Connection {
            state: Arc::clone(&self.state),
            execs: Arc::clone(&self.execs),
            peer,
            identity: None,
            channels: HashMap::new(),
        }
    }

    fn handle_session_error(&mut self, error: russh::Error) {
        tracing::debug!("ssh session ended with error: {error}");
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
    if record
        .expires_at
        .is_some_and(|expiry| expiry < chrono::Utc::now())
    {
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

impl russh::server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // Only let known keys proceed to the (expensive) signature step.
        if identify(&self.state, user, offer.public_key)
            .await
            .is_some()
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        match identify(&self.state, user, key.public_key).await {
            Some((identity, key_id)) => {
                if let Err(e) = self.state.store.update_ssh_key_last_used(&key_id).await {
                    tracing::warn!("failed to record SSH key use: {e}");
                }
                tracing::info!("ssh login: {} from {:?}", identity.username, self.peer);
                self.identity = Some(identity);
                Ok(Auth::Accept)
            }
            None => Ok(Auth::reject()),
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
        if variable_name == "GIT_PROTOCOL" && is_safe_git_protocol(variable_value) {
            if let Some(ch) = self.channels.get_mut(&channel) {
                ch.git_protocol = Some(variable_value.to_string());
            }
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

    let limits = state.git_limits;
    let mut child = {
        let mut c = git_command(service, git_protocol.as_deref());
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
        if let Ok(size) = calculate_repo_size(&path).await {
            if let Err(e) = state.store.update_repo_size(&repo.id, size).await {
                tracing::warn!("failed to update repo size: {e}");
            }
        }
    }
    Ok(code)
}
