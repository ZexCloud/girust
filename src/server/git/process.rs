use std::future::Future;
use std::path::Path;
use std::process::Output;
use std::time::Duration;

use async_compression::tokio::bufread::GzipDecoder;
use axum::body::Body;
use futures_util::TryStreamExt;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::error::{Error, Result};

/// Timeout for the small, non-streaming git invocations (ref advertisement).
const GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(300);

/// Limits applied to streamed git requests (push / fetch).
#[derive(Debug, Clone, Copy)]
pub struct GitLimits {
    /// Maximum request body size in bytes (after gzip decoding). 0 = unlimited.
    pub max_body_bytes: u64,
    /// Wall-clock limit for one streamed git request.
    pub timeout: Duration,
}

impl Default for GitLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 1024 * 1024 * 1024,
            timeout: Duration::from_secs(3600),
        }
    }
}

impl GitLimits {
    /// Reads `GIRUST_MAX_PUSH_BYTES` and `GIRUST_GIT_TIMEOUT_SECS`, falling back to defaults.
    #[must_use]
    pub fn from_env() -> Self {
        let mut limits = Self::default();
        if let Some(v) = std::env::var("GIRUST_MAX_PUSH_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            limits.max_body_bytes = v;
        }
        if let Some(v) = std::env::var("GIRUST_GIT_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            limits.timeout = Duration::from_secs(v);
        }
        limits
    }
}

/// Builds a `git <service>` command with a scrubbed environment.
///
/// The child never inherits the server's environment (which may hold secrets); only a
/// fixed allowlist is passed, system/global git config is ignored, and the child is
/// killed if its future is dropped (timeout, client disconnect).
pub(crate) fn git_command(service: GitService, git_protocol: Option<&str>) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg(service.subcommand());
    cmd.env_clear();
    cmd.env(
        "PATH",
        std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()),
    );
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("LC_ALL", "C");
    if let Some(p) = git_protocol.filter(|p| is_safe_git_protocol(p)) {
        cmd.env("GIT_PROTOCOL", p);
    }
    cmd.kill_on_drop(true);
    cmd
}

/// `Git-Protocol` header values look like `version=2` (colon-separated key=value pairs).
pub(crate) fn is_safe_git_protocol(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'=' | b':' | b'-' | b'_' | b'.'))
}

/// True if the client asked for protocol v2 (which has no `# service=` preamble).
#[must_use]
pub fn wants_protocol_v2(git_protocol: Option<&str>) -> bool {
    git_protocol
        .filter(|p| is_safe_git_protocol(p))
        .is_some_and(|p| p.split(':').any(|kv| kv == "version=2"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitService {
    UploadPack,
    ReceivePack,
}

impl GitService {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "git-upload-pack" => Some(Self::UploadPack),
            "git-receive-pack" => Some(Self::ReceivePack),
            _ => None,
        }
    }

    pub fn subcommand(&self) -> &'static str {
        match self {
            Self::UploadPack => "upload-pack",
            Self::ReceivePack => "receive-pack",
        }
    }

    pub fn command_name(&self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
        }
    }

    pub fn content_type(&self) -> &'static str {
        match self {
            Self::UploadPack => "application/x-git-upload-pack-result",
            Self::ReceivePack => "application/x-git-receive-pack-result",
        }
    }

    pub fn advertisement_content_type(&self) -> &'static str {
        match self {
            Self::UploadPack => "application/x-git-upload-pack-advertisement",
            Self::ReceivePack => "application/x-git-receive-pack-advertisement",
        }
    }

    pub fn is_write(&self) -> bool {
        matches!(self, Self::ReceivePack)
    }
}

/// Runs `git <service> --stateless-rpc [--advertise-refs]` to completion (small outputs only).
pub async fn run_git_command(
    repo_path: &Path,
    service: GitService,
    advertise_refs: bool,
    input: Option<&[u8]>,
    git_protocol: Option<&str>,
) -> Result<Output> {
    let mut cmd = git_command(service, git_protocol);
    cmd.arg("--stateless-rpc");

    if advertise_refs {
        cmd.arg("--advertise-refs");
    }

    cmd.arg(repo_path);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().map_err(Error::Io)?;

    if let Some(data) = input {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(data).await.map_err(Error::Io)?;
        }
    }

    let output = tokio::time::timeout(GIT_COMMAND_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| Error::BadRequest("Git command timed out".into()))?
        .map_err(Error::Io)?;

    Ok(output)
}

/// Streams a request body into `git <service> --stateless-rpc` and returns the child's
/// stdout as a streaming response body, without buffering packs in memory.
///
/// * the body is optionally gzip-decoded and capped at `limits.max_body_bytes`
/// * the whole exchange is bounded by `limits.timeout`; on timeout the child is killed
/// * `after(success)` runs once the child has exited (used for bookkeeping after a push)
pub fn stream_git_service<F, Fut>(
    repo_path: &Path,
    service: GitService,
    git_protocol: Option<&str>,
    body: Body,
    gzip: bool,
    limits: GitLimits,
    after: F,
) -> Result<Body>
where
    F: FnOnce(bool) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut cmd = git_command(service, git_protocol);
    cmd.arg("--stateless-rpc").arg(repo_path);
    cmd.stdin(std::process::Stdio::piped());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn().map_err(Error::Io)?;
    let mut stdin = child.stdin.take().expect("piped stdin");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");

    // 64 KiB of buffering between git's stdout and the HTTP response.
    let (mut resp_tx, resp_rx) = tokio::io::duplex(64 * 1024);

    tokio::spawn(async move {
        let max = if limits.max_body_bytes == 0 {
            u64::MAX - 1
        } else {
            limits.max_body_bytes
        };

        let feed = async move {
            let raw = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other));
            // `take(max + 1)` lets us tell "exactly at the limit" from "over it".
            let copied = if gzip {
                let decoded = GzipDecoder::new(BufReader::new(raw));
                let mut limited = decoded.take(max + 1);
                tokio::io::copy(&mut limited, &mut stdin).await
            } else {
                let mut limited = raw.take(max + 1);
                tokio::io::copy(&mut limited, &mut stdin).await
            };
            drop(stdin);
            match copied {
                Ok(n) if n > max => Err(std::io::Error::other("request body too large")),
                other => other.map(|_| ()),
            }
        };

        let pump = async move {
            let result = tokio::io::copy(&mut stdout, &mut resp_tx).await;
            let _ = resp_tx.shutdown().await;
            result.map(|_| ())
        };

        let drain_err = async move {
            let mut buf = Vec::new();
            let _ = (&mut stderr).take(16 * 1024).read_to_end(&mut buf).await;
            // keep reading (and discarding) so git never blocks on a full stderr pipe
            let _ = tokio::io::copy(&mut stderr, &mut tokio::io::sink()).await;
            String::from_utf8_lossy(&buf).into_owned()
        };

        let exchange = async {
            let (fed, pumped, err_text) = tokio::join!(feed, pump, drain_err);
            let status = child.wait().await;
            (fed, pumped, err_text, status)
        };

        let success = match tokio::time::timeout(limits.timeout, exchange).await {
            Err(_) => {
                tracing::warn!(
                    "git {} timed out after {:?}",
                    service.subcommand(),
                    limits.timeout
                );
                false
            }
            Ok((fed, pumped, err_text, status)) => {
                // A broken pipe on stdin just means git stopped reading (e.g. it rejected the
                // push); the exit status is what matters.
                if let Err(e) = &fed {
                    if e.kind() != std::io::ErrorKind::BrokenPipe {
                        tracing::warn!("git {} input failed: {e}", service.subcommand());
                    }
                }
                if let Err(e) = &pumped {
                    tracing::debug!("git {} output closed early: {e}", service.subcommand());
                }
                let ok = matches!(&status, Ok(s) if s.success()) && fed.is_ok() && pumped.is_ok();
                if !ok {
                    tracing::warn!(
                        "git {} failed: status={:?} stderr={:?}",
                        service.subcommand(),
                        status.ok(),
                        err_text.trim()
                    );
                }
                ok
            }
        };

        after(success).await;
    });

    Ok(Body::from_stream(ReaderStream::new(resp_rx)))
}

pub async fn init_bare_repo(repo_path: &Path) -> Result<()> {
    if let Some(parent) = repo_path.parent() {
        fs::create_dir_all(parent).await.map_err(Error::Io)?;
    }

    let output = Command::new("git")
        .args(["init", "--bare"])
        .arg(repo_path)
        .output()
        .await
        .map_err(Error::Io)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(Error::BadRequest(format!(
            "Failed to init bare repo: {stderr}"
        )));
    }

    let head_path = repo_path.join("HEAD");
    fs::write(&head_path, "ref: refs/heads/main\n")
        .await
        .map_err(Error::Io)?;

    Ok(())
}

pub async fn calculate_repo_size(repo_path: &Path) -> Result<i64> {
    let mut total_size: i64 = 0;
    let mut entries = fs::read_dir(repo_path).await.map_err(Error::Io)?;

    while let Some(entry) = entries.next_entry().await.map_err(Error::Io)? {
        total_size += calculate_entry_size(&entry.path()).await?;
    }

    Ok(total_size)
}

fn calculate_entry_size(
    path: &Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<i64>> + Send + '_>> {
    Box::pin(async move {
        let metadata = fs::metadata(path).await.map_err(Error::Io)?;

        if metadata.is_file() {
            return Ok(metadata.len() as i64);
        }

        if metadata.is_dir() {
            let mut total: i64 = 0;
            let mut entries = fs::read_dir(path).await.map_err(Error::Io)?;

            while let Some(entry) = entries.next_entry().await.map_err(Error::Io)? {
                total += calculate_entry_size(&entry.path()).await?;
            }

            return Ok(total);
        }

        Ok(0)
    })
}

pub fn format_pkt_line_header(service: GitService) -> Vec<u8> {
    let service_name = service.command_name();
    let service_line = format!("# service={service_name}\n");
    let length = service_line.len() + 4;
    let mut result = format!("{length:04x}{service_line}").into_bytes();
    result.extend_from_slice(b"0000");
    result
}

#[must_use]
pub fn repo_path(data_dir: &Path, namespace_id: &str, repo_name: &str) -> std::path::PathBuf {
    data_dir
        .join("repos")
        .join(namespace_id)
        .join(format!("{repo_name}.git"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_git_service_from_str() {
        assert_eq!(
            GitService::from_str("git-upload-pack"),
            Some(GitService::UploadPack)
        );
        assert_eq!(
            GitService::from_str("git-receive-pack"),
            Some(GitService::ReceivePack)
        );
        assert_eq!(GitService::from_str("invalid"), None);
    }

    #[test]
    fn test_format_pkt_line_header() {
        let header = format_pkt_line_header(GitService::UploadPack);
        let header_str = String::from_utf8_lossy(&header);
        assert!(header_str.starts_with("001e# service=git-upload-pack\n"));
        assert!(header_str.ends_with("0000"));
    }

    #[test]
    fn test_repo_path() {
        let path = repo_path(Path::new("/data"), "ns123", "myrepo");
        assert_eq!(path, Path::new("/data/repos/ns123/myrepo.git"));
    }
}
