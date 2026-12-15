//! Protection against load that could take the server down: caps on expensive work that run
//! side by side, and a check that the disk is not nearly full before anything is written.
//!
//! Waiting is bounded: a request that cannot get a slot within a few seconds is answered `503`
//! with `Retry-After` instead of queueing without end.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::Limits;
use crate::server::response::ApiError;

/// How long a request waits for a slot before it is turned away.
const WAIT: Duration = Duration::from_secs(10);
/// How long a free-space reading is reused.
const DISK_CACHE: Duration = Duration::from_secs(5);

pub struct Guards {
    git: Arc<Semaphore>,
    archives: Arc<Semaphore>,
    heavy: Arc<Semaphore>,
    min_free_bytes: u64,
    data_dir: PathBuf,
    disk: Mutex<Option<(Instant, Option<u64>)>>,
}

fn cores() -> usize {
    std::thread::available_parallelism().map_or(2, std::num::NonZero::get)
}

/// Bytes available to unprivileged users on the disk holding `path`; `None` where this cannot be
/// asked (the check is then skipped).
#[cfg(unix)]
pub fn free_bytes(path: &Path) -> Option<u64> {
    let s = rustix::fs::statvfs(path).ok()?;
    Some(s.f_bavail.saturating_mul(s.f_frsize))
}
#[cfg(not(unix))]
pub fn free_bytes(_path: &Path) -> Option<u64> {
    None
}

impl Guards {
    #[must_use]
    pub fn new(limits: &Limits, data_dir: &Path) -> Self {
        let pick = |configured: usize, auto: usize| if configured == 0 { auto } else { configured };
        Self {
            git: Arc::new(Semaphore::new(pick(
                limits.max_concurrent_git,
                (2 * cores()).max(4),
            ))),
            archives: Arc::new(Semaphore::new(limits.max_concurrent_archives.max(1))),
            heavy: Arc::new(Semaphore::new(pick(
                limits.max_concurrent_heavy,
                cores().max(2),
            ))),
            min_free_bytes: limits.min_free_disk_mb.saturating_mul(1024 * 1024),
            data_dir: data_dir.to_path_buf(),
            disk: Mutex::new(None),
        }
    }

    async fn slot(sem: &Arc<Semaphore>, what: &str) -> Result<OwnedSemaphorePermit, ApiError> {
        match tokio::time::timeout(WAIT, Arc::clone(sem).acquire_owned()).await {
            Ok(Ok(p)) => Ok(p),
            _ => {
                let mut e = ApiError::service_unavailable(format!(
                    "The server is busy with other {what} right now. Try again in a moment."
                ));
                e.retry_after = Some(5);
                Err(e)
            }
        }
    }

    /// A place for one git fetch or push; hold it until the transfer ends.
    pub async fn git_slot(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        Self::slot(&self.git, "git transfers").await
    }

    /// A place for one archive download; hold it until the download ends.
    pub async fn archive_slot(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        Self::slot(&self.archives, "downloads").await
    }

    /// A place for one expensive history/diff computation. Acquire it before touching git objects,
    /// then do the work inside [`blocking`].
    pub async fn heavy_slot(&self) -> Result<OwnedSemaphorePermit, ApiError> {
        Self::slot(&self.heavy, "requests").await
    }

    /// Is there enough free disk to accept a write? `Err` is a 507 to send back.
    pub fn disk_ok(&self) -> Result<(), ApiError> {
        if self.min_free_bytes == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let free = {
            let mut cached = self.disk.lock().unwrap_or_else(|e| e.into_inner());
            match *cached {
                Some((at, v)) if now.duration_since(at) < DISK_CACHE => v,
                _ => {
                    let v = free_bytes(&self.data_dir);
                    *cached = Some((now, v));
                    v
                }
            }
        };
        match free {
            Some(f) if f < self.min_free_bytes => Err(ApiError {
                status: StatusCode::INSUFFICIENT_STORAGE,
                message: "This server is almost out of disk space, so it is not accepting new data right now. Tell the administrator.".to_string(),
                retry_after: Some(60),
                code: Some("disk_full"),
            }),
            _ => Ok(()),
        }
    }

    /// Free bytes on the data disk, for logging.
    pub fn free_now(&self) -> Option<u64> {
        free_bytes(&self.data_dir)
    }
}

/// Runs synchronous, possibly slow work (walking history, diffing) without stalling the other
/// requests on this worker thread. On a runtime that cannot do that (a single-threaded one, as in
/// some tests) the work simply runs in place.
pub fn blocking<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

/// A response body stream that ends (with an error) after a deadline and keeps `_hold` alive
/// until it is dropped: the archive slot and the `git archive` process.
pub struct LimitedStream<S, H> {
    inner: S,
    deadline: std::pin::Pin<Box<tokio::time::Sleep>>,
    _hold: H,
}

impl<S, H> LimitedStream<S, H> {
    pub fn new(inner: S, limit: Duration, hold: H) -> Self {
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep(limit)),
            _hold: hold,
        }
    }
}

impl<S, H> futures_util::Stream for LimitedStream<S, H>
where
    S: futures_util::Stream<Item = std::io::Result<axum::body::Bytes>> + Unpin,
    H: Unpin,
{
    type Item = std::io::Result<axum::body::Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::io::Result<axum::body::Bytes>>> {
        use std::future::Future;
        use std::task::Poll;
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the download took too long",
            ))));
        }
        std::pin::Pin::new(&mut self.inner).poll_next(cx)
    }
}
