//! Periodic housekeeping run by the server process.

use std::sync::Arc;
use std::time::Duration;

use crate::server::AppState;

/// How often maintenance runs.
pub const INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Partial LFS uploads older than this are removed.
const STALE_UPLOAD_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// One maintenance pass. Returns the number of expired tokens removed.
///
/// Expired tokens already fail authentication, so purging is only about not letting the table
/// grow forever (every login mints one).
pub async fn run_once(state: &Arc<AppState>) -> usize {
    // forget rate-limit entries whose window has passed (keeps the tables small)
    let dropped = state.login_limits.purge(std::time::Instant::now());
    if dropped > 0 {
        tracing::debug!("maintenance: dropped {dropped} idle rate-limit entries");
    }

    // partial LFS uploads left behind by a crash (finished or failed uploads clean up after themselves)
    let stale = crate::lfs::LfsStorage::new(&state.data_dir)
        .purge_stale_tmp(STALE_UPLOAD_AGE)
        .await;
    if stale > 0 {
        tracing::info!("maintenance: removed {stale} stale partial LFS upload(s)");
    }

    if let Err(e) = state
        .store
        .purge_expired_one_time_tokens(&chrono::Utc::now())
        .await
    {
        tracing::warn!("maintenance: failed to purge one-time tokens: {e}");
    }

    match state.store.purge_expired_tokens().await {
        Ok(n) => {
            if n > 0 {
                tracing::info!("maintenance: purged {n} expired token(s)");
            }
            n
        }
        Err(e) => {
            tracing::warn!("maintenance: failed to purge expired tokens: {e}");
            0
        }
    }
}

/// Runs maintenance once now, then every [`INTERVAL`], until the process exits.
pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(INTERVAL);
        loop {
            ticker.tick().await; // the first tick fires immediately
            run_once(&state).await;
        }
    });
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;
    use crate::store::{BlockingStore, SqliteStore};
    use crate::types::Token;
    use chrono::{Duration as Dur, Utc};

    fn token(id: &str, expires: Option<chrono::DateTime<Utc>>) -> Token {
        Token {
            id: id.into(),
            token_hash: "sha256$x".into(),
            token_lookup: id.into(),
            is_admin: true, // admin tokens need no principal, which keeps the fixture small
            principal_id: None,
            created_at: Utc::now(),
            expires_at: expires,
            last_used_at: None,
            scope_repo_id: None,
            scope: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn run_once_removes_only_expired_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::new(dir.path().join("t.db")).unwrap();
        store.initialize().unwrap();
        store
            .create_token(&token("old", Some(Utc::now() - Dur::hours(2))))
            .unwrap();
        store
            .create_token(&token("live", Some(Utc::now() + Dur::hours(2))))
            .unwrap();
        store.create_token(&token("forever", None)).unwrap();

        let state = Arc::new(AppState::new(
            Arc::new(store),
            dir.path().to_path_buf(),
            None,
        ));
        assert_eq!(run_once(&state).await, 1);
        assert_eq!(run_once(&state).await, 0, "second pass finds nothing");

        assert!(state.store.get_token_by_id("old").await.unwrap().is_none());
        assert!(state.store.get_token_by_id("live").await.unwrap().is_some());
        assert!(
            state
                .store
                .get_token_by_id("forever")
                .await
                .unwrap()
                .is_some()
        );
    }
}
