//! Periodic housekeeping run by the server process.

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;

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
    let now = std::time::Instant::now();
    let dropped = state.login_limits.purge(now)
        + state.signup_limits.purge(now)
        + state.request_limits.purge(now);
    if dropped > 0 {
        tracing::debug!("maintenance: dropped {dropped} idle rate-limit entries");
    }

    // a nearly full disk is the kind of problem that is easy to fix early and hard to fix late
    if let Some(free) = state.guards.free_now()
        && free < 2 * 1024 * 1024 * 1024
    {
        tracing::warn!(
            "only {} MiB are free on the data disk",
            free / (1024 * 1024)
        );
    }

    // partial LFS uploads left behind by a crash (finished or failed uploads clean up after themselves)
    let stale = crate::lfs::LfsStorage::new(&state.data_dir)
        .purge_stale_tmp(STALE_UPLOAD_AGE)
        .await;
    if stale > 0 {
        tracing::info!("maintenance: removed {stale} stale partial LFS upload(s)");
    }

    // audit log retention (0 = keep everything)
    let days = state.limits.audit_retention_days;
    if days > 0 {
        let cutoff = Timestamp::now() - crate::time::days(days);
        match state.store.purge_audit(&cutoff).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(
                "maintenance: deleted {n} audit log entries older than {days} day(s)"
            ),
            Err(e) => tracing::warn!("maintenance: failed to purge the audit log: {e}"),
        }
    }

    if let Err(e) = state
        .store
        .purge_expired_one_time_tokens(&Timestamp::now())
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
    use jiff::Timestamp;

    fn token(id: &str, expires: Option<Timestamp>) -> Token {
        Token {
            id: id.into(),
            token_hash: "sha256$x".into(),
            token_lookup: id.into(),
            is_admin: true, // admin tokens need no principal, which keeps the fixture small
            principal_id: None,
            created_at: Timestamp::now(),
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
            .create_token(&token(
                "old",
                Some(Timestamp::now() - crate::time::hours(2)),
            ))
            .unwrap();
        store
            .create_token(&token(
                "live",
                Some(Timestamp::now() + crate::time::hours(2)),
            ))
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

    fn audit(path: &str, at: Timestamp) -> crate::types::AuditEntry {
        crate::types::AuditEntry {
            id: 0,
            at,
            actor_user_id: None,
            actor_name: "bootstrap-token".into(),
            token_id: "t".into(),
            method: "POST".into(),
            path: path.into(),
            status: 200,
            ip: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn audit_entries_are_deleted_only_when_a_retention_is_set_and_only_old_ones() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::new(dir.path().join("t.db")).unwrap();
        store.initialize().unwrap();
        store
            .record_audit(&audit(
                "/ancient",
                Timestamp::now() - crate::time::days(400),
            ))
            .unwrap();
        store
            .record_audit(&audit("/old", Timestamp::now() - crate::time::days(40)))
            .unwrap();
        store
            .record_audit(&audit("/recent", Timestamp::now() - crate::time::days(1)))
            .unwrap();
        let store: Arc<dyn crate::store::Store> = Arc::new(store);

        // the default keeps everything, however old
        let state = Arc::new(AppState::new(store.clone(), dir.path().to_path_buf(), None));
        run_once(&state).await;
        assert_eq!(store.list_audit(None, None, 100).await.unwrap().len(), 3);

        // 30 days: the two older ones go, the recent one stays
        let limits = crate::config::Limits {
            audit_retention_days: 30,
            ..Default::default()
        };
        let state = Arc::new(
            AppState::new(store.clone(), dir.path().to_path_buf(), None).with_limits(limits),
        );
        run_once(&state).await;
        let left = store.list_audit(None, None, 100).await.unwrap();
        assert_eq!(
            left.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
            vec!["/recent"]
        );
        // a second pass changes nothing
        run_once(&state).await;
        assert_eq!(store.list_audit(None, None, 100).await.unwrap().len(), 1);
    }
}
