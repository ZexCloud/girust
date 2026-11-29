use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::{Router, routing::get};

use super::admin::admin_router;
use super::content::content_router;
use super::git::git_router;
use super::user::user_router;
use crate::store::Store;

pub struct AppState {
    pub store: Arc<dyn Store>,
    pub data_dir: PathBuf,
    /// Public base URL for external access. Used for LFS action URLs.
    pub public_base_url: Option<String>,
    /// Size/time limits for streamed git push and fetch requests.
    pub git_limits: super::git::process::GitLimits,
    /// Lifetime of a login token (`GIRUST_SESSION_DAYS`, default 30).
    pub session_ttl: chrono::Duration,
    /// Rate limits for password logins (per client address).
    pub login_limits: super::ratelimit::LoginLimits,
    /// Largest Git LFS object accepted, in bytes (`GIRUST_MAX_LFS_OBJECT_BYTES`, default 4 GiB,
    /// 0 = unlimited).
    pub lfs_max_object_bytes: u64,
    /// Reverse proxies whose `X-Forwarded-For` header is believed (empty = trust nobody).
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl AppState {
    /// Sets the reverse proxies whose `X-Forwarded-For` header is trusted.
    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: Vec<ipnet::IpNet>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    #[must_use]
    pub fn new(store: Arc<dyn Store>, data_dir: PathBuf, public_base_url: Option<String>) -> Self {
        Self {
            store,
            data_dir,
            public_base_url,
            git_limits: super::git::process::GitLimits::from_env(),
            session_ttl: session_ttl_from_env(),
            lfs_max_object_bytes: lfs_max_object_bytes_from_env(),
            login_limits: super::ratelimit::LoginLimits::standard(),
            trusted_proxies: Vec::new(),
        }
    }
}

fn lfs_max_object_bytes_from_env() -> u64 {
    std::env::var("GIRUST_MAX_LFS_OBJECT_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4 * 1024 * 1024 * 1024)
}

fn session_ttl_from_env() -> chrono::Duration {
    let days = std::env::var("GIRUST_SESSION_DAYS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|d| (1..=3650).contains(d))
        .unwrap_or(30);
    chrono::Duration::days(days)
}

async fn health() -> &'static str {
    "OK"
}

async fn log_request(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let uri = request.uri().clone();
    let start = Instant::now();

    let response = next.run(request).await;

    let latency = start.elapsed();
    let status = response.status();

    tracing::info!(
        "{} {} {} {}ms",
        method,
        uri.path(),
        status.as_u16(),
        latency.as_millis()
    );

    response
}

pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .nest(
            "/api/v1/admin",
            admin_router().merge(super::accounts::admin_router()),
        )
        .nest("/api/v1", user_router())
        .nest(
            "/api/v1",
            super::accounts::public_router().merge(super::ssh_keys::router()),
        )
        .nest("/api/v1", content_router())
        .nest("/git", git_router())
        .layer(middleware::from_fn(log_request))
        .with_state(state)
}
