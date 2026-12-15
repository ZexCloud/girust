//! Per-client request limits and a time limit for ordinary API calls.
//!
//! Counted: requests to `/api/` and `/git/`. Not counted: the web app's own files, `/health` and
//! `/robots.txt`. Every request counts against the client's total; a request with no credentials
//! also counts against the (smaller) anonymous allowance, which is what keeps a scraper from
//! walking every public repository. Git LFS object transfers only count against the total: one
//! clone of a repository with many large files makes many small requests.
//!
//! The time limit covers a whole API call including reading its body, so a client that opens a
//! request and then sends the body a byte at a time cannot hold a connection slot forever. Git,
//! uploads and LFS are exempt (they legitimately take long).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::server::AppState;
use crate::server::ratelimit::{ClientKey, client_ip};

fn too_many(wait: Duration) -> Response {
    let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
    let mut r = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"data": null, "error": "Too many requests from this address. Slow down and try again shortly.", "code": "rate_limited"})),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn has_credentials(req: &Request) -> bool {
    let h = req.headers();
    h.contains_key(header::AUTHORIZATION)
        || h.get_all(header::COOKIE)
            .iter()
            .any(|c| c.to_str().is_ok_and(|c| c.contains("girust_session=")))
}

pub async fn limit_requests(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let is_api = path.starts_with("/api/");
    if !(is_api || path.starts_with("/git/")) {
        return next.run(req).await;
    }
    let lfs = path.contains("/info/lfs/");
    let long_running = lfs || path.contains("/upload/") || path.contains("/archive/") || !is_api;
    let writes = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );

    if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied() {
        let key = ClientKey::from_ip(client_ip(peer, req.headers(), &state.trusted_proxies));
        let now = Instant::now();
        if let Err(wait) = state.request_limits.total.check_and_record(key, now) {
            return too_many(wait);
        }
        if !lfs
            && !has_credentials(&req)
            && let Err(wait) = state.request_limits.anonymous.check_and_record(key, now)
        {
            return too_many(wait);
        }
    }

    if is_api && writes && !long_running {
        let limit = Duration::from_secs(state.limits.api_call_timeout_secs);
        return match tokio::time::timeout(limit, next.run(req)).await {
            Ok(resp) => resp,
            Err(_) => (
                StatusCode::REQUEST_TIMEOUT,
                Json(json!({"data": null, "error": "The request took too long."})),
            )
                .into_response(),
        };
    }
    next.run(req).await
}
