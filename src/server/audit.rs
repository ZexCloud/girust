//! Admin audit log.
//!
//! Every state-changing request (anything but GET/HEAD/OPTIONS) made through `/api/v1/admin` by
//! an authenticated administrator is recorded: who (user or the bootstrap token), what (method
//! and path), the resulting status, and the client address. Rejected attempts (missing or
//! non-admin credentials) are not recorded; they are request-log noise, not admin actions.
//!
//! Bodies and query strings are never stored, because they can contain passwords.
//!
//! The row is written after the handler has run, so that the status is known. A crash in that
//! gap loses the row, and a failed insert is logged and does not fail the request, which has
//! already taken effect. This is a record of what happened, not a gate in front of it.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{ConnectInfo, FromRequestParts, OriginalUri, Query, Request, State},
    http::Method,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::get,
};
use jiff::Timestamp;
use serde::Deserialize;

use crate::auth::RequireAdmin;
use crate::server::AppState;
use crate::server::ratelimit::client_ip;
use crate::server::response::{ApiError, DEFAULT_PAGE_SIZE, PaginatedResponse, paginate};
use crate::types::AuditEntry;

pub const BOOTSTRAP_ACTOR: &str = "bootstrap-token";

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/audit", get(list_audit))
}

/// Middleware recording admin actions. See the module docs.
pub async fn record_admin_action(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        return next.run(request).await;
    }

    let (mut parts, body) = request.into_parts();
    // Same check the handlers make; evaluated before they run, so an action that demotes its own
    // actor is still attributed to them.
    let actor = RequireAdmin::from_request_parts(&mut parts, &state)
        .await
        .ok();
    let method = parts.method.to_string();
    // inside `nest` the URI has its prefix stripped; the original is what an operator recognises
    let path = parts
        .extensions
        .get::<OriginalUri>()
        .map_or_else(|| parts.uri.path().to_string(), |o| o.0.path().to_string());
    let ip = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| client_ip(c.0, &parts.headers, &state.trusted_proxies).to_string());

    let response = next.run(Request::from_parts(parts, body)).await;

    if let Some(admin) = actor {
        let entry = AuditEntry {
            id: 0,
            at: Timestamp::now(),
            actor_user_id: admin.user_id,
            actor_name: admin.username.unwrap_or_else(|| BOOTSTRAP_ACTOR.into()),
            token_id: admin.token.id,
            method,
            path,
            status: response.status().as_u16(),
            ip,
        };
        if let Err(e) = state.store.record_audit(&entry).await {
            tracing::error!("failed to write audit log entry: {e}");
        }
    }
    response
}

#[derive(Deserialize)]
pub struct AuditQuery {
    /// Only entries by this actor (a username, or `bootstrap-token`).
    pub actor: Option<String>,
    /// Page cursor: the id of the last entry of the previous page.
    pub cursor: Option<String>,
    pub limit: Option<i32>,
}

pub async fn list_audit(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuditQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let limit = q.limit.unwrap_or(DEFAULT_PAGE_SIZE).clamp(1, 200);
    let before = match q.cursor.as_deref() {
        None | Some("") => None,
        Some(c) => Some(
            c.parse::<i64>()
                .map_err(|_| ApiError::bad_request("Invalid cursor"))?,
        ),
    };
    let rows = state
        .store
        .list_audit(before, q.actor.as_deref(), limit + 1)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to read the audit log"))?;
    let (rows, next, more) = paginate(rows, limit as usize, |e| e.id.to_string());
    Ok(Json(PaginatedResponse::new(rows, next, more)))
}
