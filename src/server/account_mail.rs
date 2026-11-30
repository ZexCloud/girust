//! Flows that run on emailed one-time tokens: confirming an email address (and, in the same
//! module, resetting a forgotten password).
//!
//! Tokens are 256 random bits, shown once in the email and stored only as a SHA-256 hash. Each is
//! single use, expires, and is bound to the address it was sent to. Asking for a new one
//! supersedes the older ones, and at most [`MAX_PER_HOUR`] can be created per account and purpose
//! per hour, so the endpoints cannot be used to flood an inbox.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::post,
};
use base64::Engine;
use chrono::{Duration, Utc};
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::RequirePrincipal;
use crate::error::Error;
use crate::mail::Mail;
use crate::server::AppState;
use crate::server::accounts::{current_user, store_err};
use crate::server::ratelimit::{ClientKey, client_ip};
use crate::server::response::{ApiError, ApiResponse};
use crate::types::{OneTimeToken, PURPOSE_VERIFY_EMAIL, User};

pub const VERIFY_TTL_HOURS: i64 = 48;
pub const MAX_PER_HOUR: i64 = 5;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/verify-email/request", post(request_verification))
        .route("/auth/verify-email", post(confirm_verification))
}

/// A fresh secret and the hash that is stored for it.
pub fn new_secret() -> (String, String) {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let hash = hash_secret(&raw);
    (raw, hash)
}

pub fn hash_secret(raw: &str) -> String {
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Creates a token for the user, mails it and returns nothing the caller could leak.
/// `body` receives the raw token.
pub async fn issue_and_mail(
    state: &Arc<AppState>,
    user: &User,
    purpose: &str,
    ttl: Duration,
    subject: &str,
    body: impl FnOnce(&str) -> String,
) -> Result<(), ApiError> {
    let Some(mailer) = state.mailer.clone() else {
        return Err(ApiError::not_implemented(
            "Email delivery is not configured on this server",
        ));
    };
    let (raw, hash) = new_secret();
    let now = Utc::now();
    let token = OneTimeToken {
        id: Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        purpose: purpose.to_string(),
        token_hash: hash,
        email: user.email.clone(),
        created_at: now,
        expires_at: now + ttl,
        used_at: None,
    };
    match state
        .store
        .create_one_time_token(&token, MAX_PER_HOUR)
        .await
    {
        Ok(()) => {}
        Err(Error::LimitExceeded(msg)) => {
            return Err(ApiError::too_many_requests(
                format!("Limit reached: {msg}"),
                std::time::Duration::from_secs(600),
            ));
        }
        Err(e) => return Err(store_err("Failed to create token")(e)),
    }
    mailer
        .send(Mail {
            to: user.email.clone(),
            subject: subject.to_string(),
            body: body(&raw),
        })
        .await
        .map_err(|e| {
            tracing::error!("{e}");
            ApiError::bad_gateway("Could not send the email")
        })
}

/// The API address a mailed token is to be sent to, for the message text.
pub fn api_url(state: &AppState, path: &str) -> String {
    let base = state
        .public_base_url
        .as_deref()
        .unwrap_or("http://<this server>")
        .trim_end_matches('/');
    format!("{base}/api/v1{path}")
}

/// Per-client-address limit shared by the public token endpoints (same budget as logins, so a
/// client cannot guess tokens or probe addresses faster than it could guess passwords).
pub fn limit_public_attempt(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let ip = client_ip(peer, headers, &state.trusted_proxies);
    state
        .login_limits
        .attempts
        .check_and_record(ClientKey::from_ip(ip), Instant::now())
        .map_err(|wait| ApiError::too_many_requests("Too many attempts, try again later", wait))
}

// ---------------------------------------------------------------------------------------------
// email verification

pub async fn request_verification(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    if user.email_verified {
        return Ok((
            StatusCode::OK,
            Json(ApiResponse::success(json!({"already_verified": true}))),
        ));
    }
    let url = api_url(&state, "/auth/verify-email");
    issue_and_mail(
        &state,
        &user,
        PURPOSE_VERIFY_EMAIL,
        Duration::hours(VERIFY_TTL_HOURS),
        "Confirm your email address",
        |token| {
            format!(
                "Hello {},\n\nTo confirm this email address, send the token below to\nPOST {url}\nas {{\"token\": \"<token>\"}}\n\nToken: {token}\n\nIt works once and expires in {VERIFY_TTL_HOURS} hours. If you did not ask for this, ignore this message.",
                user.username
            )
        },
    )
    .await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ApiResponse::success(json!({"sent": true}))),
    ))
}

#[derive(Deserialize)]
pub struct TokenRequest {
    pub token: String,
}

fn invalid_token() -> ApiError {
    // the same answer for unknown, used, expired and mismatched tokens
    ApiError::bad_request("Invalid or expired token")
}

pub async fn confirm_verification(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TokenRequest>,
) -> Result<impl IntoResponse, ApiError> {
    limit_public_attempt(&state, peer, &headers)?;
    let token = state
        .store
        .consume_one_time_token(
            &hash_secret(req.token.trim()),
            PURPOSE_VERIFY_EMAIL,
            &Utc::now(),
        )
        .await
        .map_err(store_err("Failed to check the token"))?
        .ok_or_else(invalid_token)?;
    let user = state
        .store
        .get_user(&token.user_id)
        .await
        .map_err(store_err("Failed to load user"))?
        .filter(|u| u.is_active)
        .ok_or_else(invalid_token)?;
    // the address may have been changed since the mail went out
    if user.email != token.email {
        return Err(invalid_token());
    }
    state
        .store
        .set_email_verified(&user.id, &user.email, &Utc::now())
        .await
        .map_err(store_err("Failed to record verification"))?;
    Ok(Json(ApiResponse::success(json!({"verified": true}))))
}
