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
use jiff::Timestamp;
use rand::RngCore;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::RequirePrincipal;
use crate::auth::password::{dummy_verify, verify_password_async};
use crate::auth::password::{hash_password_async, validate_password_policy};
use crate::error::Error;
use crate::mail::Mail;
use crate::server::AppState;
use crate::server::accounts::{current_user, invalid_credentials, store_err};
use crate::server::ratelimit::{ClientKey, client_ip};
use crate::server::response::{ApiError, ApiResponse};
use crate::types::{OneTimeToken, PURPOSE_PASSWORD_RESET, PURPOSE_VERIFY_EMAIL, User};

pub const VERIFY_TTL_HOURS: i64 = 48;
pub const RESET_TTL_MINUTES: i64 = 60;
pub const MAX_PER_HOUR: i64 = 5;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/verify-email/request", post(request_verification))
        .route("/auth/verify-email", post(confirm_verification))
        .route("/auth/verify-email/resend", post(resend_verification))
        .route("/auth/password-reset/request", post(request_password_reset))
        .route("/auth/password-reset", post(reset_password))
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
    ttl: jiff::SignedDuration,
    subject: &str,
    body: impl FnOnce(&str) -> String,
) -> Result<(), ApiError> {
    let Some(mailer) = state.mailer.clone() else {
        return Err(ApiError::not_implemented(
            "Email delivery is not configured on this server",
        ));
    };
    let (raw, hash) = new_secret();
    let now = Timestamp::now();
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

/// An address in the web app (`/verify-email?token=...`), if the server knows its public address.
pub fn web_url(state: &AppState, path: &str) -> Option<String> {
    state
        .public_base_url
        .as_deref()
        .map(|base| format!("{}{path}", base.trim_end_matches('/')))
}

/// Mails the confirmation link to the user's current address. Without a public address the mail
/// explains the API call instead of giving a link. `Err` if mail is not configured, the hourly
/// cap is reached or delivery fails.
pub async fn send_verification_mail(state: &Arc<AppState>, user: &User) -> Result<(), ApiError> {
    let api = api_url(state, "/auth/verify-email");
    let link_base = web_url(state, "/verify-email?token=");
    issue_and_mail(
        state,
        user,
        PURPOSE_VERIFY_EMAIL,
        crate::time::hours(VERIFY_TTL_HOURS),
        "Confirm your email address",
        |token| {
            let how = match &link_base {
                Some(base) => format!("To confirm this email address, open this link:\n{base}{token}\n"),
                None => format!("To confirm this email address, send the token below to\nPOST {api}\nas {{\"token\": \"<token>\"}}\n"),
            };
            format!(
                "Hello {},\n\n{how}\nToken: {token}\n\nIt works once and expires in {VERIFY_TTL_HOURS} hours. If you did not ask for this, ignore this message.",
                user.username
            )
        },
    )
    .await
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
    send_verification_mail(&state, &user).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(ApiResponse::success(json!({"sent": true}))),
    ))
}

#[derive(Deserialize)]
pub struct ResendRequest {
    /// Username or email address.
    pub login: String,
    pub password: String,
}

/// For someone who cannot sign in yet because the address is unconfirmed: proves who they are with
/// the password (same budget and same uniform failure as a login) and mails a new link.
pub async fn resend_verification(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ResendRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let key = ClientKey::from_ip(client_ip(peer, &headers, &state.trusted_proxies));
    let now = Instant::now();
    let wait = |w| ApiError::too_many_requests("Too many attempts, try again later", w);
    state.login_limits.failures.check(key, now).map_err(wait)?;
    state
        .login_limits
        .attempts
        .check_and_record(key, now)
        .map_err(wait)?;

    let login = req.login.trim();
    let user = if login.contains('@') {
        state.store.get_user_by_email(login).await
    } else {
        state
            .store
            .get_user_by_username(&login.to_lowercase())
            .await
    }
    .map_err(store_err("Failed to look up user"))?;
    let Some((user, hash)) = user.and_then(|u| {
        let h = u.password_hash.clone().filter(|_| u.is_active)?;
        Some((u, h))
    }) else {
        dummy_verify(req.password).await;
        state.login_limits.failures.record(key, now);
        return Err(invalid_credentials());
    };
    let ok = verify_password_async(req.password, hash)
        .await
        .map_err(store_err("Failed to verify password"))?;
    if !ok {
        state.login_limits.failures.record(key, now);
        return Err(invalid_credentials());
    }
    if user.email_verified {
        return Ok((
            StatusCode::OK,
            Json(ApiResponse::success(json!({"already_verified": true}))),
        ));
    }
    send_verification_mail(&state, &user).await?;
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
            &Timestamp::now(),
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
        .set_email_verified(&user.id, &user.email, &Timestamp::now())
        .await
        .map_err(store_err("Failed to record verification"))?;
    Ok(Json(ApiResponse::success(json!({"verified": true}))))
}

// ---------------------------------------------------------------------------------------------
// password reset

#[derive(Deserialize)]
pub struct ResetRequest {
    pub email: String,
}

/// Always answers the same way, whether or not the address belongs to an account, and does the
/// account-dependent work in the background, so neither the body nor the response time says
/// which addresses are registered. (Whether mail is configured at all is a fact about the
/// server, not about an account, so that one is reported.)
pub async fn request_password_reset(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ResetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    limit_public_attempt(&state, peer, &headers)?;
    if state.mailer.is_none() {
        return Err(ApiError::not_implemented(
            "Email delivery is not configured on this server",
        ));
    }
    let email = req.email.trim().to_string();
    let background = Arc::clone(&state);
    tokio::spawn(async move {
        let user = match background.store.get_user_by_email(&email).await {
            Ok(Some(u)) if u.is_active && u.password_hash.is_some() => u,
            Ok(_) => return, // unknown, disabled, or password login switched off: say nothing
            Err(e) => {
                tracing::error!("password reset lookup failed: {e}");
                return;
            }
        };
        let url = api_url(&background, "/auth/password-reset");
        let link_base = web_url(&background, "/reset-password?token=");
        let result = issue_and_mail(
            &background,
            &user,
            PURPOSE_PASSWORD_RESET,
            crate::time::minutes(RESET_TTL_MINUTES),
            "Reset your password",
            |token| {
                let how = match &link_base {
                    Some(base) => format!("To choose a new one, open this link:\n{base}{token}\n"),
                    None => format!("To choose a new one, send the token below with the new password to\nPOST {url}\nas {{\"token\": \"<token>\", \"new_password\": \"<new password>\"}}\n"),
                };
                format!(
                    "Hello {},\n\nSomeone asked to reset the password of this account. {how}\nToken: {token}\n\nIt works once and expires in {RESET_TTL_MINUTES} minutes. If this was not you, ignore this message; your password has not changed.",
                    user.username
                )
            },
        )
        .await;
        if let Err(e) = result {
            // includes the per-account hourly cap; never shown to the requester
            tracing::warn!("password reset mail not sent: {}", e.message);
        }
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(ApiResponse::success(json!({"sent": true}))),
    ))
}

#[derive(Deserialize)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
}

pub async fn reset_password(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ResetPasswordRequest>,
) -> Result<impl IntoResponse, ApiError> {
    limit_public_attempt(&state, peer, &headers)?;
    // checked before the token is spent, so a too-weak password does not burn it
    validate_password_policy(&req.new_password).map_err(ApiError::bad_request)?;

    let token = state
        .store
        .consume_one_time_token(
            &hash_secret(req.token.trim()),
            PURPOSE_PASSWORD_RESET,
            &Timestamp::now(),
        )
        .await
        .map_err(store_err("Failed to check the token"))?
        .ok_or_else(invalid_token)?;
    let mut user = state
        .store
        .get_user(&token.user_id)
        .await
        .map_err(store_err("Failed to load user"))?
        .filter(|u| u.is_active)
        .ok_or_else(invalid_token)?;
    if user.email != token.email {
        return Err(invalid_token());
    }

    user.password_hash = Some(
        hash_password_async(req.new_password)
            .await
            .map_err(store_err("Failed to hash password"))?,
    );
    // a reset also ends a lockout: the owner has just proven control of the mailbox
    user.failed_login_count = 0;
    user.locked_until = None;
    state
        .store
        .update_user(&user)
        .await
        .map_err(store_err("Failed to set the password"))?;
    // every login session is revoked (API tokens are left alone, as with a normal change)
    state
        .store
        .delete_user_login_tokens(&user.id, None)
        .await
        .map_err(store_err("Failed to revoke sessions"))?;
    // receiving the mail proves the mailbox
    if let Err(e) = state
        .store
        .set_email_verified(&user.id, &user.email, &Timestamp::now())
        .await
    {
        tracing::warn!("could not record verification after reset: {e}");
    }

    // best effort: tell the owner, so an unexpected reset does not go unnoticed
    if let Some(mailer) = state.mailer.clone() {
        let mail = Mail {
            to: user.email.clone(),
            subject: "Your password was changed".into(),
            body: format!(
                "Hello {},\n\nThe password of your account was just reset and all signed-in sessions were ended. If this was not you, contact the administrator.",
                user.username
            ),
        };
        if let Err(e) = mailer.send(mail).await {
            tracing::warn!("password change notice not sent: {e}");
        }
    }
    Ok(Json(ApiResponse::success(json!({"reset": true}))))
}
