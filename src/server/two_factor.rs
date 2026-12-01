//! Two-factor authentication with an authenticator app (TOTP), plus recovery codes.
//!
//! Enrolment: `POST /user/2fa/setup` (password) returns a secret and an `otpauth://` URI;
//! `POST /user/2fa/enable` (a code from the app) switches it on and returns the recovery codes
//! once. From then on **password login** needs a code (`otp` in the login request, either an app
//! code or a recovery code). Changing the setup (disable, new recovery codes) needs the password
//! and a code.
//!
//! What it does *not* cover is spelled out in docs/ARCHITECTURE.md: API tokens and SSH keys are
//! separate credentials and are not gated, and the TOTP secret is stored unencrypted.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use crate::auth::RequirePrincipal;
use crate::auth::password::verify_password_async;
use crate::auth::secretbox::SecretBox;
use crate::auth::totp;
use crate::error::Error;
use crate::server::AppState;
use crate::server::accounts::{current_user, store_err};
use crate::server::ratelimit::{ClientKey, client_ip};
use crate::server::response::{ApiError, ApiResponse};
use crate::types::{TotpCredential, User};

const ISSUER: &str = "girust";

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/user/2fa", get(status))
        .route("/user/2fa/setup", post(setup))
        .route("/user/2fa/enable", post(enable))
        .route("/user/2fa/disable", post(disable))
        .route("/user/2fa/recovery-codes", post(regenerate_recovery_codes))
}

/// True if `input` looks like an app code (six digits) rather than a recovery code.
fn is_app_code(input: &str) -> bool {
    input.len() == totp::DIGITS as usize && input.bytes().all(|b| b.is_ascii_digit())
}

/// What the secret is bound to when sealed, so it cannot be moved to another user's row.
fn secret_context(user_id: &str) -> String {
    format!("totp:{user_id}")
}

/// The plaintext TOTP secret of a credential.
///
/// Secrets are stored sealed. One that is still in the clear (written before sealing existed) is
/// accepted and sealed on the spot. One that cannot be opened (the key changed or the row was
/// damaged) fails closed: the login is refused, and the log says why.
async fn plain_secret(
    state: &Arc<AppState>,
    user_id: &str,
    cred: &TotpCredential,
) -> Result<String, ApiError> {
    if !SecretBox::is_sealed(&cred.secret) {
        let sealed = state.secrets.seal(&cred.secret, &secret_context(user_id));
        if let Err(e) = state.store.update_totp_secret(user_id, &sealed).await {
            tracing::warn!("could not seal a legacy two-factor secret: {e}");
        }
        return Ok(cred.secret.clone());
    }
    state
        .secrets
        .open(&cred.secret, &secret_context(user_id))
        .map_err(|e| {
            tracing::error!(
                "two-factor secret of user {user_id} cannot be opened ({e}); was the secret key changed or lost?"
            );
            ApiError::internal("Two-factor settings could not be read; ask an administrator to reset them")
        })
}

/// Checks an app code or a recovery code for a user with two-factor enabled, spending it.
/// An app code is spent by recording its time step, a recovery code by marking it used; both are
/// single atomic updates, so the same value cannot succeed twice, even concurrently.
pub(crate) async fn verify_second_factor(
    state: &Arc<AppState>,
    user_id: &str,
    cred: &TotpCredential,
    input: &str,
) -> Result<bool, ApiError> {
    let input = input.trim();
    if is_app_code(input) {
        let step = totp::step_at(Utc::now().timestamp());
        let secret = plain_secret(state, user_id, cred).await?;
        match totp::verify(&secret, input, step, cred.last_used_step) {
            Some(matched) => state
                .store
                .use_totp_step(user_id, matched)
                .await
                .map_err(store_err("Failed to check the code")),
            None => Ok(false),
        }
    } else {
        state
            .store
            .use_recovery_code(user_id, &totp::hash_recovery_code(input), &Utc::now())
            .await
            .map_err(store_err("Failed to check the code"))
    }
}

fn client_key(state: &AppState, peer: SocketAddr, headers: &HeaderMap) -> ClientKey {
    ClientKey::from_ip(client_ip(peer, headers, &state.trusted_proxies))
}

/// Wrong passwords and codes on these endpoints count against the same per-address failure
/// budget as logins, so a stolen session cannot be used to guess either.
fn check_budget(state: &AppState, key: ClientKey) -> Result<(), ApiError> {
    state
        .login_limits
        .failures
        .check(key, Instant::now())
        .map_err(|wait| {
            ApiError::too_many_requests("Too many failed attempts, try again later", wait)
        })
}

async fn check_password(
    state: &Arc<AppState>,
    user: &User,
    password: String,
    key: ClientKey,
) -> Result<(), ApiError> {
    let Some(hash) = user.password_hash.clone() else {
        return Err(ApiError::bad_request(
            "Password login is disabled for this account",
        ));
    };
    let ok = verify_password_async(password, hash)
        .await
        .map_err(store_err("Failed to verify password"))?;
    if !ok {
        state.login_limits.failures.record(key, Instant::now());
        // 403, not 401: the caller is signed in, the extra confirmation failed
        return Err(ApiError::forbidden("Password is incorrect"));
    }
    Ok(())
}

/// The user's confirmed credential, or 409 if two-factor is off.
async fn enabled_credential(
    state: &Arc<AppState>,
    user: &User,
) -> Result<TotpCredential, ApiError> {
    state
        .store
        .get_totp(&user.id)
        .await
        .map_err(store_err("Failed to load two-factor settings"))?
        .filter(|c| c.confirmed)
        .ok_or_else(|| ApiError::conflict("Two-factor authentication is not enabled"))
}

pub async fn status(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    let cred = state
        .store
        .get_totp(&user.id)
        .await
        .map_err(store_err("Failed to load two-factor settings"))?;
    let remaining = state
        .store
        .count_recovery_codes(&user.id)
        .await
        .map_err(store_err("Failed to load two-factor settings"))?;
    Ok(Json(ApiResponse::success(json!({
        "enabled": cred.as_ref().is_some_and(|c| c.confirmed),
        "setup_pending": cred.as_ref().is_some_and(|c| !c.confirmed),
        "recovery_codes_remaining": remaining,
    }))))
}

#[derive(Deserialize)]
pub struct PasswordRequest {
    pub password: String,
}

pub async fn setup(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PasswordRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    let key = client_key(&state, peer, &headers);
    check_budget(&state, key)?;
    check_password(&state, &user, req.password, key).await?;

    let secret = totp::generate_secret();
    let sealed = state.secrets.seal(&secret, &secret_context(&user.id));
    match state
        .store
        .begin_totp_setup(&user.id, &sealed, &Utc::now())
        .await
    {
        Ok(()) => {}
        Err(Error::AlreadyExists) => {
            return Err(ApiError::conflict(
                "Two-factor authentication is already enabled; disable it first",
            ));
        }
        Err(e) => return Err(store_err("Failed to start setup")(e)),
    }
    Ok(Json(ApiResponse::success(json!({
        "secret": secret,
        "otpauth_uri": totp::otpauth_uri(ISSUER, &user.username, &secret),
    }))))
}

#[derive(Deserialize)]
pub struct CodeRequest {
    pub code: String,
}

pub async fn enable(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CodeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    let key = client_key(&state, peer, &headers);
    check_budget(&state, key)?;

    let pending = state
        .store
        .get_totp(&user.id)
        .await
        .map_err(store_err("Failed to load two-factor settings"))?
        .filter(|c| !c.confirmed)
        .ok_or_else(|| {
            ApiError::conflict("No two-factor setup in progress; start with /user/2fa/setup")
        })?;

    let step = totp::step_at(Utc::now().timestamp());
    let secret = plain_secret(&state, &user.id, &pending).await?;
    let Some(matched) = totp::verify(&secret, &req.code, step, 0) else {
        state.login_limits.failures.record(key, Instant::now());
        return Err(ApiError::bad_request("That code is not valid"));
    };
    let codes = totp::generate_recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| totp::hash_recovery_code(c)).collect();
    let confirmed = state
        .store
        .confirm_totp(&user.id, matched, &Utc::now(), &hashes)
        .await
        .map_err(store_err("Failed to enable two-factor authentication"))?;
    if !confirmed {
        return Err(ApiError::conflict("No two-factor setup in progress"));
    }
    Ok(Json(ApiResponse::success(json!({
        "enabled": true,
        "recovery_codes": codes,
    }))))
}

#[derive(Deserialize)]
pub struct PasswordAndCode {
    pub password: String,
    /// An app code or a recovery code.
    pub code: String,
}

/// Password + a second-factor value, for changes to the two-factor setup itself.
async fn reauthenticate(
    state: &Arc<AppState>,
    user: &User,
    req: PasswordAndCode,
    key: ClientKey,
) -> Result<(), ApiError> {
    check_budget(state, key)?;
    let cred = enabled_credential(state, user).await?;
    check_password(state, user, req.password, key).await?;
    if !verify_second_factor(state, &user.id, &cred, &req.code).await? {
        state.login_limits.failures.record(key, Instant::now());
        return Err(ApiError::forbidden("That code is not valid"));
    }
    Ok(())
}

pub async fn disable(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PasswordAndCode>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    let key = client_key(&state, peer, &headers);
    reauthenticate(&state, &user, req, key).await?;
    state
        .store
        .disable_totp(&user.id)
        .await
        .map_err(store_err("Failed to disable two-factor authentication"))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn regenerate_recovery_codes(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<PasswordAndCode>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    let key = client_key(&state, peer, &headers);
    reauthenticate(&state, &user, req, key).await?;
    let codes = totp::generate_recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| totp::hash_recovery_code(c)).collect();
    state
        .store
        .replace_recovery_codes(&user.id, &hashes)
        .await
        .map_err(store_err("Failed to store recovery codes"))?;
    Ok(Json(ApiResponse::success(json!({"recovery_codes": codes}))))
}
