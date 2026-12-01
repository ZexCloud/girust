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
    routing::{get, post, put},
};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;

use crate::auth::RequirePrincipal;
use crate::auth::password::verify_password_async;
use crate::auth::secretbox::SecretBox;
use crate::auth::totp;
use crate::error::Error;
use crate::server::AppState;
use crate::server::account_mail::limit_public_attempt;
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
        .route("/user/2fa/token-policy", put(set_token_policy))
        .route("/auth/token/unlock", post(unlock_token))
}

/// True if `input` looks like an app code (six digits) rather than a recovery code.
fn is_app_code(input: &str) -> bool {
    input.len() == totp::DIGITS as usize && input.bytes().all(|b| b.is_ascii_digit())
}

/// While a user has two-factor authentication on, changes to the things that grant access (SSH
/// keys, deploy keys, the email address, the password) need a *signed-in session*, which has
/// necessarily passed the second factor at login, and not a plain API token. Otherwise a stolen
/// API token could register its own SSH key and keep access for good. Users without two-factor,
/// and principals without a user account, are not affected.
pub(crate) async fn require_session_if_two_factor(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
) -> Result<(), ApiError> {
    let Some(user) = state
        .store
        .get_user_by_principal_id(&auth.principal.id)
        .await
        .map_err(store_err("Failed to load user"))?
    else {
        return Ok(());
    };
    let on = state
        .store
        .get_totp(&user.id)
        .await
        .map_err(store_err("Failed to load two-factor settings"))?
        .is_some_and(|c| c.confirmed);
    if !on {
        return Ok(());
    }
    let sessions = state
        .store
        .list_user_login_sessions(&user.id)
        .await
        .map_err(store_err("Failed to load sessions"))?;
    if sessions.iter().any(|s| s.token_id == auth.token.id) {
        return Ok(());
    }
    Err(ApiError::forbidden(
        "Two-factor authentication is on: this needs a signed-in session (log in with your password and code), not an API token",
    )
    .with_code("session_required"))
}

/// What the secret is bound to when sealed, so it cannot be moved to another user's row.
pub fn secret_context(user_id: &str) -> String {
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
    let (plain, used_previous) = state
        .secrets
        .open_tracked(&cred.secret, &secret_context(user_id))
        .map_err(|e| {
            tracing::error!(
                "two-factor secret of user {user_id} cannot be opened ({e}); was the secret key changed or lost?"
            );
            ApiError::internal("Two-factor settings could not be read; ask an administrator to reset them")
        })?;
    if used_previous {
        // sealed with the key from before a rotation: seal it again with the current one
        let sealed = state.secrets.seal(&plain, &secret_context(user_id));
        if let Err(e) = state.store.update_totp_secret(user_id, &sealed).await {
            tracing::warn!("could not re-seal a two-factor secret with the current key: {e}");
        }
    }
    Ok(plain)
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
        let step = totp::step_at(Timestamp::now().as_second());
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
            .use_recovery_code(user_id, &totp::hash_recovery_code(input), &Timestamp::now())
            .await
            .map_err(store_err("Failed to check the code"))
    }
}

pub(crate) fn client_key(state: &AppState, peer: SocketAddr, headers: &HeaderMap) -> ClientKey {
    ClientKey::from_ip(client_ip(peer, headers, &state.trusted_proxies))
}

/// Wrong passwords and codes on these endpoints count against the same per-address failure
/// budget as logins, so a stolen session cannot be used to guess either.
pub(crate) fn check_budget(state: &AppState, key: ClientKey) -> Result<(), ApiError> {
    state
        .login_limits
        .failures
        .check(key, Instant::now())
        .map_err(|wait| {
            ApiError::too_many_requests("Too many failed attempts, try again later", wait)
        })
}

pub(crate) async fn check_password(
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
        "token_protection": cred.as_ref().is_some_and(|c| c.confirmed && c.gate_tokens),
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
        .begin_totp_setup(&user.id, &sealed, &Timestamp::now())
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
pub struct EnableRequest {
    pub code: String,
    /// By default, switching two-factor on also revokes the credentials that were issued without
    /// it: other login sessions, API tokens and SSH keys (including deploy keys) of this user.
    /// Set this to keep the API tokens and SSH keys (other sessions are always ended).
    #[serde(default)]
    pub keep_existing_credentials: bool,
}

pub async fn enable(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<EnableRequest>,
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

    let step = totp::step_at(Timestamp::now().as_second());
    let secret = plain_secret(&state, &user.id, &pending).await?;
    let Some(matched) = totp::verify(&secret, &req.code, step, 0) else {
        state.login_limits.failures.record(key, Instant::now());
        return Err(ApiError::bad_request("That code is not valid"));
    };
    let codes = totp::generate_recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| totp::hash_recovery_code(c)).collect();
    let confirmed = state
        .store
        .confirm_totp(&user.id, matched, &Timestamp::now(), &hashes)
        .await
        .map_err(store_err("Failed to enable two-factor authentication"))?;
    if !confirmed {
        return Err(ApiError::conflict("No two-factor setup in progress"));
    }

    // Credentials issued before two-factor existed never passed it. Other sessions always end;
    // API tokens and SSH keys too unless the caller chose to keep them. The token making this
    // request stays, so the user is not logged out of the call that protects them.
    let sessions = state
        .store
        .delete_user_login_tokens(&user.id, Some(&auth.token.id))
        .await
        .map_err(store_err("Failed to end other sessions"))?;
    let (api_tokens, ssh_keys) = if req.keep_existing_credentials {
        (0, 0)
    } else {
        let t = state
            .store
            .delete_principal_api_tokens(&user.principal_id, Some(&auth.token.id))
            .await
            .map_err(store_err("Failed to revoke API tokens"))?;
        let k = state
            .store
            .delete_user_ssh_keys(&user.id)
            .await
            .map_err(store_err("Failed to revoke SSH keys"))?;
        (t, k)
    };
    Ok(Json(ApiResponse::success(json!({
        "enabled": true,
        "recovery_codes": codes,
        "revoked": {"sessions": sessions, "api_tokens": api_tokens, "ssh_keys": ssh_keys},
        "kept_existing_credentials": req.keep_existing_credentials,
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

// ---------------------------------------------------------------------------------------------
// two-factor protection of API tokens (HTTP level)

#[derive(Deserialize)]
pub struct TokenPolicyRequest {
    pub password: String,
    /// An app code or a recovery code.
    pub code: String,
    pub require_otp_for_tokens: bool,
}

/// Switches protection of the user's API tokens on or off. While it is on, every API token of
/// theirs that is not a login session is refused (REST, git, LFS and the content API) until it
/// has been unlocked with a code, and stays unlocked for `token_unlock_minutes`. Needs a signed-in
/// session, the password and a code, like the other changes to the two-factor setup.
pub async fn set_token_policy(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TokenPolicyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    require_session_if_two_factor(&state, &auth).await?;
    let user = current_user(&state, &auth).await?;
    let key = client_key(&state, peer, &headers);
    reauthenticate(
        &state,
        &user,
        PasswordAndCode {
            password: req.password,
            code: req.code,
        },
        key,
    )
    .await?;
    state
        .store
        .set_totp_token_policy(&user.id, req.require_otp_for_tokens)
        .await
        .map_err(store_err("Failed to change the token policy"))?;
    Ok(Json(ApiResponse::success(json!({
        "token_protection": req.require_otp_for_tokens,
        "unlock_window_minutes": state.limits.token_unlock_minutes,
    }))))
}

#[derive(Deserialize)]
pub struct UnlockRequest {
    /// An app code or a recovery code.
    pub code: String,
}

/// Unlocks the API token that makes this request, for `token_unlock_minutes`.
///
/// The token is sent as usual (`Authorization`); it is checked without the token policy, since a
/// locked token has to be able to present itself here. Wrong codes count like wrong codes at
/// login: against the account lockout and the per-address failure budget.
pub async fn unlock_token(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<UnlockRequest>,
) -> Result<impl IntoResponse, ApiError> {
    use crate::auth::{TokenValidationError, extract_token_from_header, validate_token_ungated};

    let key = client_key(&state, peer, &headers);
    check_budget(&state, key)?;
    limit_public_attempt(&state, peer, &headers)?;

    let raw = extract_token_from_header(
        headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok()),
    )
    .map_err(|_| ApiError::unauthorized("Invalid token"))?
    .ok_or_else(|| ApiError::unauthorized("Authentication required"))?;
    let validated = validate_token_ungated(&state, &raw)
        .await
        .map_err(|e| match e {
            TokenValidationError::InternalError => ApiError::internal("Failed to check the token"),
            _ => ApiError::unauthorized("Invalid token"),
        })?;
    let token = validated.token;
    let principal_id = token.principal_id.clone().ok_or_else(|| {
        ApiError::bad_request("This token belongs to no user and has no second factor")
    })?;

    let mut user = state
        .store
        .get_user_by_principal_id(&principal_id)
        .await
        .map_err(store_err("Failed to load user"))?
        .filter(|u| u.is_active)
        .ok_or_else(|| ApiError::unauthorized("Invalid token"))?;
    let cred = state
        .store
        .get_totp(&user.id)
        .await
        .map_err(store_err("Failed to load two-factor settings"))?
        .filter(|c| c.confirmed)
        .ok_or_else(|| {
            ApiError::conflict("Two-factor authentication is not on for this account")
        })?;
    if !cred.gate_tokens {
        return Err(ApiError::conflict(
            "Two-factor protection of API tokens is not switched on for this account",
        ));
    }
    let gate = state
        .store
        .token_gate_state(&token.id, &principal_id)
        .await
        .map_err(store_err("Failed to check the token"))?;
    if gate.is_some_and(|g| g.is_login_session) {
        return Err(ApiError::conflict(
            "A login session passed two-factor authentication when it was created and needs no unlock",
        ));
    }
    let now = Timestamp::now();
    if user.locked_until.is_some_and(|until| until > now) {
        return Err(ApiError::unauthorized("Invalid credentials"));
    }

    if !verify_second_factor(&state, &user.id, &cred, &req.code).await? {
        crate::server::accounts::record_login_failure(&state, &mut user, now).await?;
        state.login_limits.failures.record(key, Instant::now());
        return Err(ApiError::unauthorized("Invalid credentials"));
    }
    let until = now + crate::time::minutes(state.limits.token_unlock_minutes);
    state
        .store
        .unlock_token(&token.id, &until)
        .await
        .map_err(store_err("Failed to unlock the token"))?;
    Ok(Json(ApiResponse::success(json!({"unlocked_until": until}))))
}
