//! First-run setup: until the first account exists, the web app offers a short setup that makes the
//! first administrator and chooses who may sign up. The proof that the person is the one who runs
//! the server is the bootstrap admin token (printed at first start and kept in `<data_dir>/.admin_token`).
//!
//! The choices are stored in the database (`instance_settings`) and take precedence over
//! `server.toml` for the keys they name. The Admin page changes them later.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;

use crate::auth::{RequireAdmin, TokenGenerator, parse_token};
use crate::config::EmailVerification;
use crate::server::AppState;
use crate::server::accounts::{LoginRequest, create_user_core, login_core, store_err};
use crate::server::ratelimit::{ClientKey, client_ip};
use crate::server::response::{ApiError, ApiResponse};
use crate::server::web_login::session_response;

pub const KEY_SIGNUP: &str = "signup";
pub const KEY_EMAIL_VERIFICATION: &str = "email_verification";

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/setup", post(setup))
}

/// Whether the first-run setup is still to be done (no account exists yet). Cheap: once an
/// account exists the answer is remembered.
pub async fn needed(state: &AppState) -> bool {
    if state.account_exists.load(Ordering::Relaxed) {
        return false;
    }
    match state.store.has_any_user().await {
        Ok(false) => true,
        Ok(true) => {
            state.account_exists.store(true, Ordering::Relaxed);
            false
        }
        // not knowing is not a reason to offer to make an administrator
        Err(_) => false,
    }
}

/// Applies what was saved in the database (called once at start-up).
pub async fn apply_saved(state: &AppState) {
    if let Ok(Some(v)) = state.store.get_instance_setting(KEY_SIGNUP).await {
        state.set_signup_open(v == "open");
    }
    if let Ok(Some(v)) = state
        .store
        .get_instance_setting(KEY_EMAIL_VERIFICATION)
        .await
        && let Ok(mode) = v.parse::<EmailVerification>()
    {
        state.set_email_verification(mode);
    }
}

/// Checks and saves a choice of sign-up and email policy, and applies it at once.
pub async fn save_policy(
    state: &AppState,
    signup: &str,
    email_verification: &str,
) -> Result<(), ApiError> {
    if !matches!(signup, "open" | "closed") {
        return Err(ApiError::bad_request("signup is \"open\" or \"closed\""));
    }
    let mode: EmailVerification = email_verification
        .parse()
        .map_err(|_| ApiError::bad_request("email_verification is off, optional or required"))?;
    if mode.sends_mail() && state.mailer.is_none() {
        return Err(ApiError::bad_request(
            "Email confirmation needs mail delivery: set [smtp] (or mail_outbox_dir) in server.toml and restart",
        ));
    }
    let store = store_err("Failed to save the settings");
    state
        .store
        .set_instance_setting(KEY_SIGNUP, signup)
        .await
        .map_err(&store)?;
    state
        .store
        .set_instance_setting(KEY_EMAIL_VERIFICATION, mode.as_str())
        .await
        .map_err(store)?;
    state.set_signup_open(signup == "open");
    state.set_email_verification(mode);
    Ok(())
}

#[derive(Deserialize)]
pub struct SetupRequest {
    /// The bootstrap admin token.
    pub token: String,
    pub username: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default = "closed")]
    pub signup: String,
    #[serde(default = "off")]
    pub email_verification: String,
}

fn closed() -> String {
    "closed".into()
}
fn off() -> String {
    "off".into()
}

/// `POST /setup`: makes the first administrator, saves the sign-up choice and signs the browser in.
pub async fn setup(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SetupRequest>,
) -> Result<Response, ApiError> {
    if !needed(&state).await {
        return Err(
            ApiError::conflict("This server is already set up. Sign in instead.")
                .with_code("already_set_up"),
        );
    }
    // guessing the token is rate limited like guessing a password
    let ip = client_ip(peer, &headers, &state.trusted_proxies);
    let key = ClientKey::from_ip(ip);
    let now = std::time::Instant::now();
    let too_many = |wait| ApiError::too_many_requests("Too many attempts, try again later", wait);
    state
        .login_limits
        .failures
        .check(key, now)
        .map_err(too_many)?;
    state
        .login_limits
        .attempts
        .check_and_record(key, now)
        .map_err(too_many)?;
    if !token_is_the_admin_token(&state, req.token.trim()).await {
        state.login_limits.failures.record(key, now);
        return Err(ApiError::unauthorized(
            "That is not this server's admin token. It is in the server's start-up log and in the file .admin_token in its data directory.",
        )
        .with_code("bad_setup_token"));
    }

    // one setup at a time, and never a second administrator through this door
    let _one = state.setup_lock.lock().await;
    if !needed(&state).await {
        return Err(
            ApiError::conflict("This server is already set up. Sign in instead.")
                .with_code("already_set_up"),
        );
    }
    // validate the policy before creating anything, so a mistake leaves the server set-up-able
    if !matches!(req.signup.as_str(), "open" | "closed") {
        return Err(ApiError::bad_request("signup is \"open\" or \"closed\""));
    }
    if req.email_verification.parse::<EmailVerification>().is_err() {
        return Err(ApiError::bad_request(
            "email_verification is off, optional or required",
        ));
    }
    if req
        .email_verification
        .parse::<EmailVerification>()
        .is_ok_and(|m| m.sends_mail())
        && state.mailer.is_none()
    {
        return Err(ApiError::bad_request(
            "Email confirmation needs mail delivery: set [smtp] (or mail_outbox_dir) in server.toml and restart",
        ));
    }
    let user = create_user_core(
        &state,
        req.username.trim().to_lowercase(),
        &req.email,
        &req.display_name,
        req.password.clone(),
        true,
        true,
    )
    .await?;
    state.account_exists.store(true, Ordering::Relaxed);
    save_policy(&state, &req.signup, &req.email_verification).await?;
    tracing::info!("setup: created the first administrator {}", user.username);
    let login = login_core(
        &state,
        peer,
        &headers,
        LoginRequest {
            login: user.username,
            password: req.password,
            otp: None,
        },
    )
    .await?;
    let mut resp = session_response(&state, login);
    *resp.status_mut() = StatusCode::CREATED;
    Ok(resp)
}

async fn token_is_the_admin_token(state: &Arc<AppState>, raw: &str) -> bool {
    let Ok((lookup, _)) = parse_token(raw) else {
        return false;
    };
    let Ok(Some(token)) = state.store.get_token_by_lookup(&lookup).await else {
        return false;
    };
    token.is_admin
        && TokenGenerator::new()
            .verify(raw, &token.token_hash)
            .unwrap_or(false)
}

fn settings_json(state: &AppState) -> serde_json::Value {
    serde_json::json!({
        "signup": if state.signup_open() { "open" } else { "closed" },
        "email_verification": state.email_verification().as_str(),
        "mail": state.mailer.is_some(),
        "public_url": state.public_base_url,
    })
}

/// `GET /admin/instance`: the settings an administrator can change from the web app.
pub async fn admin_get(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    Json(ApiResponse::success(settings_json(&state)))
}

#[derive(Deserialize)]
pub struct PolicyRequest {
    pub signup: String,
    pub email_verification: String,
}

/// `PUT /admin/instance`: who may sign up and what is done about email addresses. Applies at once
/// and survives restarts (it is stored in the database and wins over `server.toml`).
pub async fn admin_put(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<PolicyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    save_policy(&state, &req.signup, &req.email_verification).await?;
    Ok(Json(ApiResponse::success(settings_json(&state))))
}
