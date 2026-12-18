//! Creating an account yourself (`signup = "open"` in the server configuration).
//!
//! With sign-up closed (the default) these calls answer 403 `signup_disabled` and only
//! administrators create accounts. With it open, anyone can register with a username, an email
//! address and a password, under the same rules as an account an administrator makes (name rules,
//! reserved names, password policy, one account per username and per email). A person cannot make
//! themselves an administrator: the request has no such field. The email is **not verified** yet.
//!
//! Abuse limits: every attempt from one client address counts against an hourly limit (so invalid
//! requests cannot be used to burn CPU on password hashing), and the whole server has a daily cap.
//! See `signups_per_hour_per_client` and `signups_per_day` in `[limits]`.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::json;

use crate::server::AppState;
use crate::server::accounts::{LoginRequest, create_user_core, login_core};
use crate::server::ratelimit::{ClientKey, client_ip};
use crate::server::response::{ApiError, ApiResponse};
use crate::server::web_login::session_response;
use crate::types::User;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/instance", get(instance))
        .route("/auth/register", post(register))
        .route("/web/register", post(web_register))
}

/// What a client may know about this server before signing in.
pub async fn instance(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let setup_needed = crate::server::setup::needed(&state).await;
    Json(ApiResponse::success(json!({
        // no account exists yet: the web app offers the first-run setup
        "setup_needed": setup_needed,
        // the pieces of the configuration that the setup's last page reports on
        "public_url": state.public_base_url.is_some(),
        "https": state.public_base_url.as_deref().is_some_and(|u| u.starts_with("https://")),
        "signup_open": state.signup_open(),
        "email_verification": state.email_verification().as_str(),
        // can this server send mail at all (password reset and confirmation links need it)?
        "mail": state.mailer.is_some(),
    })))
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
}

fn too_many(wait: std::time::Duration) -> ApiError {
    ApiError::too_many_requests("Too many sign-ups, try again later", wait)
}

async fn register_core(
    state: &Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    req: &RegisterRequest,
) -> Result<User, ApiError> {
    if !state.signup_open() {
        return Err(ApiError::forbidden(
            "Sign-up is closed on this server. Ask an administrator for an account.",
        )
        .with_code("signup_disabled"));
    }
    let now = std::time::Instant::now();
    let key = ClientKey::from_ip(client_ip(peer, headers, &state.trusted_proxies));
    state
        .signup_limits
        .per_client
        .check_and_record(key, now)
        .map_err(too_many)?;
    if let Some(day) = &state.signup_limits.per_day {
        day.check_and_record(ClientKey::V4(Ipv4Addr::UNSPECIFIED), now)
            .map_err(too_many)?;
    }

    // account names are lowercase; typing "Alice" gives "alice" rather than an error
    let user = create_user_core(
        state,
        req.username.trim().to_lowercase(),
        &req.email,
        &req.display_name,
        req.password.clone(),
        false,
        false,
    )
    .await?;
    tracing::info!("sign-up: created account {}", user.username);
    // ask for confirmation of the address, in the background: a slow mail server must not make
    // signing up slow, and a failure is not the new person's problem (they can ask again)
    if state.email_verification().sends_mail() && state.mailer.is_some() {
        let background = Arc::clone(state);
        let u = user.clone();
        tokio::spawn(async move {
            if let Err(e) =
                crate::server::account_mail::send_verification_mail(&background, &u).await
            {
                tracing::warn!(
                    "confirmation mail for {} not sent: {}",
                    u.username,
                    e.message
                );
            }
        });
    }
    Ok(user)
}

/// `POST /auth/register`: makes the account and answers with it; sign in separately.
pub async fn register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = register_core(&state, peer, &headers, &req).await?;
    let verification_required =
        state.email_verification() == crate::config::EmailVerification::Required;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success(json!({
            "user": user,
            "verification_required": verification_required,
        }))),
    ))
}

/// `POST /web/register`: makes the account and signs the browser in (the same cookies as
/// `/web/login`; the session token is never in the body).
pub async fn web_register(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Response, ApiError> {
    let user = register_core(&state, peer, &headers, &req).await?;
    if state.email_verification() == crate::config::EmailVerification::Required {
        // no session until the address is confirmed
        return Ok((
            StatusCode::CREATED,
            Json(json!({"data": {"verification_required": true, "email": user.email}, "error": null})),
        )
            .into_response());
    }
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
