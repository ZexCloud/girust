//! Signing in from the web app: the same logins as the token endpoints, delivered as cookies.
//!
//! `POST /web/login` takes exactly what `/auth/login` takes (including `otp`), `POST
//! /web/passkey/finish` what `/auth/passkey/finish` takes, and both go through the very same
//! checks (rate limits, lockout, two-factor, passkey verification). The only difference is the
//! delivery: the session token is set as an `HttpOnly` cookie and is **not** in the response body,
//! so script in the page never sees it. See `auth::web_session` for the cookies and the CSRF proof
//! that changes made by cookie must carry.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use jiff::Timestamp;
use serde_json::json;

use crate::auth::web_session;
use crate::auth::{AuthError, RequirePrincipal};
use crate::server::AppState;
use crate::server::account_mail::new_secret;
use crate::server::accounts::{LoginRequest, LoginResponse, current_user, login_core, store_err};
use crate::server::passkeys::{LoginFinish, passkey_login_core};
use crate::server::response::ApiError;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/web/login", post(web_login))
        .route("/web/passkey/finish", post(web_passkey_finish))
        .route("/web/logout", post(web_logout))
        .route("/web/csrf", get(web_csrf))
        .route("/web/session", get(web_session))
}

fn with_cookies(mut resp: Response, cookies: &[String]) -> Response {
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            resp.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// The response to a successful web sign-in: cookies set, the user in the body, **no token**.
pub(crate) fn session_response(state: &AppState, login: LoginResponse) -> Response {
    let secure = web_session::is_secure(state);
    let max_age = login
        .expires_at
        .duration_since(Timestamp::now())
        .as_secs()
        .max(1);
    let (csrf, _) = new_secret();
    let body = Json(json!({
        "data": {
            "user": login.user,
            "expires_at": login.expires_at,
            "csrf_token": csrf,
        },
        "error": null,
    }));
    with_cookies(
        body.into_response(),
        &[
            web_session::session_cookie(&login.token, max_age, secure),
            web_session::csrf_cookie(&csrf, max_age, secure),
        ],
    )
}

pub async fn web_login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let login = login_core(&state, peer, &headers, req).await?;
    Ok(session_response(&state, login))
}

pub async fn web_passkey_finish(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginFinish>,
) -> Result<Response, ApiError> {
    let login = passkey_login_core(&state, peer, &headers, req).await?;
    Ok(session_response(&state, login))
}

/// Ends the session (the token is deleted, not just forgotten) and clears both cookies.
pub async fn web_logout(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<Response, ApiError> {
    state
        .store
        .delete_token(&auth.token.id)
        .await
        .map_err(store_err("Failed to log out"))?;
    let body = Json(json!({"data": {"logged_out": true}, "error": null}));
    Ok(with_cookies(
        (StatusCode::OK, body).into_response(),
        &web_session::clear_cookies(web_session::is_secure(&state)),
    ))
}

/// A fresh CSRF token (cookie and body), for an app whose CSRF cookie was lost while the session
/// lives. A page on another site can neither read this response nor the cookie.
pub async fn web_csrf(_auth: RequirePrincipal, State(state): State<Arc<AppState>>) -> Response {
    let secure = web_session::is_secure(&state);
    let (csrf, _) = new_secret();
    let body = Json(json!({"data": {"csrf_token": csrf}, "error": null}));
    with_cookies(
        body.into_response(),
        &[web_session::csrf_cookie(&csrf, 30 * 24 * 3600, secure)],
    )
}

/// Who is signed in, for the app's first request. Always 200: `{user: null}` for a visitor with
/// no session (or with a dead one, whose cookies are then cleared), so a signed-out page load does
/// not show up as an error in the browser's console.
pub async fn web_session(
    auth: Result<RequirePrincipal, AuthError>,
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let secure = web_session::is_secure(&state);
    let user = match &auth {
        Ok(a) => current_user(&state, a).await.ok(),
        Err(_) => None,
    };
    let body = Json(json!({"data": {"user": user}, "error": null}));
    let mut resp = body.into_response();
    // a cookie that no longer works is removed rather than sent again and again
    let had_cookie =
        web_session::cookie_value(&headers, web_session::session_cookie_name(secure)).is_some();
    if user.is_none() && had_cookie {
        return with_cookies(resp, &web_session::clear_cookies(secure));
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
