use std::sync::Arc;

use axum::{
    Json,
    extract::FromRequestParts,
    http::{StatusCode, header::AUTHORIZATION, request::Parts},
    response::{IntoResponse, Response},
};
use serde_json::json;

use super::helpers::{TokenValidationError, extract_token_from_header, validate_token};
use super::web_session;
use crate::server::AppState;
use crate::types::{Principal, Token};

/// Shown (with `code: token_locked`) when a token needs unlocking with a two-factor code.
pub const TOKEN_LOCKED_MESSAGE: &str = "Two-factor authentication is required for this API token: unlock it with POST /api/v1/auth/token/unlock and a code";

/// Shown (with `code: csrf_failed`) when a cookie-authenticated change lacks the CSRF proof.
pub const CSRF_MESSAGE: &str = "CSRF check failed: a change made with the session cookie must come from the app, from this origin, with the X-CSRF-Token header";

/// An authenticated token (admin or principal)
pub struct AuthToken(pub Token);

/// An admin token specifically
pub struct AdminToken(pub Token);

/// Extractor that requires any valid authentication
pub struct RequireAuth(pub Token);

/// Extractor that requires admin authentication: either the bootstrap admin token, or an ordinary
/// (unscoped) token of an active user whose `is_admin` flag is set. The flag is looked up on every
/// request, so demoting or disabling an admin takes effect immediately.
pub struct RequireAdmin {
    pub token: Token,
    /// The acting user; `None` for the bootstrap admin token (which belongs to no user).
    pub user_id: Option<String>,
    /// The acting user's username; `None` for the bootstrap admin token.
    pub username: Option<String>,
}

/// Extractor that requires principal authentication (non-admin token with principal_id)
pub struct RequirePrincipal {
    pub token: Token,
    pub principal: Principal,
}

#[derive(Debug)]
pub enum AuthError {
    MissingAuth,
    InvalidScheme,
    InvalidToken,
    TokenExpired,
    NotAdmin,
    NotPrincipal,
    ScopedTokenNotAllowed,
    /// An API token that the owner protects with two-factor and has not unlocked.
    TokenLocked,
    /// A state-changing request authenticated by cookie without the proof that the app made it.
    CsrfFailed,
    InternalError,
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            AuthError::MissingAuth => (StatusCode::UNAUTHORIZED, "Authentication required"),
            AuthError::InvalidScheme => (StatusCode::UNAUTHORIZED, "Invalid authorization scheme"),
            AuthError::InvalidToken => (StatusCode::UNAUTHORIZED, "Invalid token"),
            AuthError::TokenExpired => (StatusCode::UNAUTHORIZED, "Token expired"),
            AuthError::NotAdmin => (StatusCode::FORBIDDEN, "Admin access required"),
            AuthError::NotPrincipal => (
                StatusCode::FORBIDDEN,
                "Principal token required for this operation",
            ),
            AuthError::ScopedTokenNotAllowed => (
                StatusCode::FORBIDDEN,
                "Repo-scoped tokens can only be used for git and repository content",
            ),
            AuthError::TokenLocked => (StatusCode::FORBIDDEN, TOKEN_LOCKED_MESSAGE),
            AuthError::CsrfFailed => (StatusCode::FORBIDDEN, CSRF_MESSAGE),
            AuthError::InternalError => {
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
            }
        };

        let mut body = json!({ "data": null, "error": message });
        if message == TOKEN_LOCKED_MESSAGE {
            body["code"] = json!("token_locked");
        } else if message == CSRF_MESSAGE {
            body["code"] = json!("csrf_failed");
        }

        let mut response = (status, Json(body)).into_response();

        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                "WWW-Authenticate",
                "Bearer realm=\"girust\"".parse().unwrap(),
            );
        }

        response
    }
}

impl FromRequestParts<Arc<AppState>> for RequireAuth {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_and_validate_token(parts, state).await?;
        Ok(RequireAuth(token))
    }
}

impl FromRequestParts<Arc<AppState>> for RequireAdmin {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        // (scoped tokens are already refused here)
        let token = extract_and_validate_token(parts, state).await?;

        if token.is_admin {
            return Ok(RequireAdmin {
                token,
                user_id: None,
                username: None,
            });
        }

        let principal_id = token.principal_id.as_ref().ok_or(AuthError::NotAdmin)?;
        let user = state
            .store
            .get_user_by_principal_id(principal_id)
            .await
            .map_err(|_| AuthError::InternalError)?;
        match user {
            Some(u) if u.is_admin && u.is_active => Ok(RequireAdmin {
                user_id: Some(u.id),
                username: Some(u.username),
                token,
            }),
            _ => Err(AuthError::NotAdmin),
        }
    }
}

impl FromRequestParts<Arc<AppState>> for RequirePrincipal {
    type Rejection = AuthError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_and_validate_token(parts, state).await?;

        if token.is_admin {
            return Err(AuthError::NotPrincipal);
        }

        let principal_id = token.principal_id.as_ref().ok_or(AuthError::NotPrincipal)?;

        let principal = state
            .store
            .get_principal(principal_id)
            .await
            .map_err(|_| AuthError::InternalError)?
            .ok_or(AuthError::NotPrincipal)?;

        Ok(RequirePrincipal { token, principal })
    }
}

async fn extract_and_validate_token(
    parts: &mut Parts,
    state: &Arc<AppState>,
) -> Result<Token, AuthError> {
    let auth_header = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    let (raw_token, via_cookie) =
        match extract_token_from_header(auth_header).map_err(|e| match e {
            TokenValidationError::InvalidScheme => AuthError::InvalidScheme,
            TokenValidationError::InvalidToken => AuthError::InvalidToken,
            _ => AuthError::InternalError,
        })? {
            Some(t) => (t, false),
            // no Authorization header: the web app's session cookie, if there is one
            None => {
                let secure = web_session::is_secure(state);
                match web_session::cookie_value(
                    &parts.headers,
                    web_session::session_cookie_name(secure),
                ) {
                    Some(t) => (t, true),
                    None => return Err(AuthError::MissingAuth),
                }
            }
        };

    // A browser attaches cookies by itself, so a change made that way has to prove it came from
    // the app. (An Authorization header is never attached by a browser on its own.)
    if via_cookie
        && !web_session::is_safe_method(&parts.method)
        && web_session::check_csrf(&parts.headers, state).is_err()
    {
        return Err(AuthError::CsrfFailed);
    }

    let validated = validate_token(state, &raw_token, true)
        .await
        .map_err(|e| match e {
            TokenValidationError::InvalidScheme => AuthError::InvalidScheme,
            TokenValidationError::InvalidToken => AuthError::InvalidToken,
            TokenValidationError::TokenExpired => AuthError::TokenExpired,
            TokenValidationError::AdminTokenNotAllowed => AuthError::NotAdmin, // unreachable since allow_admin=true
            TokenValidationError::SecondFactorRequired => AuthError::TokenLocked,
            TokenValidationError::InternalError => AuthError::InternalError,
        })?;

    // the bootstrap admin token is never a cookie session
    if via_cookie && validated.token.is_admin {
        return Err(AuthError::InvalidToken);
    }

    if validated.token.is_scoped() {
        return Err(AuthError::ScopedTokenNotAllowed);
    }

    Ok(validated.token)
}
