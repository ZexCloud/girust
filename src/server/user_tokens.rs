//! Personal access tokens (`/user/tokens`): what a person puts into `git` (user name `x-token`)
//! or a script. A token acts with all of its owner's permissions, can expire, and is shown in
//! full only once, when it is made. Only the owner sees or revokes their tokens.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{RequirePrincipal, TokenGenerator};
use crate::server::AppState;
use crate::server::response::{ApiError, ApiResponse};
use crate::types::Token;

const MAX_TOKENS_PER_USER: usize = 50;
const MAX_NAME_CHARS: usize = 60;
const MAX_EXPIRY_DAYS: i64 = 3650;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/user/tokens", get(list_tokens).post(create_token))
        .route("/user/tokens/{id}", delete(delete_token))
}

#[derive(Serialize)]
struct TokenInfo {
    id: String,
    name: String,
    created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<Timestamp>,
    expired: bool,
}

fn info(t: Token, name: String) -> TokenInfo {
    let expired = t.expires_at.is_some_and(|e| e <= Timestamp::now());
    TokenInfo {
        id: t.id,
        name,
        created_at: t.created_at,
        expires_at: t.expires_at,
        last_used_at: t.last_used_at,
        expired,
    }
}

async fn require_user(state: &Arc<AppState>, auth: &RequirePrincipal) -> Result<(), ApiError> {
    state
        .store
        .get_user_by_principal_id(&auth.principal.id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to load user"))?
        .map(|_| ())
        .ok_or_else(|| ApiError::not_found("This principal has no user account"))
}

pub async fn list_tokens(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    require_user(&state, &auth).await?;
    let rows = state
        .store
        .list_user_api_tokens(&auth.principal.id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to list tokens"))?;
    let out: Vec<TokenInfo> = rows.into_iter().map(|(t, n)| info(t, n)).collect();
    Ok(Json(ApiResponse::success(out)))
}

#[derive(Deserialize)]
pub struct CreateRequest {
    pub name: String,
    /// Days until it stops working; omit for a token that never expires.
    #[serde(default)]
    pub expires_in_days: Option<i64>,
}

#[derive(Serialize)]
struct Created {
    #[serde(flatten)]
    token: TokenInfo,
    /// The secret. Shown only now; only a hash is kept.
    secret: String,
}

pub async fn create_token(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    // creating a credential: while two-factor is on this needs a signed-in session
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    require_user(&state, &auth).await?;

    let name = req.name.trim().to_string();
    if name.is_empty()
        || name.chars().count() > MAX_NAME_CHARS
        || name.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request(format!(
            "The name must be 1 to {MAX_NAME_CHARS} characters, without control characters"
        )));
    }
    let expires_at = match req.expires_in_days {
        None => None,
        Some(d) if (1..=MAX_EXPIRY_DAYS).contains(&d) => {
            Some(Timestamp::now() + crate::time::seconds(d * 86_400))
        }
        Some(_) => {
            return Err(ApiError::bad_request(format!(
                "expires_in_days must be between 1 and {MAX_EXPIRY_DAYS}"
            )));
        }
    };

    let existing = state
        .store
        .list_user_api_tokens(&auth.principal.id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to list tokens"))?;
    if existing.len() >= MAX_TOKENS_PER_USER {
        return Err(ApiError::bad_request(format!(
            "You can have at most {MAX_TOKENS_PER_USER} access tokens"
        )));
    }

    let (raw, lookup, hash) = TokenGenerator::new()
        .generate()
        .map_err(|e| ApiError::from_store(e, "Failed to generate token"))?;
    let token = Token {
        id: Uuid::new_v4().to_string(),
        token_hash: hash,
        token_lookup: lookup,
        is_admin: false,
        principal_id: Some(auth.principal.id.clone()),
        created_at: Timestamp::now(),
        expires_at,
        last_used_at: None,
        scope_repo_id: None,
        scope: None,
    };
    state
        .store
        .create_token(&token)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to create token"))?;
    if let Err(e) = state.store.set_token_name(&token.id, &name).await {
        // never leave an unnamed secret behind that the user was not told about
        let _ = state.store.delete_token(&token.id).await;
        return Err(ApiError::from_store(e, "Failed to name token"));
    }
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success(Created {
            token: info(token, name),
            secret: raw,
        })),
    ))
}

pub async fn delete_token(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_user(&state, &auth).await?;
    // only the owner's own API tokens (never a login session, never someone else's: both are 404)
    let mine = state
        .store
        .list_user_api_tokens(&auth.principal.id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to list tokens"))?;
    if !mine.iter().any(|(t, _)| t.id == id) {
        return Err(ApiError::not_found("Token not found"));
    }
    state
        .store
        .delete_token(&id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to delete token"))?;
    Ok(StatusCode::NO_CONTENT)
}
