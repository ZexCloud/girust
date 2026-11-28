//! SSH key management for the authenticated user.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get},
};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::RequirePrincipal;
use crate::auth::ssh::parse_public_key;
use crate::error::Error;
use crate::server::AppState;
use crate::server::response::{ApiError, ApiResponse};
use crate::types::SshKey;

const MAX_KEYS_PER_USER: usize = 50;
const MAX_TITLE_CHARS: usize = 100;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/user/keys", get(list_keys).post(add_key))
        .route("/user/keys/{id}", get(get_key))
        .route("/user/keys/{id}", delete(delete_key))
}

fn store_err(what: &'static str) -> impl Fn(Error) -> ApiError {
    move |e| {
        tracing::error!("{what}: {e}");
        ApiError::internal(what)
    }
}

async fn current_user_id(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
) -> Result<String, ApiError> {
    state
        .store
        .get_user_by_principal_id(&auth.principal.id)
        .await
        .map_err(store_err("Failed to load user"))?
        .map(|u| u.id)
        .ok_or_else(|| ApiError::not_found("This principal has no user account"))
}

pub async fn list_keys(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let user_id = current_user_id(&state, &auth).await?;
    let keys = state
        .store
        .list_user_ssh_keys(&user_id)
        .await
        .map_err(store_err("Failed to list keys"))?;
    Ok(Json(ApiResponse::success(keys)))
}

#[derive(Deserialize)]
pub struct AddKeyRequest {
    /// Free-form label; defaults to the key's own comment.
    pub title: Option<String>,
    /// One OpenSSH public key line.
    pub key: String,
}

pub async fn add_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<AddKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user_id = current_user_id(&state, &auth).await?;
    let parsed = parse_public_key(&req.key).map_err(ApiError::bad_request)?;

    let title = req
        .title
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| parsed.comment.clone());
    if title.is_empty() {
        return Err(ApiError::bad_request(
            "A title is required (the key has no comment)",
        ));
    }
    if title.chars().count() > MAX_TITLE_CHARS || title.chars().any(char::is_control) {
        return Err(ApiError::bad_request(format!(
            "Title must be at most {MAX_TITLE_CHARS} characters without control characters"
        )));
    }

    let existing = state
        .store
        .list_user_ssh_keys(&user_id)
        .await
        .map_err(store_err("Failed to list keys"))?;
    if existing.len() >= MAX_KEYS_PER_USER {
        return Err(ApiError::bad_request(format!(
            "You can have at most {MAX_KEYS_PER_USER} SSH keys"
        )));
    }

    let key = SshKey {
        id: Uuid::new_v4().to_string(),
        user_id,
        title,
        key_type: parsed.key_type,
        public_key: parsed.public_key,
        fingerprint_sha256: parsed.fingerprint,
        created_at: Utc::now(),
        last_used_at: None,
        expires_at: None,
    };
    match state.store.create_ssh_key(&key).await {
        Ok(()) => {}
        // the same key may belong to only one account, so this does not say whose
        Err(Error::AlreadyExists) => {
            return Err(ApiError::conflict("This key is already in use"));
        }
        Err(e) => return Err(store_err("Failed to save key")(e)),
    }
    Ok((StatusCode::CREATED, Json(ApiResponse::success(key))))
}

/// Looks the key up and hides keys of other users behind a 404.
async fn own_key(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    id: &str,
) -> Result<SshKey, ApiError> {
    let user_id = current_user_id(state, auth).await?;
    state
        .store
        .get_ssh_key(id)
        .await
        .map_err(store_err("Failed to load key"))?
        .filter(|k| k.user_id == user_id)
        .ok_or_else(|| ApiError::not_found("Key not found"))
}

pub async fn get_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(ApiResponse::success(
        own_key(&state, &auth, &id).await?,
    )))
}

pub async fn delete_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let key = own_key(&state, &auth, &id).await?;
    state
        .store
        .delete_ssh_key(&key.id)
        .await
        .map_err(store_err("Failed to delete key"))?;
    Ok(StatusCode::NO_CONTENT)
}
