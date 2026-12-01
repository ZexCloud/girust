//! SSH key management: account keys (`/user/keys`) and repository deploy keys
//! (`/repos/{id}/keys`).
//!
//! An account key acts with all of its owner's permissions. A deploy key is limited to ONE
//! repository, read-only or read/write, and never exceeds its owner's permissions (the owner is
//! the user who created it and must be an admin of the repository).

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, patch},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::RequirePrincipal;
use crate::auth::ssh::parse_public_key;
use crate::error::Error;
use crate::server::AppState;
use crate::server::response::{ApiError, ApiResponse};
use crate::server::user::access::check_repo_permission;
use crate::types::{Permission, Repo, SshKey};

/// Account keys per user (deploy keys are not counted).
const MAX_KEYS_PER_USER: usize = 50;
/// Deploy keys per repository.
const MAX_DEPLOY_KEYS_PER_REPO: usize = 50;
const MAX_TITLE_CHARS: usize = 100;
/// The furthest in the future a key expiry may be set.
const MAX_EXPIRY_DAYS: i64 = 3650;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/user/keys", get(list_keys).post(add_key))
        .route("/user/keys/{id}", get(get_key))
        .route("/user/keys/{id}", delete(delete_key))
        .route("/user/keys/{id}", patch(update_key))
        .route(
            "/repos/{id}/keys",
            get(list_deploy_keys).post(add_deploy_key),
        )
        .route("/repos/{id}/keys/{key_id}", delete(delete_deploy_key))
}

fn store_err(what: &'static str) -> impl Fn(Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

/// What API clients see: the key plus, for deploy keys, whether it is read-only.
#[derive(Serialize)]
struct KeyResponse {
    #[serde(flatten)]
    key: SshKey,
    /// Only present on deploy keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    read_only: Option<bool>,
    /// True once `expires_at` has passed; an expired key cannot authenticate.
    expired: bool,
}

impl From<SshKey> for KeyResponse {
    fn from(key: SshKey) -> Self {
        let read_only = key.is_deploy_key().then(|| {
            !key.scope
                .is_some_and(|bits| bits.has(Permission::REPO_WRITE))
        });
        let expired = key.is_expired_at(Utc::now());
        Self {
            key,
            read_only,
            expired,
        }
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

#[derive(Deserialize)]
pub struct AddKeyRequest {
    /// Free-form label; defaults to the key's own comment.
    pub title: Option<String>,
    /// One OpenSSH public key line.
    pub key: String,
    /// Optional expiry (RFC 3339). After it the key can no longer authenticate.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Validates the key text and title shared by account keys and deploy keys.
fn prepare_key(
    title: Option<String>,
    key: &str,
) -> Result<(String, crate::auth::ssh::ParsedKey), ApiError> {
    let parsed = parse_public_key(key).map_err(ApiError::bad_request)?;
    let title = title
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
    Ok((title, parsed))
}

/// An expiry must lie in the future, but not absurdly far (ten years).
fn validate_expiry(expires_at: Option<DateTime<Utc>>) -> Result<Option<DateTime<Utc>>, ApiError> {
    let Some(at) = expires_at else {
        return Ok(None);
    };
    let now = Utc::now();
    if at <= now {
        return Err(ApiError::bad_request("expires_at must be in the future"));
    }
    if at > now + Duration::days(MAX_EXPIRY_DAYS) {
        return Err(ApiError::bad_request(
            "expires_at can be at most 10 years from now",
        ));
    }
    Ok(Some(at))
}

async fn save_key(
    state: &Arc<AppState>,
    key: SshKey,
) -> Result<impl IntoResponse + use<>, ApiError> {
    match state.store.create_ssh_key(&key).await {
        Ok(()) => {}
        // the same key may belong to only one account, so this does not say whose
        Err(Error::AlreadyExists) => {
            return Err(ApiError::conflict("This key is already in use"));
        }
        Err(e) => return Err(store_err("Failed to save key")(e)),
    }
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success(KeyResponse::from(key))),
    ))
}

// ---------------------------------------------------------------------------------------------
// account keys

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
    let keys: Vec<KeyResponse> = keys.into_iter().map(KeyResponse::from).collect();
    Ok(Json(ApiResponse::success(keys)))
}

pub async fn add_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<AddKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    let user_id = current_user_id(&state, &auth).await?;
    let (title, parsed) = prepare_key(req.title, &req.key)?;
    let expires_at = validate_expiry(req.expires_at)?;

    let existing = state
        .store
        .list_user_ssh_keys(&user_id)
        .await
        .map_err(store_err("Failed to list keys"))?;
    if existing.iter().filter(|k| !k.is_deploy_key()).count() >= MAX_KEYS_PER_USER {
        return Err(ApiError::bad_request(format!(
            "You can have at most {MAX_KEYS_PER_USER} SSH keys"
        )));
    }

    save_key(
        &state,
        SshKey {
            id: Uuid::new_v4().to_string(),
            user_id,
            title,
            key_type: parsed.key_type,
            public_key: parsed.public_key,
            fingerprint_sha256: parsed.fingerprint,
            created_at: Utc::now(),
            last_used_at: None,
            expires_at,
            scope_repo_id: None,
            scope: None,
        },
    )
    .await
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
    let key = own_key(&state, &auth, &id).await?;
    Ok(Json(ApiResponse::success(KeyResponse::from(key))))
}

/// `PATCH /user/keys/{id}` with `{"expires_at": "<RFC 3339>"}` sets or extends the expiry,
/// `{"expires_at": null}` removes it. Works for the caller's account keys and deploy keys.
pub async fn update_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Result<impl IntoResponse, ApiError> {
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    let key = own_key(&state, &auth, &id).await?;

    let new_expiry = match body.get("expires_at") {
        None => {
            return Err(ApiError::bad_request(
                "Nothing to update: send expires_at (a date, or null to remove it)",
            ));
        }
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(text)) => {
            let at = DateTime::parse_from_rfc3339(text)
                .map_err(|_| ApiError::bad_request("expires_at must be an RFC 3339 date-time"))?
                .with_timezone(&Utc);
            validate_expiry(Some(at))?
        }
        Some(_) => {
            return Err(ApiError::bad_request(
                "expires_at must be an RFC 3339 date-time or null",
            ));
        }
    };

    state
        .store
        .update_ssh_key_expiry(&key.id, new_expiry)
        .await
        .map_err(store_err("Failed to update key"))?;
    let updated = own_key(&state, &auth, &id).await?;
    Ok(Json(ApiResponse::success(KeyResponse::from(updated))))
}

pub async fn delete_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    let key = own_key(&state, &auth, &id).await?;
    state
        .store
        .delete_ssh_key(&key.id)
        .await
        .map_err(store_err("Failed to delete key"))?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// deploy keys

/// Loads the repository for deploy-key management. Needs admin rights on it; a repository the
/// caller cannot even read looks like a missing one.
async fn repo_for_admin(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    repo_id: &str,
) -> Result<Repo, ApiError> {
    let repo = state
        .store
        .get_repo_by_id(repo_id)
        .await
        .map_err(store_err("Failed to load repository"))?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;

    let store = state.store.as_ref();
    if !check_repo_permission(store, &auth.principal, &repo, Permission::REPO_READ).await? {
        return Err(ApiError::not_found("Repository not found"));
    }
    if !check_repo_permission(store, &auth.principal, &repo, Permission::REPO_ADMIN).await? {
        return Err(ApiError::forbidden(
            "Managing deploy keys needs admin permission on the repository",
        ));
    }
    Ok(repo)
}

pub async fn list_deploy_keys(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(repo_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = repo_for_admin(&state, &auth, &repo_id).await?;
    let keys = state
        .store
        .list_repo_ssh_keys(&repo.id)
        .await
        .map_err(store_err("Failed to list deploy keys"))?;
    let keys: Vec<KeyResponse> = keys.into_iter().map(KeyResponse::from).collect();
    Ok(Json(ApiResponse::success(keys)))
}

#[derive(Deserialize)]
pub struct AddDeployKeyRequest {
    pub title: Option<String>,
    pub key: String,
    /// Optional expiry (RFC 3339), recommended for CI keys.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Read-only unless explicitly set to `false`.
    #[serde(default = "default_true")]
    pub read_only: bool,
}

fn default_true() -> bool {
    true
}

pub async fn add_deploy_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(repo_id): Path<String>,
    Json(req): Json<AddDeployKeyRequest>,
) -> Result<impl IntoResponse, ApiError> {
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    let repo = repo_for_admin(&state, &auth, &repo_id).await?;
    // the key is owned by the creator, so it can never do more than the creator may
    let user_id = current_user_id(&state, &auth).await?;
    let (title, parsed) = prepare_key(req.title, &req.key)?;
    let expires_at = validate_expiry(req.expires_at)?;

    let existing = state
        .store
        .list_repo_ssh_keys(&repo.id)
        .await
        .map_err(store_err("Failed to list deploy keys"))?;
    if existing.len() >= MAX_DEPLOY_KEYS_PER_REPO {
        return Err(ApiError::bad_request(format!(
            "A repository can have at most {MAX_DEPLOY_KEYS_PER_REPO} deploy keys"
        )));
    }

    let scope = if req.read_only {
        Permission::REPO_READ
    } else {
        Permission::REPO_WRITE
    };
    save_key(
        &state,
        SshKey {
            id: Uuid::new_v4().to_string(),
            user_id,
            title,
            key_type: parsed.key_type,
            public_key: parsed.public_key,
            fingerprint_sha256: parsed.fingerprint,
            created_at: Utc::now(),
            last_used_at: None,
            expires_at,
            scope_repo_id: Some(repo.id.clone()),
            scope: Some(scope),
        },
    )
    .await
}

pub async fn delete_deploy_key(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((repo_id, key_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    let repo = repo_for_admin(&state, &auth, &repo_id).await?;
    let key = state
        .store
        .get_ssh_key(&key_id)
        .await
        .map_err(store_err("Failed to load key"))?
        .filter(|k| k.scope_repo_id.as_deref() == Some(repo.id.as_str()))
        .ok_or_else(|| ApiError::not_found("Deploy key not found"))?;
    state
        .store
        .delete_ssh_key(&key.id)
        .await
        .map_err(store_err("Failed to delete key"))?;
    Ok(StatusCode::NO_CONTENT)
}
