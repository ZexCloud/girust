//! Forking (`/repos/{id}/forks`): a copy of a repository that its maker owns.
//!
//! A fork is a bare clone of the *reachable* history (`--no-local`, so objects that are only
//! lying around unreferenced in the original never come along), kept in the maker's namespace,
//! public if the original is public and private otherwise. It remembers its parent so that pull
//! requests can be opened from it (see `tracker.rs`). Only someone who can read the original can
//! fork it; a private repository looks like a missing one to everyone else.

use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::RequirePrincipal;
use crate::server::AppState;
use crate::server::content::auth::{OptionalAuth, check_content_access};
use crate::server::git::process::{calculate_repo_size, repo_path};
use crate::server::response::{ApiError, ApiResponse};
use crate::server::user::access::{
    check_repo_permission, require_namespace_permission, resolve_namespace_id,
};
use crate::server::validation::validate_repo_name;
use crate::types::{Permission, Repo};

/// Longest a copy may take.
const CLONE_TIMEOUT: Duration = Duration::from_secs(600);

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/repos/{id}/forks", get(list).post(create))
}

fn store_err(what: &'static str) -> impl Fn(crate::error::Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

#[derive(Deserialize)]
struct ForkReq {
    /// The name of the fork; default: the name of the original.
    name: Option<String>,
    /// The namespace to put it in; default: the caller's own.
    namespace: Option<String>,
}

#[derive(Serialize)]
struct ForkView {
    id: String,
    name: String,
    owner: String,
    description: Option<String>,
    public: bool,
    created_at: Timestamp,
    /// The caller may push to it (so can open a pull request from it).
    can_write: bool,
}

async fn view(state: &Arc<AppState>, repo: Repo, can_write: bool) -> Option<ForkView> {
    let ns = state
        .store
        .get_namespace(&repo.namespace_id)
        .await
        .ok()
        .flatten()?;
    Some(ForkView {
        id: repo.id,
        name: repo.name,
        owner: ns.name,
        description: repo.description,
        public: repo.public,
        created_at: repo.created_at,
        can_write,
    })
}

async fn create(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<ForkReq>,
) -> Result<impl IntoResponse, ApiError> {
    let store = state.store.as_ref();
    let principal = &auth.principal;
    state.guards.disk_ok()?;

    // a repository the caller cannot read is a 404, like everywhere else
    let source = store
        .get_repo_by_id(&id)
        .await
        .map_err(store_err("Failed to load the repository"))?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    let readable = auth.token.scope_allows(&source.id, Permission::REPO_READ)
        && (source.publicly_readable()
            || check_repo_permission(store, principal, &source, Permission::REPO_READ).await?);
    if !readable {
        return Err(ApiError::not_found("Repository not found"));
    }

    let name = req.name.clone().unwrap_or_else(|| source.name.clone());
    validate_repo_name(&name)?;
    let ns_id = resolve_namespace_id(store, principal, req.namespace.as_deref()).await?;
    require_namespace_permission(store, principal, &ns_id, Permission::NAMESPACE_WRITE).await?;
    if store
        .get_repo(&ns_id, &name)
        .await
        .map_err(store_err("Failed to check the name"))?
        .is_some()
    {
        return Err(ApiError::conflict(
            "That namespace already has a repository with this name; choose another name for the fork",
        ));
    }
    let namespace = store
        .get_namespace(&ns_id)
        .await
        .map_err(store_err("Failed to load the namespace"))?
        .ok_or_else(|| ApiError::not_found("Namespace not found"))?;
    if crate::server::git::handlers::storage_limit_reached(&state, &namespace).await {
        return Err(ApiError::forbidden(
            "This namespace has reached its storage limit",
        ));
    }

    let now = Timestamp::now();
    let fork = Repo {
        id: Uuid::new_v4().to_string(),
        namespace_id: ns_id,
        name,
        description: source.description.clone(),
        public: source.public,
        taken_down: false,
        folder_id: None,
        size_bytes: 0,
        last_push_at: None,
        created_at: now,
        updated_at: now,
    };
    match store.create_repo(&fork).await {
        Ok(()) => {}
        Err(crate::error::Error::LimitExceeded(msg)) => {
            return Err(ApiError::forbidden(format!(
                "Repository limit reached: {msg}"
            )));
        }
        Err(e) => return Err(ApiError::from_store(e, "Failed to create the fork")),
    }

    let from = repo_path(&state.data_dir, &source.namespace_id, &source.name);
    let to = repo_path(&state.data_dir, &fork.namespace_id, &fork.name);
    let copied = {
        let _slot = state.guards.git_slot().await?;
        copy_repository(&from, &to).await
    };
    if let Err(e) = copied {
        tracing::warn!(error = %e, "fork failed");
        let _ = store.delete_repo(&fork.id).await;
        let _ = tokio::fs::remove_dir_all(&to).await;
        return Err(ApiError::internal("The repository could not be copied"));
    }
    if let Err(e) = store.set_fork_parent(&fork.id, &source.id).await {
        let _ = store.delete_repo(&fork.id).await;
        let _ = tokio::fs::remove_dir_all(&to).await;
        return Err(ApiError::from_store(e, "Failed to record the fork"));
    }
    if let Ok(size) = calculate_repo_size(&to).await {
        let _ = store.update_repo_size(&fork.id, size).await;
    }
    let out = view(&state, fork, true)
        .await
        .ok_or_else(|| ApiError::internal("Failed to describe the fork"))?;
    Ok((StatusCode::CREATED, Json(ApiResponse::success(out))))
}

/// `git clone --bare --no-local`, then forget where it came from.
async fn copy_repository(from: &std::path::Path, to: &std::path::Path) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| e.to_string())?;
    }
    let run = |args: Vec<std::ffi::OsString>| async move {
        let out = tokio::process::Command::new("git")
            .args(&args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    };
    tokio::time::timeout(CLONE_TIMEOUT, async {
        run(vec![
            "clone".into(),
            "--bare".into(),
            "--no-local".into(),
            "--quiet".into(),
            from.into(),
            to.into(),
        ])
        .await?;
        // the clone remembers the original's path as `origin`: never keep an internal path around
        run(vec![
            "-C".into(),
            to.into(),
            "remote".into(),
            "remove".into(),
            "origin".into(),
        ])
        .await
    })
    .await
    .map_err(|_| "the copy took too long".to_string())?
}

async fn list(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let source = state
        .store
        .get_repo_by_id(&id)
        .await
        .map_err(store_err("Failed to load the repository"))?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    check_content_access(&state, &auth, &source).await?;
    let ids = state
        .store
        .list_fork_ids(&source.id)
        .await
        .map_err(store_err("Failed to list forks"))?;
    let mut out = Vec::new();
    for fid in ids {
        let Ok(Some(fork)) = state.store.get_repo_by_id(&fid).await else {
            continue;
        };
        // only forks the caller may read
        if check_content_access(&state, &auth, &fork).await.is_err() {
            continue;
        }
        let can_write = match (&auth.principal, &auth.token) {
            (Some(p), Some(t)) => {
                t.scope_allows(&fork.id, Permission::REPO_WRITE)
                    && check_repo_permission(state.store.as_ref(), p, &fork, Permission::REPO_WRITE)
                        .await
                        .unwrap_or(false)
            }
            _ => false,
        };
        if let Some(v) = view(&state, fork, can_write).await {
            out.push(v);
        }
    }
    Ok(Json(ApiResponse::success(out)))
}
