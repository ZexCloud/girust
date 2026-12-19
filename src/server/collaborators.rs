//! Sharing a repository with other people (`/repos/{id}/collaborators`).
//!
//! A collaborator is a person given a role on one repository: `read` (see it and clone it),
//! `write` (also push) or `admin` (also change its settings and share it). The owner of the
//! namespace always has full access and is not listed. Only a repository administrator can list,
//! add, change or remove collaborators; anyone can remove **themselves**. A repository the caller
//! may not even read is a plain 404, like everywhere else.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::auth::RequirePrincipal;
use crate::server::AppState;
use crate::server::response::{ApiError, ApiResponse};
use crate::server::user::access::check_repo_permission;
use crate::types::{Permission, Repo, RepoGrant};

/// Collaborators on one repository.
const MAX_COLLABORATORS: usize = 100;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/repos/{id}/collaborators", get(list))
        .route(
            "/repos/{id}/collaborators/{username}",
            axum::routing::put(set).delete(remove),
        )
}

fn store_err(what: &'static str) -> impl Fn(crate::error::Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Read,
    Write,
    Admin,
}

impl Role {
    fn bits(self) -> Permission {
        match self {
            Self::Read => Permission::REPO_READ,
            Self::Write => Permission::REPO_WRITE,
            Self::Admin => Permission::REPO_ADMIN,
        }
    }

    /// The highest role a grant gives (a grant made by the CLI may carry any bits).
    fn of(grant: &RepoGrant) -> Option<Self> {
        let allowed = grant.allow_bits.expand_implied();
        if allowed.has(Permission::REPO_ADMIN) {
            Some(Self::Admin)
        } else if allowed.has(Permission::REPO_WRITE) {
            Some(Self::Write)
        } else if allowed.has(Permission::REPO_READ) {
            Some(Self::Read)
        } else {
            None
        }
    }
}

#[derive(Serialize)]
struct Collaborator {
    username: String,
    display_name: String,
    role: Role,
    added_at: Timestamp,
}

/// The repository, if the caller may read it at all (else 404, as if it did not exist).
async fn visible_repo(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    id: &str,
) -> Result<Repo, ApiError> {
    let not_found = || ApiError::not_found("Repository not found");
    let repo = state
        .store
        .get_repo_by_id(id)
        .await
        .map_err(store_err("Failed to load repository"))?
        .ok_or_else(not_found)?;
    let scoped_out = !auth.token.scope_allows(&repo.id, Permission::REPO_READ);
    if scoped_out
        || !(repo.publicly_readable()
            || check_repo_permission(
                state.store.as_ref(),
                &auth.principal,
                &repo,
                Permission::REPO_READ,
            )
            .await?)
    {
        return Err(not_found());
    }
    Ok(repo)
}

async fn require_admin(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    repo: &Repo,
) -> Result<(), ApiError> {
    let allowed = auth.token.scope_allows(&repo.id, Permission::REPO_ADMIN)
        && check_repo_permission(
            state.store.as_ref(),
            &auth.principal,
            repo,
            Permission::REPO_ADMIN,
        )
        .await?;
    if allowed {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "You need admin access to this repository to manage who can use it",
        ))
    }
}

async fn target_user(
    state: &Arc<AppState>,
    username: &str,
) -> Result<crate::types::User, ApiError> {
    state
        .store
        .get_user_by_username(&username.trim().to_lowercase())
        .await
        .map_err(store_err("Failed to look up user"))?
        .filter(|u| u.is_active)
        .ok_or_else(|| ApiError::not_found("No such user"))
}

pub async fn list(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = visible_repo(&state, &auth, &id).await?;
    require_admin(&state, &auth, &repo).await?;
    let grants = state
        .store
        .list_repo_grants_for_repo(&repo.id)
        .await
        .map_err(store_err("Failed to list collaborators"))?;
    let mut out = Vec::new();
    for g in grants {
        let Some(role) = Role::of(&g) else { continue };
        // people only: a principal that is not a user account (made by the CLI) has no name to show
        if let Some(u) = state
            .store
            .get_user_by_principal_id(&g.principal_id)
            .await
            .map_err(store_err("Failed to look up user"))?
        {
            out.push(Collaborator {
                username: u.username,
                display_name: u.display_name,
                role,
                added_at: g.created_at,
            });
        }
    }
    Ok(Json(ApiResponse::success(out)))
}

#[derive(Deserialize)]
pub struct SetRequest {
    pub role: Role,
}

pub async fn set(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, username)): Path<(String, String)>,
    Json(req): Json<SetRequest>,
) -> Result<impl IntoResponse, ApiError> {
    // changing who has access is a change to credentials, so while two-factor is on it needs a session
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    let repo = visible_repo(&state, &auth, &id).await?;
    require_admin(&state, &auth, &repo).await?;
    let user = target_user(&state, &username).await?;
    let principal = state
        .store
        .get_principal(&user.principal_id)
        .await
        .map_err(store_err("Failed to look up principal"))?
        .ok_or_else(|| ApiError::not_found("No such user"))?;
    if principal.primary_namespace_id == repo.namespace_id {
        return Err(ApiError::bad_request(
            "That person owns this repository already: they have full access",
        ));
    }
    let grants = state
        .store
        .list_repo_grants_for_repo(&repo.id)
        .await
        .map_err(store_err("Failed to list collaborators"))?;
    let existing = grants.iter().find(|g| g.principal_id == principal.id);
    if existing.is_none() && grants.len() >= MAX_COLLABORATORS {
        return Err(ApiError::bad_request(format!(
            "A repository can have at most {MAX_COLLABORATORS} collaborators"
        )));
    }
    let now = Timestamp::now();
    state
        .store
        .upsert_repo_grant(&RepoGrant {
            principal_id: principal.id.clone(),
            repo_id: repo.id.clone(),
            allow_bits: req.role.bits(),
            deny_bits: Permission::default(),
            created_at: existing.map_or(now, |g| g.created_at),
            updated_at: now,
        })
        .await
        .map_err(store_err("Failed to save the collaborator"))?;
    tracing::info!(
        "collaborator: {} now has role {:?} on repository {}",
        user.username,
        req.role,
        repo.id
    );
    Ok((
        if existing.is_some() {
            StatusCode::OK
        } else {
            StatusCode::CREATED
        },
        Json(ApiResponse::success(Collaborator {
            username: user.username,
            display_name: user.display_name,
            role: req.role,
            added_at: existing.map_or(now, |g| g.created_at),
        })),
    ))
}

pub async fn remove(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, username)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = visible_repo(&state, &auth, &id).await?;
    let user = target_user(&state, &username).await?;
    let myself = user.principal_id == auth.principal.id;
    if !myself {
        crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
        require_admin(&state, &auth, &repo).await?;
    }
    let removed = state
        .store
        .delete_repo_grant(&user.principal_id, &repo.id)
        .await
        .map_err(store_err("Failed to remove the collaborator"))?;
    if !removed {
        return Err(ApiError::not_found("That person is not a collaborator"));
    }
    tracing::info!(
        "collaborator: {} removed from repository {}",
        user.username,
        repo.id
    );
    Ok(StatusCode::NO_CONTENT)
}
