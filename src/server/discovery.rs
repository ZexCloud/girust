//! Endpoints made for the web interface (and any other client that browses by name):
//! resolving `owner/name`, a person's or organisation's profile, and the public "explore" list.
//!
//! None of them widen access: a repository is visible exactly when the content API would show it
//! (public, or the caller may read it), and anything else is a plain 404 (a private repository and
//! a missing one are indistinguishable, so names cannot be probed).

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::IntoResponse,
    routing::get,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::server::AppState;
use crate::server::content::auth::OptionalAuth;
use crate::server::content::git_ops;
use crate::server::content::handlers::repo_path;
use crate::server::response::{ApiError, ApiResponse, PaginatedResponse};
use crate::server::user::access::check_repo_permission;
use crate::types::{IssueFilter, Permission, Repo};

const PAGE: usize = 30;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/lookup/{owner}/{name}", get(lookup))
        .route("/profiles/{name}", get(profile))
        .route("/explore/repos", get(explore))
}

fn store_err(what: &'static str) -> impl Fn(crate::error::Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

#[derive(Serialize)]
struct Owner {
    name: String,
    /// Free-form name of the person; empty for a namespace that is not a user.
    display_name: String,
    /// True for a person's own namespace.
    is_user: bool,
}

#[derive(Serialize)]
struct Viewer {
    can_read: bool,
    can_write: bool,
    can_admin: bool,
}

/// May `auth` read this repository? (Same rule as the content API.)
async fn can_read(
    state: &Arc<AppState>,
    auth: &OptionalAuth,
    repo: &Repo,
) -> Result<bool, ApiError> {
    if repo.publicly_readable() {
        return Ok(true);
    }
    let Some(principal) = &auth.principal else {
        return Ok(false);
    };
    if let Some(token) = &auth.token
        && !token.scope_allows(&repo.id, Permission::REPO_READ)
    {
        return Ok(false);
    }
    check_repo_permission(state.store.as_ref(), principal, repo, Permission::REPO_READ).await
}

async fn can(
    state: &Arc<AppState>,
    auth: &OptionalAuth,
    repo: &Repo,
    perm: Permission,
) -> Result<bool, ApiError> {
    let Some(principal) = &auth.principal else {
        return Ok(false);
    };
    if let Some(token) = &auth.token
        && !token.scope_allows(&repo.id, perm)
    {
        return Ok(false);
    }
    check_repo_permission(state.store.as_ref(), principal, repo, perm).await
}

async fn owner_of(state: &Arc<AppState>, name: &str) -> Result<Owner, ApiError> {
    let user = state
        .store
        .get_user_by_username(name)
        .await
        .map_err(store_err("Failed to load user"))?;
    Ok(Owner {
        name: name.to_string(),
        display_name: user
            .as_ref()
            .map(|u| u.display_name.clone())
            .unwrap_or_default(),
        is_user: user.is_some(),
    })
}

/// What the repository on disk looks like; plain data, so no git object is held across an await.
struct GitSummary {
    empty: bool,
    default_branch: Option<String>,
    branches: usize,
    tags: usize,
}

fn git_summary(path: &std::path::Path) -> GitSummary {
    let Ok(repo) = git_ops::open_repo(path) else {
        return GitSummary {
            empty: true,
            default_branch: None,
            branches: 0,
            tags: 0,
        };
    };
    let branches = repo
        .branches(Some(git2::BranchType::Local))
        .map(|b| b.flatten().count())
        .unwrap_or(0);
    let tags = repo.tag_names(None).map(|t| t.len()).unwrap_or(0);
    let empty = repo.head().is_err();
    GitSummary {
        empty,
        default_branch: if empty {
            None
        } else {
            git_ops::get_default_branch(&repo)
        },
        branches,
        tags,
    }
}

#[derive(Serialize)]
struct LookupResponse {
    repo: Repo,
    owner: Owner,
    viewer: Viewer,
    empty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_branch: Option<String>,
    branches: usize,
    tags: usize,
    open_issues: i64,
    open_pulls: i64,
    /// `owner/name` of the repository this was forked from, if it still exists and the viewer may
    /// see it.
    #[serde(skip_serializing_if = "Option::is_none")]
    forked_from: Option<ForkedFrom>,
    /// Public forks.
    forks: usize,
    /// Set when an administrator has switched the repository off. Only its owner and the
    /// administrators get this far; everyone else gets a 404.
    #[serde(skip_serializing_if = "Option::is_none")]
    takedown: Option<crate::types::Takedown>,
}

#[derive(Serialize)]
struct ForkedFrom {
    owner: String,
    name: String,
}

pub async fn lookup(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path((owner, name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let not_found = || ApiError::not_found("Repository not found");
    let ns = state
        .store
        .get_namespace_by_name(&owner.to_ascii_lowercase())
        .await
        .map_err(store_err("Failed to load namespace"))?
        .ok_or_else(not_found)?;
    let repo = state
        .store
        .get_repo(&ns.id, &name.to_ascii_lowercase())
        .await
        .map_err(store_err("Failed to load repository"))?
        .ok_or_else(not_found)?;
    if repo.taken_down {
        let is_owner = auth
            .principal
            .as_ref()
            .is_some_and(|p| p.primary_namespace_id == repo.namespace_id);
        let is_admin = match &auth.principal {
            Some(p) => state
                .store
                .get_user_by_principal_id(&p.id)
                .await
                .map_err(store_err("Failed to load account"))?
                .is_some_and(|u| u.is_admin && u.is_active),
            None => false,
        };
        if !is_owner && !is_admin {
            return Err(not_found());
        }
        let mut takedown = state
            .store
            .get_takedown(&repo.id)
            .await
            .map_err(store_err("Failed to load the takedown"))?;
        if let Some(t) = takedown.as_mut()
            && !is_admin
        {
            t.taken_by = None; // the owner is told why, not by whom
        }
        let owner = owner_of(&state, &ns.name).await?;
        return Ok(Json(ApiResponse::success(LookupResponse {
            repo,
            owner,
            viewer: Viewer {
                can_read: false,
                can_write: false,
                can_admin: false,
            },
            empty: true,
            default_branch: None,
            branches: 0,
            tags: 0,
            open_issues: 0,
            open_pulls: 0,
            forked_from: None,
            forks: 0,
            takedown,
        })));
    }
    if !can_read(&state, &auth, &repo).await? {
        return Err(not_found());
    }
    let viewer = Viewer {
        can_read: true,
        can_write: can(&state, &auth, &repo, Permission::REPO_WRITE).await?,
        can_admin: can(&state, &auth, &repo, Permission::REPO_ADMIN).await?,
    };
    let owner = owner_of(&state, &ns.name).await?;
    let g = git_summary(&repo_path(&state, &repo.namespace_id, &repo.name));
    let count = |kind: &str| IssueFilter {
        kind: kind.into(),
        ..IssueFilter::default()
    };
    let open_issues = state
        .store
        .count_issues(&repo.id, &count("issue"))
        .await
        .map_err(store_err("Failed to count issues"))?
        .open;
    let open_pulls = state
        .store
        .count_issues(&repo.id, &count("pull"))
        .await
        .map_err(store_err("Failed to count pull requests"))?
        .open;
    let mut forked_from = None;
    if let Some(pid) = state
        .store
        .get_fork_parent(&repo.id)
        .await
        .map_err(store_err("Failed to load fork"))?
        && let Some(parent) = state
            .store
            .get_repo_by_id(&pid)
            .await
            .map_err(store_err("Failed to load fork"))?
        && can_read(&state, &auth, &parent).await?
        && let Some(pns) = state
            .store
            .get_namespace(&parent.namespace_id)
            .await
            .map_err(store_err("Failed to load fork"))?
    {
        forked_from = Some(ForkedFrom {
            owner: pns.name,
            name: parent.name,
        });
    }
    let mut forks = 0;
    for fid in state
        .store
        .list_fork_ids(&repo.id)
        .await
        .map_err(store_err("Failed to count forks"))?
    {
        if let Ok(Some(f)) = state.store.get_repo_by_id(&fid).await
            && f.publicly_readable()
        {
            forks += 1;
        }
    }
    Ok(Json(ApiResponse::success(LookupResponse {
        repo,
        owner,
        viewer,
        empty: g.empty,
        default_branch: g.default_branch,
        branches: g.branches,
        tags: g.tags,
        open_issues,
        open_pulls,
        forked_from,
        forks,
        takedown: None,
    })))
}

#[derive(Deserialize)]
pub struct PageParams {
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

#[derive(Serialize)]
struct ProfileResponse {
    #[serde(flatten)]
    owner: Owner,
    created_at: Timestamp,
    repos: Vec<Repo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
    has_more: bool,
}

pub async fn profile(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path(name): Path<String>,
    Query(params): Query<PageParams>,
) -> Result<impl IntoResponse, ApiError> {
    let ns = state
        .store
        .get_namespace_by_name(&name.to_ascii_lowercase())
        .await
        .map_err(store_err("Failed to load namespace"))?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    let rows = state
        .store
        .list_repos(
            &ns.id,
            params.cursor.as_deref().unwrap_or(""),
            PAGE as i32 + 1,
        )
        .await
        .map_err(store_err("Failed to list repositories"))?;
    let has_more = rows.len() > PAGE;
    let rows: Vec<Repo> = rows.into_iter().take(PAGE).collect();
    let next_cursor = if has_more {
        rows.last().map(|r| r.name.clone())
    } else {
        None
    };
    let mut repos = Vec::new();
    for r in rows {
        if can_read(&state, &auth, &r).await? {
            repos.push(r);
        }
    }
    let owner = owner_of(&state, &ns.name).await?;
    Ok(Json(ApiResponse::success(ProfileResponse {
        owner,
        created_at: ns.created_at,
        repos,
        next_cursor,
        has_more,
    })))
}

#[derive(Serialize)]
struct ExploreItem {
    #[serde(flatten)]
    repo: Repo,
    owner: String,
}

pub async fn explore(
    _auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Query(params): Query<PageParams>,
) -> Result<impl IntoResponse, ApiError> {
    let q = params.q.as_deref().unwrap_or("").trim();
    let rows = state
        .store
        .list_public_repos(q, params.cursor.as_deref().unwrap_or(""), PAGE as i32 + 1)
        .await
        .map_err(store_err("Failed to list repositories"))?;
    let has_more = rows.len() > PAGE;
    let rows: Vec<_> = rows.into_iter().take(PAGE).collect();
    let next_cursor = if has_more {
        rows.last()
            .map(|(r, _, activity)| format!("{activity}\t{}", r.id))
    } else {
        None
    };
    let items: Vec<ExploreItem> = rows
        .into_iter()
        .map(|(repo, owner, _)| ExploreItem { repo, owner })
        .collect();
    Ok(Json(PaginatedResponse::new(items, next_cursor, has_more)))
}
