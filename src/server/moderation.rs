//! Moderation: reports from users, and the administrators' tools to act on them.
//!
//! * `POST /reports` files a report about a repository, an issue or pull request, or a person.
//!   Only a signed-in person can report, only what they can see, never themselves; there is a cap
//!   on how many reports one person can have open.
//! * The `/admin` routes list the queue, close reports, switch a repository off (a *takedown*:
//!   the data stays, but nobody can read or push to it) or on again, or delete one outright.
//!   Suspending an account is `PATCH /admin/users/{id}` with `is_active: false`.
//!
//! Every admin call is also written to the audit log by the middleware around `/admin`.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post},
};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::json;

use crate::auth::{RequireAdmin, RequirePrincipal};
use crate::server::AppState;
use crate::server::response::{ApiError, ApiResponse, StoreResultExt};
use crate::server::tracker::can_read_repo;
use crate::types::Report;

/// Open reports one person may have at the same time.
pub const MAX_OPEN_REPORTS: usize = 20;
const MAX_DETAILS: usize = 2000;
const MAX_NOTE: usize = 1000;
const MAX_REASON: usize = 500;
/// What a report can be about, as shown to the person filing it.
pub const REPORT_REASONS: &[&str] = &["spam", "abuse", "illegal", "malware", "copyright", "other"];

pub fn router() -> Router<Arc<AppState>> {
    Router::new().route("/reports", post(file_report))
}

pub fn admin_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/reports", get(list_reports))
        .route("/reports/{id}/resolve", post(resolve_report))
        .route("/takedowns", get(list_takedowns))
        .route("/repos/{id}/takedown", post(take_down).delete(restore))
        .route("/repos/{id}", delete(delete_repo))
}

#[derive(Deserialize)]
struct NewReport {
    /// `repo`, `issue` or `user`.
    kind: String,
    #[serde(default)]
    repo_id: Option<String>,
    /// With `kind = "issue"`: the issue or pull request number.
    #[serde(default)]
    number: Option<i64>,
    /// With `kind = "user"`.
    #[serde(default)]
    username: Option<String>,
    reason: String,
    #[serde(default)]
    details: String,
}

async fn file_report(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<NewReport>,
) -> Result<impl IntoResponse, ApiError> {
    let store = state.store.as_ref();
    let me = store
        .get_user_by_principal_id(&auth.principal.id)
        .await
        .api_err("Failed to load account")?
        .filter(|u| u.is_active)
        .ok_or_else(|| ApiError::forbidden("This needs a user account"))?;

    if !REPORT_REASONS.contains(&req.reason.as_str()) {
        return Err(ApiError::bad_request(format!(
            "reason must be one of: {}",
            REPORT_REASONS.join(", ")
        )));
    }
    let details = req.details.trim().to_string();
    if details.chars().count() > MAX_DETAILS {
        return Err(ApiError::bad_request(format!(
            "details can be at most {MAX_DETAILS} characters"
        )));
    }
    // "other" without a word of explanation gives the moderators nothing to go on
    if req.reason == "other" && details.is_empty() {
        return Err(ApiError::bad_request("Say what is wrong"));
    }

    let mut report = Report {
        id: uuid::Uuid::new_v4().to_string(),
        reporter_id: me.id.clone(),
        reporter: me.username.clone(),
        kind: req.kind.clone(),
        repo_id: None,
        user_id: None,
        issue_id: None,
        label: String::new(),
        path: String::new(),
        reason: req.reason.clone(),
        details,
        status: "open".into(),
        note: String::new(),
        resolved_by: None,
        created_at: Timestamp::now(),
        resolved_at: None,
    };

    match req.kind.as_str() {
        "repo" | "issue" => {
            let id = req
                .repo_id
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("repo_id is required"))?;
            let not_found = || ApiError::not_found("Repository not found");
            let repo = store
                .get_repo_by_id(id)
                .await
                .api_err("Failed to load repository")?
                .ok_or_else(not_found)?;
            // what the reporter cannot see does not exist for them
            if !auth
                .token
                .scope_allows(&repo.id, crate::types::Permission::REPO_READ)
                || !can_read_repo(&state, &me, &repo).await
            {
                return Err(not_found());
            }
            if repo.namespace_id == auth.principal.primary_namespace_id {
                return Err(ApiError::bad_request("That is your own repository"));
            }
            let ns = store
                .get_namespace(&repo.namespace_id)
                .await
                .api_err("Failed to load repository")?
                .ok_or_else(not_found)?;
            report.repo_id = Some(repo.id.clone());
            report.label = format!("{}/{}", ns.name, repo.name);
            report.path = format!("/{}/{}", ns.name, repo.name);
            if req.kind == "issue" {
                let number = req
                    .number
                    .ok_or_else(|| ApiError::bad_request("number is required"))?;
                let issue = store
                    .get_issue(&repo.id, number)
                    .await
                    .api_err("Failed to load the thread")?
                    .ok_or_else(|| ApiError::not_found("Not found"))?;
                report.issue_id = Some(issue.id.clone());
                report.label = format!("{}#{}", report.label, issue.number);
                let dir = if issue.kind == "pull" {
                    "pulls"
                } else {
                    "issues"
                };
                report.path = format!("{}/{dir}/{}", report.path, issue.number);
            }
        }
        "user" => {
            let name = req
                .username
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("username is required"))?
                .trim()
                .to_ascii_lowercase();
            let user = store
                .get_user_by_username(&name)
                .await
                .api_err("Failed to load user")?
                .filter(|u| u.is_active)
                .ok_or_else(|| ApiError::not_found("User not found"))?;
            if user.id == me.id {
                return Err(ApiError::bad_request("That is you"));
            }
            report.user_id = Some(user.id.clone());
            report.label = format!("@{}", user.username);
            report.path = format!("/{}", user.username);
        }
        _ => return Err(ApiError::bad_request("kind must be repo, issue or user")),
    }

    let report = store
        .create_report(&report, MAX_OPEN_REPORTS)
        .await
        .api_err("Failed to file the report")?;
    // the reporter does not need the rest; the queue is for administrators
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success(json!({"id": report.id}))),
    ))
}

#[derive(Deserialize)]
struct ListQuery {
    /// `open` (default), `actioned`, `dismissed` or `all`.
    #[serde(default)]
    status: Option<String>,
}

async fn list_reports(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(q): Query<ListQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let status = q.status.as_deref().unwrap_or("open");
    if !["open", "actioned", "dismissed", "all"].contains(&status) {
        return Err(ApiError::bad_request("unknown status"));
    }
    let reports = state
        .store
        .list_reports(status, 200)
        .await
        .api_err("Failed to list reports")?;
    let open = state
        .store
        .count_open_reports()
        .await
        .api_err("Failed to count reports")?;
    Ok(Json(ApiResponse::success(
        json!({"reports": reports, "open": open}),
    )))
}

#[derive(Deserialize)]
struct Resolve {
    /// `actioned` (something was done) or `dismissed` (nothing to do).
    status: String,
    #[serde(default)]
    note: String,
}

async fn resolve_report(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<Resolve>,
) -> Result<impl IntoResponse, ApiError> {
    if req.status != "actioned" && req.status != "dismissed" {
        return Err(ApiError::bad_request(
            "status must be actioned or dismissed",
        ));
    }
    let note = req.note.trim();
    if note.chars().count() > MAX_NOTE {
        return Err(ApiError::bad_request("The note is too long"));
    }
    let report = state
        .store
        .get_report(&id)
        .await
        .api_err("Failed to load the report")?
        .ok_or_else(|| ApiError::not_found("Report not found"))?;
    let done = state
        .store
        .resolve_report(
            &report.id,
            &req.status,
            note,
            admin.user_id.as_deref().unwrap_or(""),
            &Timestamp::now(),
        )
        .await
        .api_err("Failed to close the report")?;
    if !done {
        return Err(ApiError::conflict("That report is already closed"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_takedowns(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let items = state
        .store
        .list_takedowns()
        .await
        .api_err("Failed to list takedowns")?;
    Ok(Json(ApiResponse::success(items)))
}

#[derive(Deserialize)]
struct TakeDown {
    reason: String,
}

async fn take_down(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<TakeDown>,
) -> Result<impl IntoResponse, ApiError> {
    let reason = req.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::bad_request(
            "Give a reason: the owner is shown it",
        ));
    }
    if reason.chars().count() > MAX_REASON {
        return Err(ApiError::bad_request("The reason is too long"));
    }
    let repo = state
        .store
        .get_repo_by_id(&id)
        .await
        .api_err("Failed to load repository")?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    state
        .store
        .set_takedown(
            &repo.id,
            reason,
            admin.user_id.as_deref(),
            &Timestamp::now(),
        )
        .await
        .api_err("Failed to take the repository down")?;
    Ok(StatusCode::NO_CONTENT)
}

async fn restore(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let was = state
        .store
        .clear_takedown(&id)
        .await
        .api_err("Failed to restore the repository")?;
    if !was {
        return Err(ApiError::not_found("That repository is not taken down"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Deletes a repository and its files, whoever owns it.
async fn delete_repo(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = state
        .store
        .get_repo_by_id(&id)
        .await
        .api_err("Failed to load repository")?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    state
        .store
        .delete_repo(&repo.id)
        .await
        .api_err("Failed to delete the repository")?;
    if let Err(e) = crate::server::repo_files::remove_repo_files(
        &state.data_dir,
        &repo.namespace_id,
        &repo.name,
        &repo.id,
    )
    .await
    {
        tracing::error!(
            "Repository {} deleted but its files could not be removed: {e}",
            repo.id
        );
    }
    Ok(StatusCode::NO_CONTENT)
}
