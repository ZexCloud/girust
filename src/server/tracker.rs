//! Issues and pull requests (`/repos/{id}/issues`, `/repos/{id}/pulls`).
//!
//! Both live in one numbered sequence per repository. Who may do what:
//!
//! * **Read**: anyone who can read the repository (a public one: anyone, signed in or not).
//! * **Open an issue, comment**: any signed-in user who can read the repository.
//! * **Edit or close an issue or pull request**: its author, or someone with write access.
//! * **Edit or delete a comment**: its author, or a repository administrator.
//! * **Open, reopen, merge a pull request**: write access (there are no forks yet, so a pull
//!   request is always between two branches of the same repository, and only people who can
//!   push can have branches).
//!
//! A repository the caller may not read answers like every other content endpoint. Text is
//! stored as written and rendered to sanitised HTML on the way out (see `markdown`), so nothing a
//! user types is ever markup. A user is limited in how much they may post per hour.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, patch, post, put},
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::auth::RequirePrincipal;
use crate::server::AppState;
use crate::server::content::auth::{OptionalAuth, check_content_access};
use crate::server::content::dto::{CommitResponse, CommitStats, DiffResponse};
use crate::server::content::git_ops::{
    build_diff, commit_to_response, delete_ref, get_commit, get_default_branch, get_tree, open_repo,
};
use crate::server::guards::blocking;
use crate::server::notifications::{Event, tell};
use crate::server::response::{ApiError, ApiResponse};
use crate::server::tracker_git::{self as tg, MergeError, Method};
use crate::server::user::access::check_repo_permission;
use crate::server::webhooks::{fire_thread, fire_thread_as};
use crate::types::{
    Issue, IssueComment, IssueCounts, IssueFilter, Label, NewIssue, NewLineComment, NewReview,
    Permission, Repo, StateChange, User,
};
use serde_json::json;

pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Issues, pull requests and comments one user may write per hour.
pub const MAX_POSTS_PER_HOUR: i64 = 60;
const PER_PAGE: i64 = 30;
/// Most commits listed for one pull request.
const MAX_PULL_COMMITS: usize = 250;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/repos/{id}/issues", get(list_issues).post(create_issue))
        .route(
            "/repos/{id}/issues/{number}",
            get(get_issue).patch(update_issue),
        )
        .route("/repos/{id}/issues/{number}/comments", post(comment_issue))
        .route("/repos/{id}/pulls", get(list_pulls).post(create_pull))
        .route(
            "/repos/{id}/pulls/{number}",
            get(get_pull).patch(update_pull),
        )
        .route("/repos/{id}/pulls/{number}/comments", post(comment_pull))
        .route("/repos/{id}/pulls/{number}/reviews", post(submit_review))
        .route("/repos/{id}/pulls/{number}/diff", get(pull_diff))
        .route("/repos/{id}/pulls/{number}/commits", get(pull_commits))
        .route("/repos/{id}/pulls/{number}/merge", post(merge_pull))
        .route(
            "/repos/{id}/comments/{comment_id}",
            patch(edit_comment).delete(delete_comment),
        )
        .route("/repos/{id}/labels", get(list_labels).post(create_label))
        .route("/repos/{id}/labels/defaults", post(default_labels))
        .route(
            "/repos/{id}/label-policy",
            get(get_label_policy).put(put_label_policy),
        )
        .route(
            "/repos/{id}/labels/{label_id}",
            patch(edit_label).delete(delete_label),
        )
        .route("/repos/{id}/assignable", get(assignable))
        .route("/repos/{id}/issues/{number}/labels", put(set_labels_issue))
        .route("/repos/{id}/pulls/{number}/labels", put(set_labels_pull))
        .route(
            "/repos/{id}/issues/{number}/assignees",
            put(set_assignees_issue),
        )
        .route(
            "/repos/{id}/pulls/{number}/assignees",
            put(set_assignees_pull),
        )
}

fn store_err(what: &'static str) -> impl Fn(crate::error::Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Issue,
    Pull,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Pull => "pull",
        }
    }
    fn word(self) -> &'static str {
        match self {
            Self::Issue => "Issue",
            Self::Pull => "Pull request",
        }
    }
}

// ---------- access ----------

/// The repository, if the caller may read it.
async fn readable_repo(
    state: &Arc<AppState>,
    auth: &OptionalAuth,
    id: &str,
) -> Result<Repo, ApiError> {
    let repo = state
        .store
        .get_repo_by_id(id)
        .await
        .map_err(store_err("Failed to load repository"))?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    check_content_access(state, auth, &repo).await?;
    Ok(repo)
}

/// What the signed-in caller may do in a repository.
struct Standing {
    user: User,
    can_read: bool,
    can_write: bool,
    can_admin: bool,
}

async fn standing(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    repo: &Repo,
) -> Result<Standing, ApiError> {
    let user = state
        .store
        .get_user_by_principal_id(&auth.principal.id)
        .await
        .map_err(store_err("Failed to load account"))?
        .ok_or_else(|| ApiError::forbidden("This needs a user account"))?;
    let has = |p: Permission| async move {
        if !auth.token.scope_allows(&repo.id, p) {
            return Ok::<bool, ApiError>(false);
        }
        check_repo_permission(state.store.as_ref(), &auth.principal, repo, p).await
    };
    let can_read = repo.publicly_readable()
        && auth.token.scope_allows(&repo.id, Permission::REPO_READ)
        || has(Permission::REPO_READ).await?;
    Ok(Standing {
        user,
        can_read,
        can_write: has(Permission::REPO_WRITE).await?,
        can_admin: has(Permission::REPO_ADMIN).await?,
    })
}

/// The repository for a signed-in caller who may read it; anything else is a plain 404.
async fn repo_for_writer(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    id: &str,
) -> Result<(Repo, Standing), ApiError> {
    let repo = state
        .store
        .get_repo_by_id(id)
        .await
        .map_err(store_err("Failed to load repository"))?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    let me = standing(state, auth, &repo).await?;
    if !me.can_read {
        return Err(ApiError::not_found("Repository not found"));
    }
    Ok((repo, me))
}

/// Viewer rights for the pages, when there is a viewer.
async fn viewer_rights(
    state: &Arc<AppState>,
    auth: &OptionalAuth,
    repo: &Repo,
) -> (Option<User>, bool, bool) {
    let (Some(principal), Some(token)) = (&auth.principal, &auth.token) else {
        return (None, false, false);
    };
    let user = state
        .store
        .get_user_by_principal_id(&principal.id)
        .await
        .ok()
        .flatten();
    let w = token.scope_allows(&repo.id, Permission::REPO_WRITE)
        && check_repo_permission(
            state.store.as_ref(),
            principal,
            repo,
            Permission::REPO_WRITE,
        )
        .await
        .unwrap_or(false);
    let a = token.scope_allows(&repo.id, Permission::REPO_ADMIN)
        && check_repo_permission(
            state.store.as_ref(),
            principal,
            repo,
            Permission::REPO_ADMIN,
        )
        .await
        .unwrap_or(false);
    (user, w, a)
}

async fn not_too_chatty(state: &Arc<AppState>, user: &User) -> Result<(), ApiError> {
    let since = Timestamp::now() - SignedDuration::from_hours(1);
    let n = state
        .store
        .count_tracker_posts_since(&user.id, since)
        .await
        .map_err(store_err("Failed to check posting limits"))?;
    if n >= MAX_POSTS_PER_HOUR {
        return Err(ApiError::too_many_requests(
            format!(
                "You can post {MAX_POSTS_PER_HOUR} issues, pull requests and comments per hour"
            ),
            std::time::Duration::from_secs(600),
        ));
    }
    Ok(())
}

// ---------- text ----------

fn clean_title(t: &str) -> Result<String, ApiError> {
    let t = t.trim();
    if t.is_empty() {
        return Err(ApiError::bad_request("A title is required"));
    }
    if t.chars().count() > MAX_TITLE_CHARS {
        return Err(ApiError::bad_request(format!(
            "The title may be at most {MAX_TITLE_CHARS} characters"
        )));
    }
    if t.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "The title may not contain line breaks or control characters",
        ));
    }
    Ok(t.to_string())
}

fn clean_body(b: &str, required: bool) -> Result<String, ApiError> {
    let b = b.replace("\r\n", "\n");
    let b = b.trim_end();
    if b.len() > MAX_BODY_BYTES {
        return Err(ApiError::payload_too_large(format!(
            "The text may be at most {} KiB",
            MAX_BODY_BYTES / 1024
        )));
    }
    if b.contains('\0') {
        return Err(ApiError::bad_request(
            "The text may not contain NUL characters",
        ));
    }
    if required && b.trim().is_empty() {
        return Err(ApiError::bad_request("The comment is empty"));
    }
    Ok(b.to_string())
}

struct Render {
    owner: String,
    name: String,
    id: String,
    reference: String,
}

impl Render {
    async fn new(state: &Arc<AppState>, repo: &Repo) -> Self {
        let owner = state
            .store
            .get_namespace(&repo.namespace_id)
            .await
            .ok()
            .flatten()
            .map(|n| n.name)
            .unwrap_or_default();
        let reference =
            crate::server::content::handlers::repo_path(state, &repo.namespace_id, &repo.name);
        let reference = open_repo(&reference)
            .ok()
            .and_then(|r| get_default_branch(&r))
            .unwrap_or_else(|| "HEAD".into());
        Self {
            owner,
            name: repo.name.clone(),
            id: repo.id.clone(),
            reference,
        }
    }

    fn html(&self, text: &str) -> String {
        if text.is_empty() || text.len() > crate::markdown::MAX_RENDER_BYTES {
            return String::new();
        }
        let page_base = format!("/{}/{}", pct(&self.owner), pct(&self.name));
        let raw_base = format!("/api/v1/repos/{}/blob", pct(&self.id));
        crate::markdown::render(
            text,
            &crate::markdown::Links {
                page_base: &page_base,
                raw_base: &raw_base,
                reference: &self.reference,
                dir: "",
                threads: true,
            },
        )
    }
}

fn to_value<T: Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

// ---------- views ----------

#[derive(Serialize)]
struct Summary<'a> {
    number: i64,
    title: &'a str,
    state: &'a str,
    author: &'a str,
    comments: i64,
    created_at: Timestamp,
    updated_at: Timestamp,
    closed_at: Option<Timestamp>,
    base_ref: &'a Option<String>,
    head_ref: &'a Option<String>,
    labels: &'a [crate::types::LabelRef],
    assignees: &'a [String],
}

fn summary(i: &Issue) -> Summary<'_> {
    Summary {
        number: i.number,
        title: &i.title,
        state: &i.state,
        author: &i.author,
        comments: i.comments,
        created_at: i.created_at,
        updated_at: i.updated_at,
        closed_at: i.closed_at,
        base_ref: &i.base_ref,
        head_ref: &i.head_ref,
        labels: &i.labels,
        assignees: &i.assignees,
    }
}

#[derive(Serialize)]
struct Entry {
    id: String,
    event: String,
    author: String,
    body: String,
    body_html: String,
    created_at: Timestamp,
    updated_at: Timestamp,
    can_edit: bool,
    /// `approved`, `changes_requested` or `commented` for a review entry.
    #[serde(skip_serializing_if = "Option::is_none")]
    review_state: Option<String>,
    /// A review of an older head than the one now.
    #[serde(skip_serializing_if = "is_false")]
    outdated: bool,
    /// The line comments of a review entry.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    line_comments: Vec<LineView>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
struct LineView {
    id: String,
    path: String,
    side: String,
    line: i64,
    body_html: String,
    author: String,
    created_at: Timestamp,
    outdated: bool,
}

/// Where a pull request stands with its reviewers: the latest verdict of each person who can
/// write (verdicts of others are opinions, shown in the discussion, but they do not count).
#[derive(Serialize, Default)]
struct ReviewSummary {
    approved_by: Vec<String>,
    changes_requested_by: Vec<String>,
}
#[derive(Serialize)]
struct Rights {
    signed_in: bool,
    can_comment: bool,
    can_edit: bool,
    can_close: bool,
    can_merge: bool,
    /// May set assignees.
    can_triage: bool,
    /// May set labels on this thread (write access, or the author under the "author" policy).
    can_label: bool,
}

#[derive(Serialize)]
struct Detail<'a> {
    #[serde(flatten)]
    issue: &'a Issue,
    body_html: String,
    timeline: Vec<Entry>,
    rights: Rights,
    #[serde(skip_serializing_if = "Option::is_none")]
    pull: Option<PullInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reviews: Option<ReviewSummary>,
    /// What branch protection still asks for (an open pull request into a protected branch).
    #[serde(skip_serializing_if = "Option::is_none")]
    merge_gate: Option<MergeGate>,
    /// Every line comment, for the diff.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    line_comments: Vec<LineView>,
}

#[derive(Serialize, Default)]
struct PullInfo {
    base_exists: bool,
    head_exists: bool,
    /// `owner/name` of the fork the head branch is in (absent: this repository).
    #[serde(skip_serializing_if = "Option::is_none")]
    head_repo: Option<String>,
    /// The commits the page is about: live for an open request, recorded otherwise.
    base_sha: Option<String>,
    head_sha: Option<String>,
    ahead: usize,
    behind: usize,
    /// `None`: nothing to merge, or not decidable.
    mergeable: Option<bool>,
}

fn entries(
    list: Vec<IssueComment>,
    render: &Render,
    me: Option<&User>,
    can_admin: bool,
) -> Vec<Entry> {
    list.into_iter()
        .map(|c| Entry {
            can_edit: c.event == "comment"
                && (can_admin || me.is_some_and(|u| u.id == c.author_id)),
            body_html: render.html(&c.body),
            id: c.id,
            event: c.event,
            author: c.author,
            body: c.body,
            created_at: c.created_at,
            updated_at: c.updated_at,
            review_state: None,
            outdated: false,
            line_comments: Vec::new(),
        })
        .collect()
}

// ---------- lists ----------

#[derive(Deserialize)]
struct ListParams {
    state: Option<String>,
    q: Option<String>,
    page: Option<i64>,
    /// Only those written by this user.
    author: Option<String>,
    /// Only those with this label.
    label: Option<String>,
    /// Only those assigned to this user.
    assignee: Option<String>,
}

#[derive(Serialize)]
struct ListResponse<'a> {
    items: Vec<Summary<'a>>,
    counts: IssueCounts,
    page: i64,
    has_more: bool,
}

async fn list_issues(
    auth: OptionalAuth,
    state: State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(p): Query<ListParams>,
) -> Result<impl IntoResponse, ApiError> {
    list(auth, state, id, p, Kind::Issue).await
}

async fn list_pulls(
    auth: OptionalAuth,
    state: State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(p): Query<ListParams>,
) -> Result<impl IntoResponse, ApiError> {
    list(auth, state, id, p, Kind::Pull).await
}

async fn list(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    id: String,
    p: ListParams,
    kind: Kind,
) -> Result<impl IntoResponse, ApiError> {
    let repo = readable_repo(&state, &auth, &id).await?;
    let state_filter = match p.state.as_deref() {
        None | Some("open") => Some("open".to_string()),
        Some("closed") => Some("closed".to_string()),
        Some("all") => None,
        Some(_) => return Err(ApiError::bad_request("state is open, closed or all")),
    };
    let user_id = |name: Option<String>| {
        let state = state.clone();
        async move {
            let Some(name) = name
                .map(|n| n.trim().to_lowercase())
                .filter(|n| !n.is_empty())
            else {
                return Ok::<_, ApiError>(None);
            };
            Ok(Some(
                state
                    .store
                    .get_user_by_username(&name)
                    .await
                    .map_err(store_err("Failed to look up the user"))?
                    // nobody by that name has written or been assigned anything
                    .map_or_else(String::new, |u| u.id),
            ))
        }
    };
    let author_id = user_id(p.author.clone()).await?;
    let assignee_id = user_id(p.assignee.clone()).await?;
    let filter = IssueFilter {
        kind: kind.as_str().into(),
        state: state_filter,
        query: p.q.unwrap_or_default().chars().take(100).collect(),
        author_id,
        assignee_id,
        label: p.label.filter(|l| !l.trim().is_empty()),
    };
    let page = p.page.unwrap_or(1).clamp(1, 10_000);
    let mut items = state
        .store
        .list_issues(&repo.id, &filter, PER_PAGE + 1, (page - 1) * PER_PAGE)
        .await
        .map_err(store_err("Failed to list"))?;
    let has_more = items.len() as i64 > PER_PAGE;
    items.truncate(PER_PAGE as usize);
    let counts = state
        .store
        .count_issues(&repo.id, &filter)
        .await
        .map_err(store_err("Failed to count"))?;
    let out = ListResponse {
        items: items.iter().map(summary).collect(),
        counts,
        page,
        has_more,
    };
    Ok(Json(ApiResponse::success(to_value(&out))))
}

// ---------- create ----------

#[derive(Deserialize)]
struct CreateIssue {
    title: String,
    #[serde(default)]
    body: String,
    /// Label names to start with; allowed under the repository's label policy.
    #[serde(default)]
    labels: Vec<String>,
}

async fn create_issue(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<CreateIssue>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    let (title, body) = (clean_title(&req.title)?, clean_body(&req.body, false)?);
    let label_ids = starting_labels(&state, &repo, &me, &req.labels, Kind::Issue).await?;
    not_too_chatty(&state, &me.user).await?;
    let issue = state
        .store
        .create_issue(&NewIssue {
            repo_id: repo.id.clone(),
            kind: "issue".into(),
            title,
            body,
            author_id: me.user.id.clone(),
            base_ref: None,
            head_ref: None,
            head_repo_id: None,
        })
        .await
        .map_err(store_err("Failed to create the issue"))?;
    apply_starting_labels(&state, &issue, &label_ids).await;
    tell(
        &state,
        &repo,
        &issue,
        Event {
            actor: &me.user,
            summary: "opened this issue",
            text: &issue.body,
            tell_owner: true,
            only_assigned: None,
        },
    )
    .await;
    fire_thread(
        &state,
        &repo,
        &issue,
        &me.user.username,
        "opened",
        json!({}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(ApiResponse::success(issue))))
}

#[derive(Deserialize)]
struct CreatePull {
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    labels: Vec<String>,
    base: String,
    head: String,
    /// A fork the head branch lives in (its repository id). Absent: a branch of this repository.
    head_repo: Option<String>,
}

/// Whether a pull request's head is in another repository (a fork).
fn is_cross(issue: &Issue) -> bool {
    issue
        .head_repo_id
        .as_deref()
        .is_some_and(|h| h != issue.repo_id)
}

/// The full reference the head of a pull request is read from, in the repository it is aimed at.
fn head_ref_name(issue: &Issue) -> String {
    if is_cross(issue) {
        tg::pull_ref(issue.number)
    } else {
        format!(
            "refs/heads/{}",
            issue.head_ref.as_deref().unwrap_or_default()
        )
    }
}

fn repo_dir(state: &AppState, repo: &Repo) -> std::path::PathBuf {
    crate::server::content::handlers::repo_path(state, &repo.namespace_id, &repo.name)
}

/// Brings the head of an open pull request from a fork up to date inside the base repository.
/// `Some(false)`: the fork or its branch is gone (the last fetched state stays readable).
/// `None`: not a pull request from a fork, or not open.
async fn refresh_head(state: &Arc<AppState>, repo: &Repo, issue: &Issue) -> Option<bool> {
    if !is_cross(issue) || issue.state != "open" {
        return None;
    }
    let head = state
        .store
        .get_repo_by_id(issue.head_repo_id.as_deref()?)
        .await
        .ok()
        .flatten();
    let Some(head) = head else {
        return Some(false);
    };
    let (from, to) = (repo_dir(state, &head), repo_dir(state, repo));
    let branch = issue.head_ref.clone().unwrap_or_default();
    let number = issue.number;
    Some(blocking(|| {
        open_repo(&to)
            .ok()
            .is_some_and(|g| tg::fetch_branch(&g, &from, &branch, &tg::pull_ref(number)).is_ok())
    }))
}

/// A fork must descend from the repository the pull request is aimed at.
async fn descends_from(state: &Arc<AppState>, fork: &Repo, base_id: &str) -> bool {
    let mut at = fork.id.clone();
    for _ in 0..8 {
        match state.store.get_fork_parent(&at).await {
            Ok(Some(parent)) if parent == base_id => return true,
            Ok(Some(parent)) => at = parent,
            _ => return false,
        }
    }
    false
}

async fn create_pull(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<CreatePull>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    let (title, body) = (clean_title(&req.title)?, clean_body(&req.body, false)?);
    let label_ids = starting_labels(&state, &repo, &me, &req.labels, Kind::Pull).await?;

    // the head: a branch here (needs write access here), or a branch of a fork of this repository
    // (needs write access to the fork and the right to read this one, which `repo_for_writer` did)
    let fork: Option<Repo> = match req.head_repo.as_deref().filter(|h| *h != repo.id) {
        None => {
            if !me.can_write {
                return Err(ApiError::forbidden(
                    "You need write access to this repository to open a pull request from it. Fork it to propose changes",
                ));
            }
            if req.base == req.head {
                return Err(ApiError::bad_request(
                    "The base and the head are the same branch",
                ));
            }
            None
        }
        Some(head_id) => {
            let fork = state
                .store
                .get_repo_by_id(head_id)
                .await
                .map_err(store_err("Failed to load the fork"))?
                .ok_or_else(|| ApiError::bad_request("That fork does not exist"))?;
            let writable = auth.token.scope_allows(&fork.id, Permission::REPO_WRITE)
                && check_repo_permission(
                    state.store.as_ref(),
                    &auth.principal,
                    &fork,
                    Permission::REPO_WRITE,
                )
                .await?;
            if !writable || !descends_from(&state, &fork, &repo.id).await {
                // not a fork of this repository, or not the caller's to take branches from
                return Err(ApiError::bad_request(
                    "The head repository must be a fork of this repository that you can push to",
                ));
            }
            Some(fork)
        }
    };
    not_too_chatty(&state, &me.user).await?;
    state.guards.disk_ok()?;
    let _slot = state.guards.heavy_slot().await?;

    // look at both branches (for a fork: fetch its branch under a temporary name)
    let temp_ref = format!("refs/pull/new-{}/head", uuid::Uuid::new_v4().simple());
    {
        let git = open_repo(&repo_dir(&state, &repo))?;
        let base_oid = tg::branch_tip(&git, &req.base)
            .ok_or_else(|| ApiError::bad_request(format!("There is no branch {}", req.base)))?;
        let head_oid = match &fork {
            None => tg::branch_tip(&git, &req.head)
                .ok_or_else(|| ApiError::bad_request(format!("There is no branch {}", req.head)))?,
            Some(f) => tg::fetch_branch(&git, &repo_dir(&state, f), &req.head, &temp_ref).map_err(
                |_| ApiError::bad_request(format!("There is no branch {} in the fork", req.head)),
            )?,
        };
        let (ahead, _) = git
            .graph_ahead_behind(head_oid, base_oid)
            .map_err(|e| ApiError::internal(format!("Failed to compare: {e}")))?;
        if ahead == 0 {
            let _ = git.find_reference(&temp_ref).map(|mut r| r.delete());
            return Err(ApiError::bad_request(format!(
                "{} has nothing that {} lacks: there is nothing to merge",
                req.head, req.base
            )));
        }
    }
    let head_repo_id = fork.as_ref().map(|f| f.id.clone());
    if state
        .store
        .find_open_pull(&repo.id, &req.base, &req.head, head_repo_id.as_deref())
        .await
        .map_err(store_err("Failed to check for an existing pull request"))?
        .is_some()
    {
        remove_ref(&state, &repo, &temp_ref);
        return Err(ApiError::conflict(
            "There is already an open pull request for these branches",
        ));
    }
    let created = state
        .store
        .create_issue(&NewIssue {
            repo_id: repo.id.clone(),
            kind: "pull".into(),
            title,
            body,
            author_id: me.user.id.clone(),
            base_ref: Some(req.base),
            head_ref: Some(req.head),
            head_repo_id,
        })
        .await;
    let issue = match created {
        Ok(i) => i,
        Err(e) => {
            remove_ref(&state, &repo, &temp_ref);
            return Err(ApiError::from_store(e, "Failed to create the pull request"));
        }
    };
    if fork.is_some() {
        // the head now has its permanent name
        let renamed = open_repo(&repo_dir(&state, &repo)).ok().is_some_and(|git| {
            git.find_reference(&temp_ref)
                .and_then(|mut r| r.rename(&tg::pull_ref(issue.number), true, "pull request"))
                .is_ok()
        });
        if !renamed {
            tracing::warn!(repo = %repo.id, number = issue.number, "could not name the head of a pull request");
        }
    }
    apply_starting_labels(&state, &issue, &label_ids).await;
    tell(
        &state,
        &repo,
        &issue,
        Event {
            actor: &me.user,
            summary: "opened this pull request",
            text: &issue.body,
            tell_owner: true,
            only_assigned: None,
        },
    )
    .await;
    fire_thread(
        &state,
        &repo,
        &issue,
        &me.user.username,
        "opened",
        json!({}),
    )
    .await;
    Ok((StatusCode::CREATED, Json(ApiResponse::success(issue))))
}

fn remove_ref(state: &AppState, repo: &Repo, name: &str) {
    if let Ok(git) = open_repo(&repo_dir(state, repo)) {
        let _ = git.find_reference(name).map(|mut r| r.delete());
    }
}

// ---------- one issue / pull request ----------

async fn find(
    state: &Arc<AppState>,
    repo: &Repo,
    number: i64,
    kind: Kind,
) -> Result<Issue, ApiError> {
    state
        .store
        .get_issue(&repo.id, number)
        .await
        .map_err(store_err("Failed to load"))?
        .filter(|i| i.kind == kind.as_str())
        .ok_or_else(|| ApiError::not_found(format!("{} not found", kind.word())))
}

async fn get_issue(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
) -> Result<impl IntoResponse, ApiError> {
    detail(auth, state, id, number, Kind::Issue).await
}

async fn get_pull(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
) -> Result<impl IntoResponse, ApiError> {
    detail(auth, state, id, number, Kind::Pull).await
}

/// Branch tips and merge standing of a pull request. Open: live. Otherwise: what was recorded.
fn pull_info(git: &git2::Repository, i: &Issue, head_alive: Option<bool>) -> PullInfo {
    let base_ref = i.base_ref.as_deref().unwrap_or_default();
    let (live_base, live_head) = (
        tg::branch_tip(git, base_ref),
        tg::ref_tip(git, &head_ref_name(i)),
    );
    let parse = |s: &Option<String>| s.as_deref().and_then(|s| git2::Oid::from_str(s).ok());
    let (base, head) = if i.state == "open" {
        (live_base, live_head)
    } else {
        (
            parse(&i.base_sha).or(live_base),
            parse(&i.head_sha).or(live_head),
        )
    };
    let mut info = PullInfo {
        base_exists: live_base.is_some(),
        head_exists: head_alive.unwrap_or(live_head.is_some()),
        base_sha: base.map(|o| o.to_string()),
        head_sha: head.map(|o| o.to_string()),
        ..PullInfo::default()
    };
    if let (Some(b), Some(h)) = (base, head)
        && let Ok(s) = tg::standing(git, b, h)
    {
        info.ahead = s.ahead;
        info.behind = s.behind;
        // only an open request can still be merged
        if i.state == "open" {
            info.mergeable = s.mergeable;
        }
    }
    info
}

/// `owner/name` of the fork a pull request's head is in (None for a branch of the same repository
/// or when the fork was deleted).
async fn head_label(state: &Arc<AppState>, issue: &Issue) -> Option<String> {
    if !is_cross(issue) {
        return None;
    }
    let head = state
        .store
        .get_repo_by_id(issue.head_repo_id.as_deref()?)
        .await
        .ok()
        .flatten()?;
    let ns = state
        .store
        .get_namespace(&head.namespace_id)
        .await
        .ok()
        .flatten()?;
    Some(format!("{}/{}", ns.name, head.name))
}

async fn detail(
    auth: OptionalAuth,
    state: Arc<AppState>,
    id: String,
    number: i64,
    kind: Kind,
) -> Result<impl IntoResponse, ApiError> {
    let repo = readable_repo(&state, &auth, &id).await?;
    let issue = find(&state, &repo, number, kind).await?;
    let render = Render::new(&state, &repo).await;
    let (me, can_write, can_admin) = viewer_rights(&state, &auth, &repo).await;
    let list = state
        .store
        .list_issue_comments(&issue.id)
        .await
        .map_err(store_err("Failed to load the discussion"))?;
    let pull = if kind == Kind::Pull {
        let _slot = state.guards.heavy_slot().await?;
        let alive = refresh_head(&state, &repo, &issue).await;
        let head_repo = head_label(&state, &issue).await;
        let git = open_repo(&crate::server::content::handlers::repo_path(
            &state,
            &repo.namespace_id,
            &repo.name,
        ))?;
        let mut info = blocking(|| pull_info(&git, &issue, alive));
        info.head_repo = head_repo;
        Some(info)
    } else {
        None
    };
    if let Some(u) = &me {
        // opening a thread is reading its notification
        let _ = state
            .store
            .mark_thread_notification_read(&u.id, &issue.id)
            .await;
    }
    let is_author = me.as_ref().is_some_and(|u| u.id == issue.author_id);
    let signed_in = me.is_some();
    let open = issue.state == "open";
    let rights = Rights {
        signed_in,
        can_comment: signed_in,
        can_edit: is_author || can_write,
        can_close: (is_author || can_write) && issue.state != "merged",
        can_merge: can_write && open && kind == Kind::Pull,
        can_triage: can_write,
        can_label: can_write
            || (is_author
                && state
                    .store
                    .get_label_policy(&repo.id)
                    .await
                    .is_ok_and(|p| p == "author")),
    };
    let mut timeline = entries(list, &render, me.as_ref(), can_admin);
    let (mut reviews, mut line_comments, mut gate) = (None, Vec::new(), None);
    if kind == Kind::Pull {
        let head_now = pull.as_ref().and_then(|p| p.head_sha.as_deref());
        let (more, summary, lines) = review_parts(&state, &repo, &issue, &render, head_now).await?;
        timeline.extend(more);
        timeline.sort_by_key(|e| e.created_at);
        (reviews, line_comments) = (Some(summary), lines);
        if open {
            gate = merge_gate(&state, &repo, &issue, head_now, can_admin).await?;
        }
    }
    let out = Detail {
        body_html: render.html(&issue.body),
        timeline,
        rights,
        pull,
        reviews,
        merge_gate: gate,
        line_comments,
        issue: &issue,
    };
    Ok(Json(ApiResponse::success(to_value(&out))))
}

#[derive(Deserialize)]
struct UpdateReq {
    title: Option<String>,
    body: Option<String>,
    /// `open` or `closed`.
    state: Option<String>,
}

async fn update_issue(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<UpdateReq>,
) -> Result<impl IntoResponse, ApiError> {
    update(auth, state, id, number, req, Kind::Issue).await
}

async fn update_pull(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<UpdateReq>,
) -> Result<impl IntoResponse, ApiError> {
    update(auth, state, id, number, req, Kind::Pull).await
}

async fn update(
    auth: RequirePrincipal,
    state: Arc<AppState>,
    id: String,
    number: i64,
    req: UpdateReq,
    kind: Kind,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    let issue = find(&state, &repo, number, kind).await?;
    if !(me.can_write || me.user.id == issue.author_id) {
        return Err(ApiError::forbidden(
            "Only the author or someone with write access can change this",
        ));
    }
    if req.title.is_some() || req.body.is_some() {
        let title = match &req.title {
            Some(t) => clean_title(t)?,
            None => issue.title.clone(),
        };
        let body = match &req.body {
            Some(b) => clean_body(b, false)?,
            None => issue.body.clone(),
        };
        state
            .store
            .update_issue_text(&issue.id, &title, &body)
            .await
            .map_err(store_err("Failed to save"))?;
    }
    if let Some(to) = req.state.as_deref() {
        change_state(&state, &repo, &me, &issue, to, kind).await?;
    }
    let fresh = find(&state, &repo, number, kind).await?;
    Ok(Json(ApiResponse::success(fresh)))
}

/// Like [`refresh_head`] for a request that is closed right now (it only refreshes open ones).
async fn refresh_head_for_reopen(
    state: &Arc<AppState>,
    repo: &Repo,
    issue: &Issue,
) -> Option<bool> {
    let as_open = Issue {
        state: "open".into(),
        ..issue.clone()
    };
    refresh_head(state, repo, &as_open).await
}

async fn change_state(
    state: &Arc<AppState>,
    repo: &Repo,
    me: &Standing,
    issue: &Issue,
    to: &str,
    kind: Kind,
) -> Result<(), ApiError> {
    if to != "open" && to != "closed" {
        return Err(ApiError::bad_request("state is open or closed"));
    }
    if issue.state == "merged" {
        return Err(ApiError::conflict(
            "A merged pull request cannot be changed",
        ));
    }
    if issue.state == to {
        return Ok(());
    }
    let (mut base_sha, mut head_sha) = (None, None);
    if kind == Kind::Pull {
        if to == "open" {
            // a pull request from a fork reads its head from the fork: bring it up to date first
            if refresh_head_for_reopen(state, repo, issue).await == Some(false) {
                return Err(ApiError::conflict(
                    "The fork or its branch no longer exists, so this cannot be reopened",
                ));
            }
        }
        let (b, h) = {
            let git = open_repo(&crate::server::content::handlers::repo_path(
                state,
                &repo.namespace_id,
                &repo.name,
            ))?;
            (
                tg::branch_tip(&git, issue.base_ref.as_deref().unwrap_or_default()),
                tg::ref_tip(&git, &head_ref_name(issue)),
            )
        };
        if to == "open" {
            // reopening needs both branches, and no other open request for the same pair
            if b.is_none() || h.is_none() {
                return Err(ApiError::conflict(
                    "A branch of this pull request no longer exists, so it cannot be reopened",
                ));
            }
            if state
                .store
                .find_open_pull(
                    &repo.id,
                    issue.base_ref.as_deref().unwrap_or_default(),
                    issue.head_ref.as_deref().unwrap_or_default(),
                    issue.head_repo_id.as_deref().filter(|h| *h != repo.id),
                )
                .await
                .map_err(store_err("Failed to check for an existing pull request"))?
                .is_some()
            {
                return Err(ApiError::conflict(
                    "There is already an open pull request for these branches",
                ));
            }
        } else {
            base_sha = b.map(|o| o.to_string());
            head_sha = h.map(|o| o.to_string());
        }
    }
    let changed = state
        .store
        .change_issue_state(
            &issue.id,
            &StateChange {
                from: issue.state.clone(),
                to: to.into(),
                actor_id: me.user.id.clone(),
                base_sha,
                head_sha,
                merge_sha: None,
            },
        )
        .await
        .map_err(store_err("Failed to change the state"))?;
    if !changed {
        return Err(ApiError::conflict(
            "It was changed by someone else just now; reload and try again",
        ));
    }
    tell(
        state,
        repo,
        issue,
        Event {
            actor: &me.user,
            summary: if to == "open" {
                "reopened this"
            } else {
                "closed this"
            },
            text: "",
            tell_owner: false,
            only_assigned: None,
        },
    )
    .await;
    fire_thread(
        state,
        repo,
        issue,
        &me.user.username,
        if to == "open" { "reopened" } else { "closed" },
        json!({}),
    )
    .await;
    Ok(())
}

// ---------- comments ----------

#[derive(Deserialize)]
struct CommentReq {
    body: String,
}

async fn comment_issue(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<CommentReq>,
) -> Result<impl IntoResponse, ApiError> {
    comment(auth, state, id, number, req, Kind::Issue).await
}

async fn comment_pull(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<CommentReq>,
) -> Result<impl IntoResponse, ApiError> {
    comment(auth, state, id, number, req, Kind::Pull).await
}

async fn comment(
    auth: RequirePrincipal,
    state: Arc<AppState>,
    id: String,
    number: i64,
    req: CommentReq,
    kind: Kind,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    let issue = find(&state, &repo, number, kind).await?;
    let body = clean_body(&req.body, true)?;
    not_too_chatty(&state, &me.user).await?;
    let c = state
        .store
        .add_issue_comment(&issue.id, &me.user.id, &body)
        .await
        .map_err(store_err("Failed to save the comment"))?;
    tell(
        &state,
        &repo,
        &issue,
        Event {
            actor: &me.user,
            summary: "commented",
            text: &body,
            tell_owner: false,
            only_assigned: None,
        },
    )
    .await;
    fire_thread_as(
        &state,
        &repo,
        &issue,
        &me.user.username,
        "issue_comment",
        "created",
        json!({ "comment": { "author": me.user.username, "body": body } }),
    )
    .await;
    let render = Render::new(&state, &repo).await;
    let entry = entries(vec![c], &render, Some(&me.user), me.can_admin).remove(0);
    Ok((StatusCode::CREATED, Json(ApiResponse::success(entry))))
}

async fn own_comment(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    id: &str,
    comment_id: &str,
) -> Result<(Repo, Standing, IssueComment), ApiError> {
    let (repo, me) = repo_for_writer(state, auth, id).await?;
    let (c, repo_id) = state
        .store
        .get_issue_comment(comment_id)
        .await
        .map_err(store_err("Failed to load the comment"))?
        .ok_or_else(|| ApiError::not_found("Comment not found"))?;
    if repo_id != repo.id || c.event != "comment" {
        return Err(ApiError::not_found("Comment not found"));
    }
    if !(me.can_admin || me.user.id == c.author_id) {
        return Err(ApiError::forbidden(
            "Only the author or a repository administrator can change a comment",
        ));
    }
    Ok((repo, me, c))
}

async fn edit_comment(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, comment_id)): Path<(String, String)>,
    Json(req): Json<CommentReq>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me, c) = own_comment(&state, &auth, &id, &comment_id).await?;
    let body = clean_body(&req.body, true)?;
    state
        .store
        .update_issue_comment(&c.id, &body)
        .await
        .map_err(store_err("Failed to save the comment"))?;
    let (fresh, _) = state
        .store
        .get_issue_comment(&c.id)
        .await
        .map_err(store_err("Failed to load the comment"))?
        .ok_or_else(|| ApiError::not_found("Comment not found"))?;
    let render = Render::new(&state, &repo).await;
    let entry = entries(vec![fresh], &render, Some(&me.user), me.can_admin).remove(0);
    Ok(Json(ApiResponse::success(entry)))
}

async fn delete_comment(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, comment_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let (_repo, _me, c) = own_comment(&state, &auth, &id, &comment_id).await?;
    state
        .store
        .delete_issue_comment(&c.id)
        .await
        .map_err(store_err("Failed to delete the comment"))?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- pull request: diff, commits, merge ----------

/// The commits a pull request stands at, and the git repository.
async fn pull_commits_of(
    state: &Arc<AppState>,
    auth: &OptionalAuth,
    id: &str,
    number: i64,
) -> Result<(Repo, Issue, git2::Repository, git2::Oid, git2::Oid), ApiError> {
    let repo = readable_repo(state, auth, id).await?;
    let issue = find(state, &repo, number, Kind::Pull).await?;
    let alive = refresh_head(state, &repo, &issue).await;
    let git = open_repo(&crate::server::content::handlers::repo_path(
        state,
        &repo.namespace_id,
        &repo.name,
    ))?;
    let info = pull_info(&git, &issue, alive);
    let oid = |s: &Option<String>| s.as_deref().and_then(|s| git2::Oid::from_str(s).ok());
    match (oid(&info.base_sha), oid(&info.head_sha)) {
        (Some(b), Some(h)) => Ok((repo, issue, git, b, h)),
        _ => Err(ApiError::conflict(
            "A branch of this pull request no longer exists",
        )),
    }
}

async fn pull_diff(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
) -> Result<impl IntoResponse, ApiError> {
    let _slot = state.guards.heavy_slot().await?;
    let (_repo, _issue, git, base, head) = pull_commits_of(&state, &auth, &id, number).await?;
    let (base_sha, patch, stats) = blocking(|| -> Result<_, ApiError> {
        // what the pull request changes: head against the point the branches parted
        let from = git.merge_base(base, head).unwrap_or(base);
        let from_commit = get_commit(&git, from)?;
        let from_tree = get_tree(&git, &from_commit)?;
        let head_commit = get_commit(&git, head)?;
        let head_tree = get_tree(&git, &head_commit)?;
        let (patch, stats) = build_diff(&git, Some(&from_tree), &head_tree)?;
        Ok((from.to_string(), patch, stats))
    })?;
    Ok(Json(ApiResponse::success(DiffResponse {
        base_sha: Some(base_sha),
        head_sha: head.to_string(),
        stats,
        patch,
    })))
}

#[derive(Serialize)]
struct CommitList {
    commits: Vec<CommitResponse>,
    /// More than are listed.
    truncated: bool,
}

async fn pull_commits(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
) -> Result<impl IntoResponse, ApiError> {
    let _slot = state.guards.heavy_slot().await?;
    let (_repo, _issue, git, base, head) = pull_commits_of(&state, &auth, &id, number).await?;
    let list = blocking(|| -> Result<CommitList, ApiError> {
        let mut walk = git
            .revwalk()
            .map_err(|e| ApiError::internal(format!("Failed to walk history: {e}")))?;
        walk.push(head)
            .and_then(|()| walk.hide(base))
            .map_err(|e| ApiError::internal(format!("Failed to walk history: {e}")))?;
        let mut commits = Vec::new();
        let mut truncated = false;
        for oid in walk {
            let oid = oid.map_err(|e| ApiError::internal(format!("History error: {e}")))?;
            if commits.len() == MAX_PULL_COMMITS {
                truncated = true;
                break;
            }
            let c = get_commit(&git, oid)?;
            commits.push(commit_to_response(&c, None::<CommitStats>));
        }
        Ok(CommitList { commits, truncated })
    })?;
    Ok(Json(ApiResponse::success(list)))
}

struct MergeDone {
    /// Branch tips just before the merge: (base, head).
    before: (Option<git2::Oid>, Option<git2::Oid>),
    new: git2::Oid,
}

/// The git work of a merge, in one synchronous function (git handles are not `Send`).
fn run_merge(
    state: &AppState,
    repo: &Repo,
    issue: &Issue,
    user: &User,
    method: Method,
    head_label: &str,
) -> Result<MergeDone, ApiError> {
    let base = issue.base_ref.clone().unwrap_or_default();
    let head = head_label.to_string();
    // the identity on the commit is a no-reply address: an account's real email is never exposed
    let name = if user.display_name.trim().is_empty() {
        user.username.clone()
    } else {
        user.display_name.trim().to_string()
    };
    let who = git2::Signature::now(
        &name.replace(['<', '>', '\n'], ""),
        &format!("{}@users.noreply.girust", user.username),
    )
    .map_err(|e| ApiError::internal(format!("Failed to build the author: {e}")))?;
    let message = match method {
        Method::Merge => format!(
            "Merge pull request #{} from {}\n\n{}\n",
            issue.number, head, issue.title
        ),
        Method::Squash => {
            let body = issue.body.trim();
            if body.is_empty() {
                format!("{} (#{})\n", issue.title, issue.number)
            } else {
                format!("{} (#{})\n\n{}\n", issue.title, issue.number, body)
            }
        }
    };
    let git = open_repo(&crate::server::content::handlers::repo_path(
        state,
        &repo.namespace_id,
        &repo.name,
    ))?;
    let head_full = head_ref_name(issue);
    let before = (tg::branch_tip(&git, &base), tg::ref_tip(&git, &head_full));
    let new = blocking(|| tg::merge(&git, &base, &head_full, method, &who, &message)).map_err(
        |e| match e {
            MergeError::Conflict => ApiError::conflict(
                "This pull request has conflicts with the base branch: update the head branch and resolve them first",
            )
            .with_code("merge_conflict"),
            MergeError::BaseMoved => ApiError::conflict(
                "The base branch changed while merging; nothing was merged. Try again",
            ),
            MergeError::NothingToMerge => ApiError::conflict(
                "There is nothing to merge: the base branch already has everything on the head branch",
            ),
            MergeError::MissingBranch(b) => {
                ApiError::conflict(format!("The branch {b} no longer exists"))
            }
            MergeError::Other(m) => ApiError::internal(format!("Merge failed: {m}")),
        },
    )?;
    Ok(MergeDone { before, new })
}

/// Deletes the head branch after a merge, unless it is the base or the default branch.
fn delete_head_branch(state: &AppState, repo: &Repo, base: &str, head: &str) {
    let path = crate::server::content::handlers::repo_path(state, &repo.namespace_id, &repo.name);
    if let Ok(git) = open_repo(&path) {
        let default = get_default_branch(&git);
        if default.as_deref() != Some(head) && head != base {
            let _ = delete_ref(&git, "branch", head);
        }
    }
}

#[derive(Deserialize)]
struct MergeReq {
    /// `merge` (default) or `squash`.
    method: Option<String>,
    /// Delete the head branch afterwards (never the base, never the default branch).
    #[serde(default)]
    delete_branch: bool,
}

async fn merge_pull(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<MergeReq>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    if !me.can_write {
        return Err(ApiError::forbidden(
            "You need write access to this repository to merge a pull request",
        ));
    }
    let method = match req.method.as_deref() {
        None | Some("merge") => Method::Merge,
        Some("squash") => Method::Squash,
        Some(_) => return Err(ApiError::bad_request("method is merge or squash")),
    };
    let issue = find(&state, &repo, number, Kind::Pull).await?;
    if issue.state != "open" {
        return Err(ApiError::conflict("This pull request is not open"));
    }
    state.guards.disk_ok()?;
    let _slot = state.guards.heavy_slot().await?;
    // a pull request from a fork: take the fork's latest commits first; if the fork or its branch
    // is gone there is nothing left to merge
    if refresh_head(&state, &repo, &issue).await == Some(false) {
        return Err(ApiError::conflict(
            "The fork or its branch no longer exists, so there is nothing to merge",
        ));
    }
    let head_now = open_repo(&repo_dir(&state, &repo))
        .ok()
        .and_then(|git| tg::ref_tip(&git, &head_ref_name(&issue)))
        .map(|o| o.to_string());
    let gate = merge_gate(&state, &repo, &issue, head_now.as_deref(), me.can_admin).await?;
    let mut bypassed = false;
    if let Some(blocked) = gate.as_ref().and_then(|g| g.blocked.as_ref()) {
        if gate.as_ref().is_some_and(|g| g.can_bypass) {
            bypassed = true;
        } else {
            return Err(ApiError::conflict(format!(
                "Branch protection blocks this merge: {blocked}"
            ))
            .with_code("merge_blocked"));
        }
    }
    let label = match head_label(&state, &issue).await {
        Some(fork) => format!(
            "{}:{}",
            fork.split('/').next().unwrap_or_default(),
            issue.head_ref.as_deref().unwrap_or_default()
        ),
        None => issue.head_ref.clone().unwrap_or_default(),
    };
    let done = run_merge(&state, &repo, &issue, &me.user, method, &label)?;
    let (before, new) = (done.before, done.new);
    let recorded = state
        .store
        .change_issue_state(
            &issue.id,
            &StateChange {
                from: "open".into(),
                to: "merged".into(),
                actor_id: me.user.id.clone(),
                base_sha: before.0.map(|o| o.to_string()),
                head_sha: before.1.map(|o| o.to_string()),
                merge_sha: Some(new.to_string()),
            },
        )
        .await
        .map_err(store_err(
            "The branch was merged but the pull request could not be updated",
        ))?;
    if !recorded {
        tracing::warn!(repo = %repo.id, number, "pull request changed state during its merge");
    }
    let _ = state.store.update_repo_last_push(&repo.id).await;
    tell(
        &state,
        &repo,
        &issue,
        Event {
            actor: &me.user,
            summary: if bypassed {
                "merged this, bypassing branch protection"
            } else {
                "merged this"
            },
            text: "",
            tell_owner: false,
            only_assigned: None,
        },
    )
    .await;
    let merged_now = find(&state, &repo, number, Kind::Pull)
        .await
        .unwrap_or_else(|_| issue.clone());
    fire_thread(
        &state,
        &repo,
        &merged_now,
        &me.user.username,
        "merged",
        json!({ "merge_commit": merged_now.merge_sha }),
    )
    .await;
    // a branch in someone's fork is theirs to delete, not ours
    let head_protected = {
        let rules = crate::server::protection::rules_of(&state, &repo.id).await?;
        crate::server::protection::effective(&rules, issue.head_ref.as_deref().unwrap_or_default())
            .is_some_and(|e| e.block_deletion || e.restrict_pushes)
    };
    if req.delete_branch && !is_cross(&issue) && !head_protected {
        delete_head_branch(
            &state,
            &repo,
            issue.base_ref.as_deref().unwrap_or_default(),
            issue.head_ref.as_deref().unwrap_or_default(),
        );
    }
    let fresh = find(&state, &repo, number, Kind::Pull).await?;
    Ok(Json(ApiResponse::success(fresh)))
}

// ---------- reviews ----------

const MAX_REVIEW_COMMENTS: usize = 50;
const MAX_LINE_COMMENT_BYTES: usize = 8 * 1024;

#[derive(Deserialize)]
struct LineReq {
    path: String,
    side: String,
    line: i64,
    body: String,
}

#[derive(Deserialize)]
struct ReviewReq {
    /// `approved`, `changes_requested` or `commented`.
    state: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    comments: Vec<LineReq>,
}

async fn can_write_repo(state: &Arc<AppState>, user: &User, repo: &Repo) -> bool {
    if !user.is_active {
        return false;
    }
    let Ok(Some(principal)) = state.store.get_principal(&user.principal_id).await else {
        return false;
    };
    check_repo_permission(
        state.store.as_ref(),
        &principal,
        repo,
        Permission::REPO_WRITE,
    )
    .await
    .unwrap_or(false)
}

/// What branch protection asks of a pull request before it may be merged.
#[derive(Serialize, Default)]
struct MergeGate {
    required_approvals: u32,
    /// Approvals that count: from people with write access, and (if the rule says so) of the
    /// current version of the branch.
    approvals: u32,
    /// Approvals that no longer count because commits came after them.
    outdated_approvals: u32,
    changes_requested_by: Vec<String>,
    /// Why it cannot be merged yet, if a rule says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    blocked: Option<String>,
    /// The viewer may merge anyway (an administrator, and no rule says otherwise).
    can_bypass: bool,
}

/// The branch protection standing of an open pull request, or None when no rule covers its base.
async fn merge_gate(
    state: &Arc<AppState>,
    repo: &Repo,
    issue: &Issue,
    head_now: Option<&str>,
    viewer_is_admin: bool,
) -> Result<Option<MergeGate>, ApiError> {
    let rules = crate::server::protection::rules_of(state, &repo.id).await?;
    let Some(rule) =
        crate::server::protection::effective(&rules, issue.base_ref.as_deref().unwrap_or_default())
    else {
        return Ok(None);
    };
    if rule.required_approvals == 0 && !rule.block_changes_requested {
        return Ok(None);
    }
    let reviews = state
        .store
        .list_reviews(&issue.id)
        .await
        .map_err(store_err("Failed to load the reviews"))?;
    // the latest verdict of each person
    let mut verdicts: Vec<(String, String, String, Option<String>)> = Vec::new();
    for r in reviews {
        if r.state != "commented" {
            verdicts.retain(|(id, _, _, _)| *id != r.author_id);
            verdicts.push((r.author_id, r.author, r.state, r.head_sha));
        }
    }
    let mut gate = MergeGate {
        required_approvals: rule.required_approvals,
        can_bypass: viewer_is_admin && !rule.enforce_admins,
        ..MergeGate::default()
    };
    for (id, name, verdict, at) in verdicts {
        let counts = match state.store.get_user(&id).await {
            Ok(Some(u)) => can_write_repo(state, &u, repo).await,
            _ => false,
        };
        if !counts || id == issue.author_id {
            continue;
        }
        if verdict == "approved" {
            let stale = rule.dismiss_stale
                && at
                    .as_deref()
                    .zip(head_now)
                    .is_none_or(|(then, now)| then != now);
            if stale {
                gate.outdated_approvals += 1;
            } else {
                gate.approvals += 1;
            }
        } else {
            gate.changes_requested_by.push(name);
        }
    }
    let mut why = Vec::new();
    if gate.approvals < rule.required_approvals {
        let mut m = format!(
            "{} needs {} approval{} from people with write access; this pull request has {}",
            issue.base_ref.as_deref().unwrap_or_default(),
            rule.required_approvals,
            if rule.required_approvals == 1 {
                ""
            } else {
                "s"
            },
            gate.approvals
        );
        if gate.outdated_approvals > 0 {
            m.push_str(&format!(
                " ({} more out of date because of new commits)",
                gate.outdated_approvals
            ));
        }
        why.push(m);
    }
    if rule.block_changes_requested && !gate.changes_requested_by.is_empty() {
        why.push(format!(
            "{} asked for changes",
            gate.changes_requested_by.join(", ")
        ));
    }
    if !why.is_empty() {
        gate.blocked = Some(why.join("; "));
    }
    Ok(Some(gate))
}

/// The reviews of a pull request as timeline entries, the standing of its reviewers, and every
/// line comment (for the diff).
async fn review_parts(
    state: &Arc<AppState>,
    repo: &Repo,
    issue: &Issue,
    render: &Render,
    head_now: Option<&str>,
) -> Result<(Vec<Entry>, ReviewSummary, Vec<LineView>), ApiError> {
    let reviews = state
        .store
        .list_reviews(&issue.id)
        .await
        .map_err(store_err("Failed to load the reviews"))?;
    let open = issue.state == "open";
    let mut entries = Vec::new();
    let mut all = Vec::new();
    // the latest verdict (not a plain comment) of each person
    let mut verdicts: Vec<(String, String, String)> = Vec::new();
    for r in reviews {
        let outdated = open
            && r.head_sha
                .as_deref()
                .zip(head_now)
                .is_some_and(|(then, now)| then != now);
        let lines: Vec<LineView> = r
            .comments
            .iter()
            .map(|c| LineView {
                id: c.id.clone(),
                path: c.path.clone(),
                side: c.side.clone(),
                line: c.line,
                body_html: render.html(&c.body),
                author: r.author.clone(),
                created_at: c.created_at,
                outdated,
            })
            .collect();
        if r.state != "commented" {
            verdicts.retain(|(id, _, _)| *id != r.author_id);
            verdicts.push((r.author_id.clone(), r.author.clone(), r.state.clone()));
        }
        all.extend(lines.iter().map(|l| LineView {
            id: l.id.clone(),
            path: l.path.clone(),
            side: l.side.clone(),
            line: l.line,
            body_html: l.body_html.clone(),
            author: l.author.clone(),
            created_at: l.created_at,
            outdated: l.outdated,
        }));
        entries.push(Entry {
            body_html: render.html(&r.body),
            id: r.id,
            event: "review".into(),
            author: r.author,
            body: r.body,
            created_at: r.created_at,
            updated_at: r.created_at,
            can_edit: false,
            review_state: Some(r.state),
            outdated,
            line_comments: lines,
        });
    }
    let mut summary = ReviewSummary::default();
    for (id, name, verdict) in verdicts {
        let counts = match state.store.get_user(&id).await {
            Ok(Some(u)) => can_write_repo(state, &u, repo).await,
            _ => false,
        };
        if !counts {
            continue;
        }
        if verdict == "approved" {
            summary.approved_by.push(name);
        } else {
            summary.changes_requested_by.push(name);
        }
    }
    Ok((entries, summary, all))
}

fn clean_path(p: &str) -> Result<String, ApiError> {
    if p.is_empty() || p.len() > 1024 || p.contains(['\0', '\n', '\r']) {
        return Err(ApiError::bad_request("A comment needs a file path"));
    }
    Ok(p.to_string())
}

async fn submit_review(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<ReviewReq>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    let issue = find(&state, &repo, number, Kind::Pull).await?;
    if !matches!(
        req.state.as_str(),
        "approved" | "changes_requested" | "commented"
    ) {
        return Err(ApiError::bad_request(
            "state is approved, changes_requested or commented",
        ));
    }
    let verdict = req.state != "commented";
    if verdict && me.user.id == issue.author_id {
        return Err(ApiError::bad_request(
            "You cannot approve or ask for changes to your own pull request",
        ));
    }
    if verdict && issue.state != "open" {
        return Err(ApiError::conflict(
            "This pull request is not open, so it can only be commented on",
        ));
    }
    let body = clean_body(&req.body, false)?;
    if req.comments.len() > MAX_REVIEW_COMMENTS {
        return Err(ApiError::bad_request(format!(
            "At most {MAX_REVIEW_COMMENTS} line comments per review"
        )));
    }
    let mut comments = Vec::new();
    for c in &req.comments {
        if !matches!(c.side.as_str(), "old" | "new") || !(1..=10_000_000).contains(&c.line) {
            return Err(ApiError::bad_request(
                "A line comment needs a side and a line",
            ));
        }
        let text = c.body.replace("\r\n", "\n");
        let text = text.trim_end();
        if text.trim().is_empty() || text.len() > MAX_LINE_COMMENT_BYTES || text.contains('\0') {
            return Err(ApiError::bad_request(
                "A line comment cannot be empty or longer than 8 KiB",
            ));
        }
        comments.push(NewLineComment {
            path: clean_path(&c.path)?,
            side: c.side.clone(),
            line: c.line,
            body: text.to_string(),
        });
    }
    if req.state != "approved" && body.trim().is_empty() && comments.is_empty() {
        return Err(ApiError::bad_request(
            "Say something: a review that asks for changes or only comments needs text or line comments",
        ));
    }
    not_too_chatty(&state, &me.user).await?;
    // the head the reviewer is looking at now
    let head_sha = {
        let _slot = state.guards.heavy_slot().await?;
        refresh_head(&state, &repo, &issue).await;
        open_repo(&repo_dir(&state, &repo))
            .ok()
            .and_then(|git| tg::ref_tip(&git, &head_ref_name(&issue)))
            .map(|o| o.to_string())
    };
    let mut text = body.clone();
    for c in &comments {
        text.push_str("\n\n");
        text.push_str(&c.body);
    }
    let review = state
        .store
        .add_review(&NewReview {
            issue_id: issue.id.clone(),
            author_id: me.user.id.clone(),
            state: req.state.clone(),
            body,
            head_sha,
            comments,
        })
        .await
        .map_err(store_err("Failed to save the review"))?;
    tell(
        &state,
        &repo,
        &issue,
        Event {
            actor: &me.user,
            summary: match req.state.as_str() {
                "approved" => "approved these changes",
                "changes_requested" => "asked for changes",
                _ => "reviewed",
            },
            text: &text,
            tell_owner: false,
            only_assigned: None,
        },
    )
    .await;
    fire_thread_as(
        &state,
        &repo,
        &issue,
        &me.user.username,
        "pull_request_review",
        "submitted",
        json!({ "review": {
            "state": review.state,
            "body": review.body,
            "author": review.author,
            "line_comments": review.comments.len(),
        } }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(ApiResponse::success(review))))
}

// ---------- labels and assignees ----------

const MAX_LABELS_PER_REPO: usize = 200;
const MAX_LABELS_ON_ISSUE: usize = 20;
const MAX_ASSIGNEES: usize = 10;

fn clean_label(
    name: &str,
    color: &str,
    description: &str,
) -> Result<(String, String, String), ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 50 || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "A label name is 1 to 50 characters without line breaks",
        ));
    }
    let color = color.trim().to_ascii_lowercase();
    let hex = color.strip_prefix('#').unwrap_or("");
    if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad_request("A label colour looks like #1f9fb5"));
    }
    let description = description.trim();
    if description.chars().count() > 100 || description.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "A label description is at most 100 characters on one line",
        ));
    }
    Ok((name.to_string(), color, description.to_string()))
}

#[derive(Serialize)]
struct LabelView {
    id: String,
    name: String,
    color: String,
    description: String,
    open: i64,
}

fn label_view(l: Label) -> LabelView {
    LabelView {
        id: l.id,
        name: l.name,
        color: l.color,
        description: l.description,
        open: l.open,
    }
}

async fn list_labels(
    auth: OptionalAuth,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = readable_repo(&state, &auth, &id).await?;
    let labels = state
        .store
        .list_labels(&repo.id)
        .await
        .map_err(store_err("Failed to list labels"))?;
    Ok(Json(ApiResponse::success(
        labels.into_iter().map(label_view).collect::<Vec<_>>(),
    )))
}

/// The repository for a caller who may triage it (write access).
async fn triager(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    id: &str,
) -> Result<(Repo, Standing), ApiError> {
    let (repo, me) = repo_for_writer(state, auth, id).await?;
    if !me.can_write {
        return Err(ApiError::forbidden(
            "You need write access to this repository to manage labels and assignees",
        ));
    }
    Ok((repo, me))
}

#[derive(Deserialize)]
struct LabelReq {
    name: String,
    color: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct LabelPatch {
    name: Option<String>,
    color: Option<String>,
    description: Option<String>,
}

fn label_conflict(e: crate::error::Error) -> ApiError {
    match e {
        crate::error::Error::AlreadyExists => {
            ApiError::conflict("This repository already has a label with that name")
        }
        other => ApiError::from_store(other, "Failed to save the label"),
    }
}

async fn create_label(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<LabelReq>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, _me) = triager(&state, &auth, &id).await?;
    let (name, color, description) = clean_label(&req.name, &req.color, &req.description)?;
    let existing = state
        .store
        .list_labels(&repo.id)
        .await
        .map_err(store_err("Failed to list labels"))?;
    if existing.len() >= MAX_LABELS_PER_REPO {
        return Err(ApiError::bad_request(format!(
            "A repository can have at most {MAX_LABELS_PER_REPO} labels"
        )));
    }
    let label = Label {
        id: uuid::Uuid::new_v4().to_string(),
        repo_id: repo.id,
        name,
        color,
        description,
        open: 0,
    };
    state
        .store
        .create_label(&label)
        .await
        .map_err(label_conflict)?;
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success(label_view(label))),
    ))
}

async fn default_labels(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, _me) = triager(&state, &auth, &id).await?;
    for (name, color, description) in crate::store::DEFAULT_LABELS {
        let label = Label {
            id: uuid::Uuid::new_v4().to_string(),
            repo_id: repo.id.clone(),
            name: (*name).into(),
            color: (*color).into(),
            description: (*description).into(),
            open: 0,
        };
        match state.store.create_label(&label).await {
            Ok(()) | Err(crate::error::Error::AlreadyExists) => {}
            Err(e) => return Err(ApiError::from_store(e, "Failed to create the labels")),
        }
    }
    let labels = state
        .store
        .list_labels(&repo.id)
        .await
        .map_err(store_err("Failed to list labels"))?;
    Ok(Json(ApiResponse::success(
        labels.into_iter().map(label_view).collect::<Vec<_>>(),
    )))
}

async fn edit_label(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, label_id)): Path<(String, String)>,
    Json(req): Json<LabelPatch>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, _me) = triager(&state, &auth, &id).await?;
    let current = state
        .store
        .list_labels(&repo.id)
        .await
        .map_err(store_err("Failed to list labels"))?
        .into_iter()
        .find(|l| l.id == label_id)
        .ok_or_else(|| ApiError::not_found("Label not found"))?;
    let (name, color, description) = clean_label(
        req.name.as_deref().unwrap_or(&current.name),
        req.color.as_deref().unwrap_or(&current.color),
        req.description.as_deref().unwrap_or(&current.description),
    )?;
    let label = Label {
        name,
        color,
        description,
        ..current
    };
    state
        .store
        .update_label(&label)
        .await
        .map_err(label_conflict)?;
    Ok(Json(ApiResponse::success(label_view(label))))
}

async fn delete_label(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, label_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, _me) = triager(&state, &auth, &id).await?;
    let gone = state
        .store
        .delete_label(&repo.id, &label_id)
        .await
        .map_err(store_err("Failed to delete the label"))?;
    if !gone {
        return Err(ApiError::not_found("Label not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn get_label_policy(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, _me) = repo_for_writer(&state, &auth, &id).await?;
    let policy = state
        .store
        .get_label_policy(&repo.id)
        .await
        .map_err(store_err("Failed to read the label policy"))?;
    Ok(Json(ApiResponse::success(json!({ "policy": policy }))))
}

#[derive(Deserialize)]
struct LabelPolicyReq {
    policy: String,
}

async fn put_label_policy(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<LabelPolicyReq>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    if !me.can_admin {
        return Err(ApiError::forbidden(
            "Only a repository admin can change who may label threads",
        ));
    }
    if !matches!(req.policy.as_str(), "author" | "writers") {
        return Err(ApiError::bad_request(
            "The policy is \"author\" or \"writers\"",
        ));
    }
    state
        .store
        .set_label_policy(&repo.id, &req.policy)
        .await
        .map_err(store_err("Failed to save the label policy"))?;
    Ok(Json(ApiResponse::success(json!({ "policy": req.policy }))))
}

/// Whether `me` may set labels on a thread opened by `author_id`: writers always; the author on
/// their own thread unless the repository limits labelling to writers.
async fn may_label(
    state: &Arc<AppState>,
    repo: &Repo,
    me: &Standing,
    author_id: &str,
) -> Result<bool, ApiError> {
    if me.can_write {
        return Ok(true);
    }
    if me.user.id != author_id {
        return Ok(false);
    }
    let policy = state
        .store
        .get_label_policy(&repo.id)
        .await
        .map_err(store_err("Failed to read the label policy"))?;
    Ok(policy == "author")
}

/// Label names to label ids; unknown names and too many labels are refused.
async fn label_ids(
    state: &Arc<AppState>,
    repo: &Repo,
    names: &[String],
    kind: Kind,
) -> Result<Vec<String>, ApiError> {
    if names.len() > MAX_LABELS_ON_ISSUE {
        return Err(ApiError::bad_request(format!(
            "At most {MAX_LABELS_ON_ISSUE} labels on one {}",
            kind.word().to_lowercase()
        )));
    }
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let known = state
        .store
        .list_labels(&repo.id)
        .await
        .map_err(store_err("Failed to list labels"))?;
    let mut ids = Vec::new();
    for wanted in names {
        let l = known
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(wanted.trim()))
            .ok_or_else(|| ApiError::bad_request(format!("There is no label {wanted}")))?;
        ids.push(l.id.clone());
    }
    Ok(ids)
}

/// The labels a new thread asks to start with, checked before anything is created. The opener is
/// the author, so this is the same rule as labelling one's own thread.
async fn starting_labels(
    state: &Arc<AppState>,
    repo: &Repo,
    me: &Standing,
    names: &[String],
    kind: Kind,
) -> Result<Vec<String>, ApiError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    if !may_label(state, repo, me, &me.user.id).await? {
        return Err(ApiError::forbidden(
            "Only people with write access may label a new thread in this repository",
        ));
    }
    label_ids(state, repo, names, kind).await
}

async fn apply_starting_labels(state: &Arc<AppState>, issue: &Issue, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    if let Err(e) = state.store.set_issue_labels(&issue.id, ids).await {
        tracing::warn!(error = %e, "could not apply the starting labels");
    }
}

#[derive(Deserialize)]
struct SetLabels {
    labels: Vec<String>,
}

async fn set_labels_issue(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<SetLabels>,
) -> Result<impl IntoResponse, ApiError> {
    set_labels(auth, state, id, number, req, Kind::Issue).await
}

async fn set_labels_pull(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<SetLabels>,
) -> Result<impl IntoResponse, ApiError> {
    set_labels(auth, state, id, number, req, Kind::Pull).await
}

async fn set_labels(
    auth: RequirePrincipal,
    state: Arc<AppState>,
    id: String,
    number: i64,
    req: SetLabels,
    kind: Kind,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = repo_for_writer(&state, &auth, &id).await?;
    let issue = find(&state, &repo, number, kind).await?;
    if !may_label(&state, &repo, &me, &issue.author_id).await? {
        return Err(ApiError::forbidden(
            "You may not change the labels of this thread",
        ));
    }
    let ids = label_ids(&state, &repo, &req.labels, kind).await?;
    state
        .store
        .set_issue_labels(&issue.id, &ids)
        .await
        .map_err(store_err("Failed to save the labels"))?;
    Ok(Json(ApiResponse::success(
        find(&state, &repo, number, kind).await?,
    )))
}

#[derive(Deserialize)]
struct SetAssignees {
    users: Vec<String>,
}

async fn set_assignees_issue(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<SetAssignees>,
) -> Result<impl IntoResponse, ApiError> {
    set_assignees(auth, state, id, number, req, Kind::Issue).await
}

async fn set_assignees_pull(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, number)): Path<(String, i64)>,
    Json(req): Json<SetAssignees>,
) -> Result<impl IntoResponse, ApiError> {
    set_assignees(auth, state, id, number, req, Kind::Pull).await
}

/// Whether `user` could read `repo` (so that assigning them does not draw them into one they
/// cannot see).
pub(crate) async fn can_read_repo(state: &Arc<AppState>, user: &User, repo: &Repo) -> bool {
    if !user.is_active {
        return false;
    }
    if repo.publicly_readable() {
        return true;
    }
    let Ok(Some(principal)) = state.store.get_principal(&user.principal_id).await else {
        return false;
    };
    check_repo_permission(
        state.store.as_ref(),
        &principal,
        repo,
        Permission::REPO_READ,
    )
    .await
    .unwrap_or(false)
}

async fn set_assignees(
    auth: RequirePrincipal,
    state: Arc<AppState>,
    id: String,
    number: i64,
    req: SetAssignees,
    kind: Kind,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, me) = triager(&state, &auth, &id).await?;
    let issue = find(&state, &repo, number, kind).await?;
    if req.users.len() > MAX_ASSIGNEES {
        return Err(ApiError::bad_request(format!(
            "At most {MAX_ASSIGNEES} assignees"
        )));
    }
    let mut ids = Vec::new();
    let mut newly: Vec<String> = Vec::new();
    for name in &req.users {
        let user = state
            .store
            .get_user_by_username(&name.trim().to_lowercase())
            .await
            .map_err(store_err("Failed to look up the user"))?
            .ok_or_else(|| ApiError::bad_request(format!("There is no user {name}")))?;
        if !can_read_repo(&state, &user, &repo).await {
            return Err(ApiError::bad_request(format!(
                "{name} cannot see this repository, so cannot be assigned to it"
            )));
        }
        if !issue
            .assignees
            .iter()
            .any(|a| a.eq_ignore_ascii_case(user.username.as_str()))
        {
            newly.push(user.id.clone());
        }
        ids.push(user.id);
    }
    state
        .store
        .set_issue_assignees(&issue.id, &ids)
        .await
        .map_err(store_err("Failed to save the assignees"))?;
    if !newly.is_empty() {
        tell(
            &state,
            &repo,
            &issue,
            Event {
                actor: &me.user,
                summary: "assigned you to this",
                text: "",
                tell_owner: false,
                only_assigned: Some(&newly),
            },
        )
        .await;
    }
    Ok(Json(ApiResponse::success(
        find(&state, &repo, number, kind).await?,
    )))
}

/// People who can be assigned: the owner and everyone the repository is shared with.
async fn assignable(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let (repo, _me) = triager(&state, &auth, &id).await?;
    let mut names: Vec<String> = Vec::new();
    if let Ok(Some(owner)) = state
        .store
        .get_principal_by_primary_namespace_id(&repo.namespace_id)
        .await
        && let Ok(Some(u)) = state.store.get_user_by_principal_id(&owner.id).await
    {
        names.push(u.username);
    }
    let grants = state
        .store
        .list_repo_grants_for_repo(&repo.id)
        .await
        .map_err(store_err("Failed to list collaborators"))?;
    for g in grants {
        if let Ok(Some(u)) = state.store.get_user_by_principal_id(&g.principal_id).await
            && u.is_active
            && !names.contains(&u.username)
        {
            names.push(u.username);
        }
    }
    names.sort();
    Ok(Json(ApiResponse::success(names)))
}
