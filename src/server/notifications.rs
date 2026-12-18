//! Notifications: who hears about what happens in an issue or pull request.
//!
//! One row per person and thread (see migration 14). The people told about an event are the
//! ones `@mentioned` in its text, the assignees, the author, everyone who has already commented
//! and, for a new thread, the owner of the repository. Never the person who did it, and never
//! anyone who cannot read the repository. Email is opt-in per account, only goes to a verified
//! address, only when a thread newly turns unread, and at most 20 an hour per person.

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    response::IntoResponse,
    routing::{get, post},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::auth::RequirePrincipal;
use crate::mail::Mail;
use crate::server::AppState;
use crate::server::accounts::current_user;
use crate::server::response::{ApiError, ApiResponse};
use crate::server::tracker::can_read_repo;
use crate::types::{Issue, NewNotification, Repo, User};

/// Most people told about one event; a text that mentions hundreds tells the first of them.
const MAX_RECIPIENTS: usize = 50;
/// Most emails to one person per hour.
const EMAILS_PER_HOUR: usize = 20;
const PAGE: usize = 30;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/notifications", get(list))
        .route("/notifications/count", get(count))
        .route("/notifications/read-all", post(read_all))
        .route(
            "/notifications/settings",
            get(get_settings).put(put_settings),
        )
        .route("/notifications/{id}/read", post(read_one))
}

fn store_err(what: &'static str) -> impl Fn(crate::error::Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

fn rank(reason: &str) -> u8 {
    match reason {
        "mention" => 5,
        "assigned" => 4,
        "author" => 3,
        "owner" => 2,
        _ => 1,
    }
}

/// What happened, for the people who are told.
pub struct Event<'a> {
    pub actor: &'a User,
    /// A few words: "commented", "closed this".
    pub summary: &'a str,
    /// Text that may `@mention` people (a comment or a description).
    pub text: &'a str,
    /// Also tell the owner of the repository (a new thread).
    pub tell_owner: bool,
    /// Tell only these people (by id) in the role "assigned" and nobody else.
    pub only_assigned: Option<&'a [String]>,
}

/// Records the notifications for an event and sends the emails that are due. Failures are
/// logged and never fail the request that caused them.
pub async fn tell(state: &Arc<AppState>, repo: &Repo, issue: &Issue, ev: Event<'_>) {
    if let Err(e) = tell_inner(state, repo, issue, ev).await {
        tracing::warn!(error = %e, "could not record notifications");
    }
}

async fn tell_inner(
    state: &Arc<AppState>,
    repo: &Repo,
    issue: &Issue,
    ev: Event<'_>,
) -> Result<(), crate::error::Error> {
    let store = state.store.as_ref();
    let mut who: HashMap<String, &'static str> = HashMap::new();
    let mut add = |id: String, reason: &'static str| {
        let slot = who.entry(id).or_insert(reason);
        if rank(reason) > rank(slot) {
            *slot = reason;
        }
    };
    if let Some(only) = ev.only_assigned {
        for id in only {
            add(id.clone(), "assigned");
        }
    } else {
        for name in crate::markdown::mentions(ev.text)
            .into_iter()
            .take(MAX_RECIPIENTS)
        {
            if let Some(u) = store.get_user_by_username(&name).await? {
                add(u.id, "mention");
            }
        }
        for name in &issue.assignees {
            if let Some(u) = store.get_user_by_username(name).await? {
                add(u.id, "assigned");
            }
        }
        add(issue.author_id.clone(), "author");
        for id in store.thread_participants(&issue.id).await? {
            add(id, "participating");
        }
        if ev.tell_owner
            && let Some(ns) = store.get_namespace(&repo.namespace_id).await?
            && let Some(u) = store.get_user_by_username(&ns.name).await?
        {
            add(u.id, "owner");
        }
    }
    who.remove(&ev.actor.id);

    let mut items = Vec::new();
    let mut users: HashMap<String, User> = HashMap::new();
    let mut ids: Vec<(String, &'static str)> = who.into_iter().collect();
    ids.sort(); // the same order every time
    for (id, reason) in ids.into_iter().take(MAX_RECIPIENTS) {
        let Some(user) = store.get_user(&id).await? else {
            continue;
        };
        if !can_read_repo(state, &user, repo).await {
            continue;
        }
        items.push(NewNotification {
            user_id: id.clone(),
            issue_id: issue.id.clone(),
            reason: reason.into(),
            actor_id: ev.actor.id.clone(),
            summary: ev.summary.into(),
        });
        users.insert(id, user);
    }
    if items.is_empty() {
        return Ok(());
    }
    let fresh = store.notify(&items).await?;
    if state.mailer.is_some() {
        for id in fresh {
            if let Some(user) = users.remove(&id) {
                email_if_wanted(state, repo, issue, &ev, user).await;
            }
        }
    }
    Ok(())
}

async fn email_if_wanted(
    state: &Arc<AppState>,
    repo: &Repo,
    issue: &Issue,
    ev: &Event<'_>,
    user: User,
) {
    let (Some(mailer), Some(base)) = (state.mailer.clone(), state.public_base_url.clone()) else {
        return;
    };
    if !user.email_verified
        || !state
            .store
            .get_notify_email(&user.id)
            .await
            .unwrap_or(false)
    {
        return;
    }
    // at most EMAILS_PER_HOUR a person: the notifications of the last hour are the count
    let hour_ago = Timestamp::now() - jiff::SignedDuration::from_hours(1);
    let recent = state
        .store
        .list_notifications(&user.id, false, EMAILS_PER_HOUR + 1, 0)
        .await
        .unwrap_or_default();
    if recent.len() > EMAILS_PER_HOUR && recent[EMAILS_PER_HOUR].updated_at > hour_ago {
        return;
    }
    let Ok(Some(ns)) = state.store.get_namespace(&repo.namespace_id).await else {
        return;
    };
    let kind = if issue.kind == "pull" {
        "pulls"
    } else {
        "issues"
    };
    let url = format!(
        "{}/{}/{}/{kind}/{}",
        base.trim_end_matches('/'),
        ns.name,
        repo.name,
        issue.number
    );
    // only what the server knows is in it: no one else's text is copied into an email
    let single_line = |s: &str| s.replace(['\r', '\n'], " ");
    let mail = Mail {
        to: user.email.clone(),
        subject: single_line(&format!(
            "[{}/{}] {} (#{})",
            ns.name, repo.name, issue.title, issue.number
        )),
        body: format!(
            "{} {} on {}/{}#{}.\n\n{url}\n\nYou are getting this because you turned on email for notifications.\nTurn it off under Notifications on your account page.\n",
            ev.actor.username, ev.summary, ns.name, repo.name, issue.number
        ),
    };
    tokio::spawn(async move {
        if let Err(e) = mailer.send(mail).await {
            tracing::warn!(error = %e, "notification email failed");
        }
    });
}

#[derive(Deserialize)]
struct ListParams {
    #[serde(default)]
    unread: bool,
    #[serde(default)]
    page: usize,
}

#[derive(Serialize)]
struct Listed {
    items: Vec<crate::types::NotificationView>,
    unread: i64,
    has_more: bool,
}

async fn list(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Query(p): Query<ListParams>,
) -> Result<impl IntoResponse, ApiError> {
    let me = current_user(&state, &auth).await?;
    let page = p.page.min(1000);
    let mut rows = state
        .store
        .list_notifications(&me.id, p.unread, PAGE + 1, page * PAGE)
        .await
        .map_err(store_err("Failed to load notifications"))?;
    let has_more = rows.len() > PAGE;
    rows.truncate(PAGE);
    // a repository the person can no longer read (access removed, made private) is not listed
    let mut allowed: HashMap<String, bool> = HashMap::new();
    let mut shown = Vec::new();
    for row in rows {
        let ok = match allowed.get(&row.repo_id) {
            Some(ok) => *ok,
            None => {
                let ok = match state
                    .store
                    .get_repo_by_id(&row.repo_id)
                    .await
                    .map_err(store_err("Failed to load repository"))?
                {
                    Some(repo) => can_read_repo(&state, &me, &repo).await,
                    None => false,
                };
                allowed.insert(row.repo_id.clone(), ok);
                ok
            }
        };
        if ok {
            shown.push(row);
        }
    }
    let unread = state
        .store
        .count_unread_notifications(&me.id)
        .await
        .map_err(store_err("Failed to count notifications"))?;
    Ok(Json(ApiResponse::success(Listed {
        items: shown,
        unread,
        has_more,
    })))
}

async fn count(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let me = current_user(&state, &auth).await?;
    let unread = state
        .store
        .count_unread_notifications(&me.id)
        .await
        .map_err(store_err("Failed to count notifications"))?;
    Ok(Json(ApiResponse::success(
        serde_json::json!({ "unread": unread }),
    )))
}

async fn read_all(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let me = current_user(&state, &auth).await?;
    let n = state
        .store
        .mark_all_notifications_read(&me.id)
        .await
        .map_err(store_err("Failed to mark them read"))?;
    Ok(Json(ApiResponse::success(
        serde_json::json!({ "marked": n }),
    )))
}

async fn read_one(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let me = current_user(&state, &auth).await?;
    if !state
        .store
        .mark_notification_read(&me.id, &id)
        .await
        .map_err(store_err("Failed to mark it read"))?
    {
        return Err(ApiError::not_found("Notification not found"));
    }
    Ok(Json(ApiResponse::success(
        serde_json::json!({ "ok": true }),
    )))
}

#[derive(Serialize, Deserialize)]
struct Settings {
    /// Email about notifications (to a verified address).
    email: bool,
    /// Email can be sent at all: the server has a mailer and the address is verified.
    #[serde(default, skip_deserializing)]
    email_available: bool,
}

async fn get_settings(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let me = current_user(&state, &auth).await?;
    let email = state
        .store
        .get_notify_email(&me.id)
        .await
        .map_err(store_err("Failed to load the setting"))?;
    Ok(Json(ApiResponse::success(Settings {
        email,
        email_available: state.mailer.is_some()
            && state.public_base_url.is_some()
            && me.email_verified,
    })))
}

async fn put_settings(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<Settings>,
) -> Result<impl IntoResponse, ApiError> {
    let me = current_user(&state, &auth).await?;
    state
        .store
        .set_notify_email(&me.id, req.email)
        .await
        .map_err(store_err("Failed to save the setting"))?;
    get_settings(auth, State(state)).await
}
