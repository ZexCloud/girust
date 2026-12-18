//! Webhooks: a repository tells a URL when something happens in it.
//!
//! * **Who:** repository admins manage them (`/repos/{id}/hooks`). The secret is write-only: it
//!   is sealed with the server's key, never shown again, and used to sign each request
//!   (`X-Girust-Signature-256: sha256=<hex HMAC-SHA256 of the body>`).
//! * **Where to:** the server calls whatever URL an admin gives it, which makes it a way to
//!   reach networks the admin cannot. So only `http`/`https` URLs without credentials are
//!   accepted; the host is resolved by the server, every address must be a public one (unless
//!   `webhooks_allow_private` is on), and the request is pinned to the address that was checked,
//!   so a DNS answer that changes in between cannot redirect it. Redirects are not followed.
//! * **Delivery** is fire and forget: one attempt, ten seconds, no retries, at most 16 at a time
//!   server-wide. The outcome (status or error, no body) is kept for the newest 50 per webhook.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use hmac::{Hmac, KeyInit, Mac};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2_11::Sha256;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::auth::RequirePrincipal;
use crate::server::AppState;
use crate::server::response::{ApiError, ApiResponse};
use crate::server::user::access::require_repo_permission;
use crate::types::{Issue, Permission, Repo, WEBHOOK_EVENTS, Webhook, WebhookDelivery};

const MAX_HOOKS_PER_REPO: usize = 20;
const MAX_URL_LEN: usize = 2000;
const MAX_SECRET_LEN: usize = 256;
const TIMEOUT: Duration = Duration::from_secs(10);
/// Deliveries in flight at once, across the whole server.
static SLOTS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(16));

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/repos/{id}/hooks", get(list).post(create))
        .route(
            "/repos/{id}/hooks/{hook_id}",
            axum::routing::patch(update).delete(remove),
        )
        .route("/repos/{id}/hooks/{hook_id}/deliveries", get(deliveries))
        .route("/repos/{id}/hooks/{hook_id}/ping", post(ping))
}

/// The context a webhook secret is sealed under (so one cannot be moved to another webhook).
pub fn secret_context(hook_id: &str) -> String {
    format!("webhook:{hook_id}")
}

// ---------- which addresses may be called ----------

/// Whether `ip` is a public address: not loopback, private, link-local, shared (CGNAT),
/// documentation, benchmarking, multicast, reserved or unspecified, and, for IPv6, not one of
/// those hiding inside a mapped, translated or tunnelled IPv4 address.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_broadcast()
        || a.is_multicast()
        || o[0] == 0 // "this network"
        || (o[0] == 100 && (64..=127).contains(&o[1])) // shared address space
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // protocol assignments
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // documentation
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // documentation
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // documentation
        || o[0] >= 240) // reserved
}

fn is_public_v6(a: Ipv6Addr) -> bool {
    let s = a.segments();
    // an IPv4 address carried inside: mapped (::ffff:a.b.c.d), compatible (::a.b.c.d),
    // NAT64 (64:ff9b::/96) and 6to4 (2002::/16)
    if let Some(v4) = a.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let embedded =
        |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    if s[..6] == [0, 0, 0, 0, 0, 0] {
        return false; // unspecified, loopback and the old IPv4-compatible range
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return is_public_v4(embedded(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return is_public_v4(embedded(s[1], s[2]));
    }
    !(a.is_unspecified()
        || a.is_loopback()
        || a.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // unique local
        || (s[0] & 0xffc0) == 0xfe80 // link-local
        || (s[0] & 0xffc0) == 0xfec0 // site-local (deprecated)
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x2001 && s[1] == 0) // Teredo
        || s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // discard-only
}

/// A URL we are willing to call, or why not.
fn parse_url(raw: &str) -> Result<reqwest::Url, String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_URL_LEN {
        return Err("The URL is empty or too long".into());
    }
    let url = reqwest::Url::parse(raw).map_err(|_| "That is not a valid URL".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("Only http and https URLs can be called".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(
            "Put no username or password in the URL; use the secret to sign requests".into(),
        );
    }
    if url.host().is_none() {
        return Err("The URL has no host".into());
    }
    Ok(url)
}

/// The URL plus the address to connect to, which has been checked.
async fn resolve_target(
    url: &reqwest::Url,
    allow_private: bool,
) -> Result<(String, SocketAddr), String> {
    use url::Host;
    let port = url.port_or_known_default().unwrap_or(80);
    let (host_name, addrs): (String, Vec<SocketAddr>) = match url.host() {
        Some(Host::Ipv4(ip)) => (ip.to_string(), vec![SocketAddr::new(IpAddr::V4(ip), port)]),
        Some(Host::Ipv6(ip)) => (ip.to_string(), vec![SocketAddr::new(IpAddr::V6(ip), port)]),
        Some(Host::Domain(d)) => {
            let found =
                tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((d, port)))
                    .await
                    .map_err(|_| "The host name did not resolve in time".to_string())?
                    .map_err(|_| "The host name did not resolve".to_string())?
                    .collect::<Vec<_>>();
            (d.to_string(), found)
        }
        None => return Err("The URL has no host".into()),
    };
    if addrs.is_empty() {
        return Err("The host name did not resolve".into());
    }
    // every answer must be allowed: a name that also points somewhere private is refused
    if !allow_private && addrs.iter().any(|a| !is_public(a.ip())) {
        return Err("That address is on a private network, which webhooks may not call".into());
    }
    Ok((host_name, addrs[0]))
}

// ---------- sending ----------

type HmacSha256 = Hmac<Sha256>;

/// `sha256=<hex>` of the HMAC-SHA256 of `body` under `secret`.
pub fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC takes any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

struct Outcome {
    status: Option<i64>,
    error: String,
}

async fn send(
    state: &Arc<AppState>,
    hook: &Webhook,
    event: &str,
    delivery: &str,
    body: String,
) -> Outcome {
    let fail = |e: &str| Outcome {
        status: None,
        error: e.to_string(),
    };
    let url = match parse_url(&hook.url) {
        Ok(u) => u,
        Err(e) => return fail(&e),
    };
    let allow = state.limits.webhooks_allow_private != 0;
    let (host, addr) = match resolve_target(&url, allow).await {
        Ok(t) => t,
        Err(e) => return fail(&e),
    };
    let secret = if hook.secret.is_empty() {
        None
    } else {
        match state.secrets.open(&hook.secret, &secret_context(&hook.id)) {
            Ok(s) => Some(s),
            Err(_) => return fail("The secret could not be read; set it again"),
        }
    };
    let client = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .user_agent(concat!("girust-webhook/", env!("CARGO_PKG_VERSION")))
        .resolve(&host, addr)
        .build()
    {
        Ok(c) => c,
        Err(_) => return fail("The HTTP client could not be built"),
    };
    let mut req = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Girust-Event", event)
        .header("X-Girust-Delivery", delivery);
    if let Some(secret) = secret {
        req = req.header("X-Girust-Signature-256", sign(&secret, body.as_bytes()));
    }
    match req.body(body).send().await {
        Ok(r) => {
            let code = r.status().as_u16() as i64;
            Outcome {
                status: Some(code),
                error: if r.status().is_success() {
                    String::new()
                } else {
                    format!("The server answered {code}")
                },
            }
        }
        Err(e) if e.is_timeout() => fail("Timed out"),
        Err(e) if e.is_connect() => fail("Could not connect"),
        Err(_) => fail("The request failed"),
    }
}

/// One attempt, recorded. Waits for a free slot first.
async fn deliver(state: Arc<AppState>, hook: Webhook, event: String, body: String) {
    let Ok(_slot) = SLOTS.acquire().await else {
        return;
    };
    let id = Uuid::new_v4().to_string();
    let started = Instant::now();
    let out = send(&state, &hook, &event, &id, body).await;
    let record = WebhookDelivery {
        id,
        hook_id: hook.id.clone(),
        event,
        status: out.status,
        error: out.error,
        duration_ms: started.elapsed().as_millis() as i64,
        created_at: Timestamp::now(),
    };
    if let Err(e) = state.store.record_delivery(&record).await {
        tracing::warn!(error = %e, "could not record a webhook delivery");
    }
}

/// Sends `payload` to every active webhook of `repo` that wants `event`, in the background.
pub async fn fire(state: &Arc<AppState>, repo: &Repo, event: &str, payload: Value) {
    let hooks = match state.store.webhooks_for_event(&repo.id, event).await {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "could not load webhooks");
            return;
        }
    };
    if hooks.is_empty() {
        return;
    }
    let owner = repository_json(state, repo).await;
    let mut payload = payload;
    if let Value::Object(map) = &mut payload {
        map.insert("repository".into(), owner);
    }
    let body = payload.to_string();
    for hook in hooks {
        tokio::spawn(deliver(
            state.clone(),
            hook,
            event.to_string(),
            body.clone(),
        ));
    }
}

/// Whether anything is listening for `event`, so callers can skip building a payload.
pub async fn wanted(state: &Arc<AppState>, repo_id: &str, event: &str) -> bool {
    state
        .store
        .webhooks_for_event(repo_id, event)
        .await
        .map(|h| !h.is_empty())
        .unwrap_or(false)
}

async fn repository_json(state: &Arc<AppState>, repo: &Repo) -> Value {
    let owner = state
        .store
        .get_namespace(&repo.namespace_id)
        .await
        .ok()
        .flatten()
        .map(|n| n.name)
        .unwrap_or_default();
    let url = state
        .public_base_url
        .as_deref()
        .map(|b| format!("{}/{}/{}", b.trim_end_matches('/'), owner, repo.name));
    json!({
        "id": repo.id,
        "name": repo.name,
        "owner": owner,
        "full_name": format!("{owner}/{}", repo.name),
        "private": !repo.public,
        "url": url,
    })
}

/// The part of a payload that describes an issue or pull request.
pub fn thread_json(state: &Arc<AppState>, repo: &Repo, owner: &str, issue: &Issue) -> Value {
    let kind = if issue.kind == "pull" {
        "pulls"
    } else {
        "issues"
    };
    let url = state.public_base_url.as_deref().map(|b| {
        format!(
            "{}/{owner}/{}/{kind}/{}",
            b.trim_end_matches('/'),
            repo.name,
            issue.number
        )
    });
    let mut v = json!({
        "number": issue.number,
        "title": issue.title,
        "body": issue.body,
        "state": issue.state,
        "author": issue.author,
        "labels": issue.labels.iter().map(|l| l.name.clone()).collect::<Vec<_>>(),
        "assignees": issue.assignees,
        "url": url,
    });
    if issue.kind == "pull"
        && let Value::Object(m) = &mut v
    {
        m.insert("base".into(), json!(issue.base_ref));
        m.insert("head".into(), json!(issue.head_ref));
    }
    v
}

/// Tells the webhooks about something that happened in an issue or pull request.
pub async fn fire_thread(
    state: &Arc<AppState>,
    repo: &Repo,
    issue: &Issue,
    actor: &str,
    action: &str,
    extra: Value,
) {
    let event = if issue.kind == "pull" {
        "pull_request"
    } else {
        "issues"
    };
    fire_thread_as(state, repo, issue, actor, event, action, extra).await;
}

pub async fn fire_thread_as(
    state: &Arc<AppState>,
    repo: &Repo,
    issue: &Issue,
    actor: &str,
    event: &str,
    action: &str,
    extra: Value,
) {
    if !wanted(state, &repo.id, event).await {
        return;
    }
    let owner = state
        .store
        .get_namespace(&repo.namespace_id)
        .await
        .ok()
        .flatten()
        .map(|n| n.name)
        .unwrap_or_default();
    let thread = thread_json(state, repo, &owner, issue);
    let key = if issue.kind == "pull" {
        "pull_request"
    } else {
        "issue"
    };
    let mut payload = json!({ "event": event, "action": action, "sender": actor, key: thread });
    if let (Value::Object(p), Value::Object(e)) = (&mut payload, extra) {
        p.extend(e);
    }
    fire(state, repo, event, payload).await;
}

// ---------- push ----------

/// Branch and tag tips of a repository, by full reference name.
pub type Refs = std::collections::BTreeMap<String, String>;

fn read_refs(path: &std::path::Path) -> Refs {
    let mut out = Refs::new();
    let Ok(git) = git2::Repository::open(path) else {
        return out;
    };
    if let Ok(iter) = git.references() {
        for r in iter.flatten() {
            let (Some(name), Some(oid)) = (r.name().ok(), r.target()) else {
                continue;
            };
            if name.starts_with("refs/heads/") || name.starts_with("refs/tags/") {
                out.insert(name.to_string(), oid.to_string());
            }
        }
    }
    out
}

/// The branch and tag tips now, for comparing after a push; `None` (and no work) when no webhook
/// wants push events.
pub async fn push_snapshot(
    state: &Arc<AppState>,
    repo_id: &str,
    path: &std::path::Path,
) -> Option<Refs> {
    if !wanted(state, repo_id, "push").await {
        return None;
    }
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_refs(&path))
        .await
        .ok()
}

/// A short summary of the commits a push added to `name` (at most 20).
fn commits_between(git: &git2::Repository, before: Option<&str>, after: &str) -> Vec<Value> {
    let Ok(mut walk) = git.revwalk() else {
        return Vec::new();
    };
    let Ok(tip) = git2::Oid::from_str(after) else {
        return Vec::new();
    };
    if walk.push(tip).is_err() {
        return Vec::new();
    }
    if let Some(b) = before.and_then(|b| git2::Oid::from_str(b).ok()) {
        let _ = walk.hide(b);
    }
    walk.take(20)
        .flatten()
        .filter_map(|oid| git.find_commit(oid).ok())
        .map(|c| {
            json!({
                "id": c.id().to_string(),
                "message": c.summary().unwrap_or_default(),
                "author": c.author().name().unwrap_or_default(),
            })
        })
        .collect()
}

/// Compares the repository with `before` and tells the webhooks what the push changed.
pub async fn push_fire(
    state: &Arc<AppState>,
    repo: &Repo,
    path: &std::path::Path,
    before: Refs,
    pusher: String,
) {
    let path = path.to_path_buf();
    let changes = tokio::task::spawn_blocking(move || {
        let after = read_refs(&path);
        let git = git2::Repository::open(&path).ok();
        let mut changes = Vec::new();
        for (name, sha) in &after {
            if before.get(name) == Some(sha) {
                continue;
            }
            let old = before.get(name).map(String::as_str);
            let commits = git
                .as_ref()
                .map(|g| commits_between(g, old, sha))
                .unwrap_or_default();
            changes.push(json!({
                "ref": name,
                "kind": if old.is_some() { "updated" } else { "created" },
                "before": old,
                "after": sha,
                "commits": commits,
            }));
        }
        for (name, sha) in &before {
            if !after.contains_key(name) {
                changes.push(json!({
                    "ref": name, "kind": "deleted", "before": sha, "after": Value::Null, "commits": [],
                }));
            }
        }
        changes
    })
    .await
    .unwrap_or_default();
    if changes.is_empty() {
        return;
    }
    fire(
        state,
        repo,
        "push",
        json!({ "event": "push", "sender": pusher, "changes": changes }),
    )
    .await;
}

/// The account name behind a principal, for the `sender` of a push.
pub async fn pusher_name(state: &Arc<AppState>, principal_id: Option<&str>) -> String {
    match principal_id {
        Some(id) => state
            .store
            .get_user_by_principal_id(id)
            .await
            .ok()
            .flatten()
            .map(|u| u.username)
            .unwrap_or_else(|| "unknown".into()),
        None => "unknown".into(),
    }
}

// ---------- management ----------

#[derive(Serialize)]
struct HookView {
    id: String,
    url: String,
    events: Vec<String>,
    active: bool,
    has_secret: bool,
    created_at: Timestamp,
}

fn view(h: &Webhook) -> HookView {
    HookView {
        id: h.id.clone(),
        url: h.url.clone(),
        events: h.events.clone(),
        active: h.active,
        has_secret: !h.secret.is_empty(),
        created_at: h.created_at,
    }
}

fn store_err(what: &'static str) -> impl Fn(crate::error::Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

async fn admin_repo(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    id: &str,
) -> Result<Repo, ApiError> {
    let repo = state
        .store
        .get_repo_by_id(id)
        .await
        .map_err(store_err("Failed to load the repository"))?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    if !auth.token.scope_allows(&repo.id, Permission::REPO_ADMIN) {
        return Err(ApiError::forbidden(
            "This token cannot manage webhooks here",
        ));
    }
    require_repo_permission(
        state.store.as_ref(),
        &auth.principal,
        &repo,
        Permission::REPO_ADMIN,
    )
    .await?;
    Ok(repo)
}

fn clean_events(events: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::new();
    for e in events {
        if !WEBHOOK_EVENTS.contains(&e.as_str()) {
            return Err(ApiError::bad_request(format!(
                "Unknown event {e}; the events are {}",
                WEBHOOK_EVENTS.join(", ")
            )));
        }
        if !out.contains(e) {
            out.push(e.clone());
        }
    }
    if out.is_empty() {
        return Err(ApiError::bad_request("Choose at least one event"));
    }
    Ok(out)
}

async fn check_url(state: &Arc<AppState>, raw: &str) -> Result<String, ApiError> {
    let url = parse_url(raw).map_err(ApiError::bad_request)?;
    // an address that is plainly private is refused now, with a reason; names are checked on each call
    if state.limits.webhooks_allow_private == 0 {
        let literal = match url.host() {
            Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
            _ => None,
        };
        if literal.is_some_and(|ip| !is_public(ip)) {
            return Err(ApiError::bad_request(
                "That address is on a private network, which webhooks may not call",
            ));
        }
    }
    Ok(url.to_string())
}

fn clean_secret(s: &str) -> Result<(), ApiError> {
    if s.len() > MAX_SECRET_LEN || s.contains(['\r', '\n', '\0']) {
        return Err(ApiError::bad_request(format!(
            "The secret is one line of at most {MAX_SECRET_LEN} characters"
        )));
    }
    Ok(())
}

async fn list(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = admin_repo(&state, &auth, &id).await?;
    let hooks = state
        .store
        .list_webhooks(&repo.id)
        .await
        .map_err(store_err("Failed to list webhooks"))?;
    Ok(Json(ApiResponse::success(
        hooks.iter().map(view).collect::<Vec<_>>(),
    )))
}

#[derive(Deserialize)]
struct CreateHook {
    url: String,
    #[serde(default)]
    secret: String,
    events: Vec<String>,
}

async fn create(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<CreateHook>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = admin_repo(&state, &auth, &id).await?;
    let url = check_url(&state, &req.url).await?;
    let events = clean_events(&req.events)?;
    clean_secret(&req.secret)?;
    let hook_id = Uuid::new_v4().to_string();
    let now = Timestamp::now();
    let hook = Webhook {
        secret: if req.secret.is_empty() {
            String::new()
        } else {
            state.secrets.seal(&req.secret, &secret_context(&hook_id))
        },
        id: hook_id,
        repo_id: repo.id,
        url,
        events,
        active: true,
        created_at: now,
        updated_at: now,
    };
    match state.store.create_webhook(&hook, MAX_HOOKS_PER_REPO).await {
        Ok(()) => {}
        Err(crate::error::Error::LimitExceeded(m)) => return Err(ApiError::forbidden(m)),
        Err(e) => return Err(ApiError::from_store(e, "Failed to create the webhook")),
    }
    Ok((StatusCode::CREATED, Json(ApiResponse::success(view(&hook)))))
}

#[derive(Deserialize)]
struct UpdateHook {
    url: Option<String>,
    /// A new secret; an empty string removes it. Absent keeps the current one.
    secret: Option<String>,
    events: Option<Vec<String>>,
    active: Option<bool>,
}

async fn update(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, hook_id)): Path<(String, String)>,
    Json(req): Json<UpdateHook>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = admin_repo(&state, &auth, &id).await?;
    let mut hook = state
        .store
        .get_webhook(&repo.id, &hook_id)
        .await
        .map_err(store_err("Failed to load the webhook"))?
        .ok_or_else(|| ApiError::not_found("Webhook not found"))?;
    if let Some(u) = &req.url {
        hook.url = check_url(&state, u).await?;
    }
    if let Some(e) = &req.events {
        hook.events = clean_events(e)?;
    }
    if let Some(s) = &req.secret {
        clean_secret(s)?;
        hook.secret = if s.is_empty() {
            String::new()
        } else {
            state.secrets.seal(s, &secret_context(&hook.id))
        };
    }
    if let Some(a) = req.active {
        hook.active = a;
    }
    state
        .store
        .update_webhook(&hook)
        .await
        .map_err(store_err("Failed to save the webhook"))?;
    Ok(Json(ApiResponse::success(view(&hook))))
}

async fn remove(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, hook_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = admin_repo(&state, &auth, &id).await?;
    if !state
        .store
        .delete_webhook(&repo.id, &hook_id)
        .await
        .map_err(store_err("Failed to delete the webhook"))?
    {
        return Err(ApiError::not_found("Webhook not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn deliveries(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, hook_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = admin_repo(&state, &auth, &id).await?;
    let hook = state
        .store
        .get_webhook(&repo.id, &hook_id)
        .await
        .map_err(store_err("Failed to load the webhook"))?
        .ok_or_else(|| ApiError::not_found("Webhook not found"))?;
    let list = state
        .store
        .list_deliveries(&hook.id, 50)
        .await
        .map_err(store_err("Failed to load deliveries"))?;
    Ok(Json(ApiResponse::success(list)))
}

/// Sends a `ping` to one webhook now, whatever events it wants, and waits for the outcome.
async fn ping(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, hook_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = admin_repo(&state, &auth, &id).await?;
    let hook = state
        .store
        .get_webhook(&repo.id, &hook_id)
        .await
        .map_err(store_err("Failed to load the webhook"))?
        .ok_or_else(|| ApiError::not_found("Webhook not found"))?;
    let body = json!({
        "event": "ping",
        "zen": "Keep it simple.",
        "repository": repository_json(&state, &repo).await,
    })
    .to_string();
    deliver(state.clone(), hook.clone(), "ping".into(), body).await;
    let last = state
        .store
        .list_deliveries(&hook.id, 1)
        .await
        .map_err(store_err("Failed to load deliveries"))?
        .into_iter()
        .next();
    Ok(Json(ApiResponse::success(last)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_pass() {
        for ok in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
        ] {
            assert!(is_public(ip(ok)), "{ok}");
        }
        for bad in [
            "127.0.0.1",
            "127.8.9.10",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.9",
            "240.0.0.1",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "2002:7f00:1::1",
            "2002:c0a8:101::1",
            "::7f00:1",
            "2001::1",
        ] {
            assert!(!is_public(ip(bad)), "{bad}");
        }
        // the edges of the ranges
        assert!(is_public(ip("172.15.255.255")) && is_public(ip("172.32.0.0")));
        assert!(is_public(ip("100.63.255.255")) && is_public(ip("100.128.0.0")));
        assert!(is_public(ip("::ffff:8.8.8.8")) && is_public(ip("64:ff9b::808:808")));
    }

    #[test]
    fn urls_are_checked_before_anything_is_sent() {
        assert!(parse_url("https://example.org/hook").is_ok());
        assert!(parse_url("http://example.org:8080/x?y=1").is_ok());
        for bad in [
            "",
            "ftp://example.org/",
            "file:///etc/passwd",
            "gopher://x/",
            "javascript:alert(1)",
            "https://user:pw@example.org/",
            "https://user@example.org/",
            "example.org/hook",
            "http://",
            "data:text/plain,hi",
        ] {
            assert!(parse_url(bad).is_err(), "{bad}");
        }
        assert!(parse_url(&format!("https://example.org/{}", "a".repeat(3000))).is_err());
    }

    #[tokio::test]
    async fn a_target_is_resolved_and_checked_before_it_is_called() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        for private in [
            "http://127.0.0.1/",
            "http://[::1]:9000/",
            "http://10.0.0.5/",
            "http://localhost/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:7f00:1]/",
        ] {
            assert!(
                resolve_target(&u(private), false).await.is_err(),
                "{private}"
            );
            // allowed when the operator says so
            assert!(
                resolve_target(&u(private), true).await.is_ok(),
                "{private} allowed"
            );
        }
        let (host, addr) = resolve_target(&u("http://8.8.8.8:81/x"), false)
            .await
            .unwrap();
        assert_eq!(
            (host.as_str(), addr),
            ("8.8.8.8", "8.8.8.8:81".parse().unwrap())
        );
    }

    #[test]
    fn signatures_match_the_documented_scheme() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?"
        assert_eq!(
            sign("Jefe", b"what do ya want for nothing?"),
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
