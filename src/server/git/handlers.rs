use std::sync::Arc;

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use serde::Deserialize;
use tracing::warn;
use uuid::Uuid;

use super::auth::{GitAuth, GitAuthError, check_git_access, extract_git_auth};
use super::process::{
    GitService, calculate_repo_size, format_pkt_line_header, init_bare_repo, repo_path,
    run_git_command, stream_git_service, wants_protocol_v2,
};
use crate::server::AppState;
use crate::types::{Namespace, Repo};

#[derive(Deserialize)]
pub struct InfoRefsQuery {
    service: Option<String>,
}

#[derive(Deserialize)]
pub struct GitPathParams {
    namespace: String,
    repo: String,
}

struct GitContext {
    git_auth: GitAuth,
    namespace: Namespace,
    repo: Option<Repo>,
    repo_name: String,
}

fn git_error_response(err: GitAuthError) -> Response {
    let mut response = (err.status_code(), err.message()).into_response();

    if err.requires_auth_header() {
        response.headers_mut().insert(
            "WWW-Authenticate",
            "Basic realm=\"girust\"".parse().unwrap(),
        );
    }

    response
}

fn strip_git_suffix(name: &str) -> &str {
    name.strip_suffix(".git").unwrap_or(name)
}

fn validate_repo_name(name: &str) -> Result<(), GitAuthError> {
    if name.is_empty() || name.len() > 100 {
        return Err(GitAuthError::InvalidRepoName);
    }

    let valid = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');

    if !valid {
        return Err(GitAuthError::InvalidRepoName);
    }

    Ok(())
}

async fn resolve_git_context(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    params: &GitPathParams,
) -> Result<GitContext, GitAuthError> {
    let repo_name = strip_git_suffix(&params.repo).to_lowercase();
    validate_repo_name(&repo_name)?;

    let git_auth = extract_git_auth(headers, state).await?;

    let namespace = state
        .store
        .get_namespace_by_name(&params.namespace.to_lowercase())
        .await
        .map_err(|_| GitAuthError::InternalError)?
        .ok_or(GitAuthError::NamespaceNotFound)?;

    let repo = state
        .store
        .get_repo(&namespace.id, &repo_name)
        .await
        .map_err(|_| GitAuthError::InternalError)?;

    Ok(GitContext {
        git_auth,
        namespace,
        repo,
        repo_name,
    })
}

fn git_protocol_header(headers: &HeaderMap) -> Option<&str> {
    headers.get("Git-Protocol").and_then(|v| v.to_str().ok())
}

fn is_gzip(headers: &HeaderMap) -> bool {
    headers
        .get("Content-Encoding")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"))
}

/// Rejects up front a request whose declared `Content-Length` exceeds the configured limit
/// (chunked bodies are capped while streaming instead).
fn reject_if_declared_too_large(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    let max = state.git_limits.max_body_bytes;
    let declared = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    match declared {
        Some(len) if max != 0 && len > max => {
            Some((StatusCode::PAYLOAD_TOO_LARGE, "Request body too large").into_response())
        }
        _ => None,
    }
}

fn build_git_response(body: impl Into<Body>, content_type: &str) -> Response {
    let mut response = Response::new(body.into());
    response
        .headers_mut()
        .insert("Content-Type", content_type.parse().unwrap());
    response
        .headers_mut()
        .insert("Cache-Control", "no-cache".parse().unwrap());
    response
}

pub async fn info_refs(
    State(state): State<Arc<AppState>>,
    Path(params): Path<GitPathParams>,
    Query(query): Query<InfoRefsQuery>,
    headers: HeaderMap,
) -> Response {
    let service = match query.service.as_deref().and_then(GitService::parse) {
        Some(s) => s,
        None => return (StatusCode::BAD_REQUEST, "Invalid service").into_response(),
    };

    let ctx = match resolve_git_context(&state, &headers, &params).await {
        Ok(ctx) => ctx,
        Err(e) => return git_error_response(e),
    };

    let is_write = service.is_write();

    if let Err(e) = check_git_access(
        &state,
        &ctx.git_auth,
        &ctx.namespace,
        ctx.repo.as_ref(),
        is_write,
    )
    .await
    {
        return git_error_response(e);
    }

    if is_write && storage_limit_reached(&state, &ctx.namespace).await {
        return (StatusCode::FORBIDDEN, STORAGE_LIMIT_MESSAGE).into_response();
    }

    let repo = if is_write && ctx.repo.is_none() {
        match create_repo_for_push(&state, &ctx.namespace.id, &ctx.repo_name).await {
            Ok(r) => Some(r),
            Err(e) => return *e,
        }
    } else if ctx.repo.is_none() {
        return git_error_response(GitAuthError::RepoNotFound);
    } else {
        ctx.repo
    };

    let path = repo_path(&state.data_dir, &ctx.namespace.id, &ctx.repo_name);

    if is_write
        && !path.exists()
        && let Err(e) = init_bare_repo(&path).await
    {
        warn!("Failed to init bare repo: {e}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to initialize repository",
        )
            .into_response();
    }

    if !path.exists() && repo.is_some() {
        return git_error_response(GitAuthError::RepoNotFound);
    }

    let git_protocol = git_protocol_header(&headers);
    let output = match run_git_command(&path, service, true, None, git_protocol).await {
        Ok(o) => o,
        Err(e) => {
            warn!("Git command failed: {e}");
            return (StatusCode::INTERNAL_SERVER_ERROR, "Git command failed").into_response();
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        warn!("Git command failed: {stderr}");
        return (StatusCode::INTERNAL_SERVER_ERROR, "Git command failed").into_response();
    }

    // Protocol v2 responses have no "# service=" preamble.
    let mut body = if wants_protocol_v2(git_protocol) {
        Vec::new()
    } else {
        format_pkt_line_header(service)
    };
    body.extend_from_slice(&output.stdout);

    build_git_response(body, service.advertisement_content_type())
}

pub async fn git_upload_pack(
    State(state): State<Arc<AppState>>,
    Path(params): Path<GitPathParams>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ctx = match resolve_git_context(&state, &headers, &params).await {
        Ok(ctx) => ctx,
        Err(e) => return git_error_response(e),
    };

    let repo = match ctx.repo {
        Some(r) => r,
        None => return git_error_response(GitAuthError::RepoNotFound),
    };

    if let Err(e) =
        check_git_access(&state, &ctx.git_auth, &ctx.namespace, Some(&repo), false).await
    {
        return git_error_response(e);
    }

    let path = repo_path(&state.data_dir, &ctx.namespace.id, &ctx.repo_name);

    if !path.exists() {
        return git_error_response(GitAuthError::RepoNotFound);
    }

    if let Some(resp) = reject_if_declared_too_large(&state, &headers) {
        return resp;
    }

    // one of the places for git transfers; given back when the transfer has ended
    let slot = match state.guards.git_slot().await {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };

    match stream_git_service(
        &path,
        GitService::UploadPack,
        git_protocol_header(&headers),
        body,
        is_gzip(&headers),
        state.git_limits,
        None,
        move |_ok| async move {
            drop(slot);
        },
    ) {
        Ok(out) => build_git_response(out, GitService::UploadPack.content_type()),
        Err(e) => {
            warn!("git-upload-pack failed to start: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Git command failed").into_response()
        }
    }
}

pub async fn git_receive_pack(
    State(state): State<Arc<AppState>>,
    Path(params): Path<GitPathParams>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let ctx = match resolve_git_context(&state, &headers, &params).await {
        Ok(ctx) => ctx,
        Err(e) => return git_error_response(e),
    };

    if let Err(e) = check_git_access(
        &state,
        &ctx.git_auth,
        &ctx.namespace,
        ctx.repo.as_ref(),
        true,
    )
    .await
    {
        return git_error_response(e);
    }

    if let Some(resp) = reject_if_declared_too_large(&state, &headers) {
        return resp;
    }

    // a nearly full disk takes no new data, rather than risk the database
    if let Err(e) = state.guards.disk_ok() {
        return e.into_response();
    }
    let slot = match state.guards.git_slot().await {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };

    // pushes to a namespace with a storage limit take turns; held until the size is recorded
    let push_guard = state
        .storage
        .lock_push(
            &ctx.namespace.id,
            ctx.namespace.storage_limit_bytes.is_some(),
        )
        .await;
    if storage_limit_reached(&state, &ctx.namespace).await {
        return (StatusCode::FORBIDDEN, STORAGE_LIMIT_MESSAGE).into_response();
    }

    let repo = match ctx.repo {
        Some(r) => r,
        None => match create_repo_for_push(&state, &ctx.namespace.id, &ctx.repo_name).await {
            Ok(r) => r,
            Err(e) => return *e,
        },
    };

    let path = repo_path(&state.data_dir, &ctx.namespace.id, &ctx.repo_name);

    if !path.exists()
        && let Err(e) = init_bare_repo(&path).await
    {
        warn!("Failed to init bare repo: {e}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to initialize repository",
        )
            .into_response();
    }

    let after_state = Arc::clone(&state);
    let after_path = path.clone();
    let repo_id = repo.id.clone();
    // webhooks that want push events: what the refs were before, and who is pushing
    let hook_before = crate::server::webhooks::push_snapshot(&state, &repo.id, &path).await;
    let hook_repo = repo.clone();
    let hook_pusher = crate::server::webhooks::pusher_name(
        &state,
        ctx.git_auth.principal.as_ref().map(|p| p.id.as_str()),
    )
    .await;

    let policy = match crate::server::protection::push_policy(
        &state,
        ctx.git_auth.principal.as_ref(),
        &repo,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => return e.into_response(),
    };

    match stream_git_service(
        &path,
        GitService::ReceivePack,
        git_protocol_header(&headers),
        body,
        is_gzip(&headers),
        state.git_limits,
        policy.as_ref(),
        move |ok| async move {
            let _push_guard = push_guard;
            let _slot = slot;
            if !ok {
                return;
            }
            if let Err(e) = after_state.store.update_repo_last_push(&repo_id).await {
                warn!("Failed to update last_push_at: {e}");
            }
            if let Ok(size) = calculate_repo_size(&after_path).await
                && let Err(e) = after_state.store.update_repo_size(&repo_id, size).await
            {
                warn!("Failed to update repo size: {e}");
            }
            if let Some(before) = hook_before {
                crate::server::webhooks::push_fire(
                    &after_state,
                    &hook_repo,
                    &after_path,
                    before,
                    hook_pusher,
                )
                .await;
            }
        },
    ) {
        Ok(out) => build_git_response(out, GitService::ReceivePack.content_type()),
        Err(e) => {
            warn!("git-receive-pack failed to start: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, "Git command failed").into_response()
        }
    }
}

/// Creates the database record for a repository created by a first push (HTTP or SSH).
pub(crate) async fn create_repo_record(
    state: &Arc<AppState>,
    namespace_id: &str,
    repo_name: &str,
) -> Result<Repo, crate::error::Error> {
    let now = Timestamp::now();
    let repo = Repo {
        id: Uuid::new_v4().to_string(),
        namespace_id: namespace_id.to_string(),
        name: repo_name.to_string(),
        description: None,
        public: false,
        taken_down: false,
        folder_id: None,
        size_bytes: 0,
        last_push_at: None,
        created_at: now,
        updated_at: now,
    };

    state.store.create_repo(&repo).await?;
    Ok(repo)
}

async fn create_repo_for_push(
    state: &Arc<AppState>,
    namespace_id: &str,
    repo_name: &str,
) -> Result<Repo, Box<Response>> {
    create_repo_record(state, namespace_id, repo_name)
        .await
        .map_err(|e| match e {
            crate::error::Error::LimitExceeded(msg) => (
                StatusCode::FORBIDDEN,
                format!("Repository limit reached: {msg}"),
            )
                .into_response()
                .into(),
            e => {
                warn!("Failed to create repo: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Failed to create repository",
                )
                    .into_response()
                    .into()
            }
        })
}

/// True if the namespace has a storage limit and its repositories already use all of it.
/// The limit is checked before a push starts (sizes are recorded after each push), so a single
/// push can overshoot it; the next one is refused.
pub(crate) async fn storage_limit_reached(state: &Arc<AppState>, namespace: &Namespace) -> bool {
    let Some(limit) = namespace.storage_limit_bytes else {
        return false;
    };
    // reservations first: see StorageLedger::reserve for why the order matters
    let reserved = state.storage.reserved(&namespace.id);
    match state.store.namespace_storage_used(&namespace.id).await {
        Ok(used) => used.saturating_add(reserved) >= limit,
        Err(e) => {
            // do not lock everyone out because of a failed lookup
            warn!("Failed to read storage usage: {e}");
            false
        }
    }
}

pub(crate) const STORAGE_LIMIT_MESSAGE: &str = "Storage limit reached for this namespace";
