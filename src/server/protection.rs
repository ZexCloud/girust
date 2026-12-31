//! Branch protection: rules for the branches whose names match a pattern.
//!
//! A rule can forbid direct changes (everything arrives by pull request), forbid force pushes and
//! deletion, and say what a pull request needs before it can be merged (approvals, no open
//! "changes requested").
//!
//! Where the rules bite:
//! * **Pushes** (HTTP and SSH): `git receive-pack` runs with a `pre-receive` hook that is girust
//!   itself (`girust hook pre-receive`, see [`crate::hook`]), given the rules that apply to the
//!   pusher in the environment. The hook sees the new objects, so it can tell a force push from a
//!   fast-forward.
//! * **Commits through the API** (file edits, uploads, multi-file commits, ref changes): [`guard`].
//! * **Merging a pull request**: the gate in `tracker.rs` uses [`effective`].
//!
//! Repository administrators are exempt unless a rule says `enforce_admins`. Merging through a pull
//! request is the normal way into a protected branch, so it never counts as a direct push.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get},
};
use jiff::Timestamp;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::RequirePrincipal;
use crate::error::Error;
use crate::server::AppState;
use crate::server::response::{ApiError, ApiResponse};
use crate::server::user::access::check_repo_permission;
use crate::types::{BranchProtection, Permission, Principal, Repo};

/// Rules per repository.
pub const MAX_RULES: usize = 50;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/repos/{id}/branch-protection",
            get(list_rules).put(save_rule),
        )
        .route("/repos/{id}/branch-protection/{rule}", delete(remove_rule))
}

/// What the rules matching one branch add up to (the strictest of each).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effective {
    pub restrict_pushes: bool,
    pub block_force_push: bool,
    pub block_deletion: bool,
    pub required_approvals: u32,
    pub dismiss_stale: bool,
    pub block_changes_requested: bool,
    pub enforce_admins: bool,
}

/// Whether `text` matches `pattern`: `*` is any run of characters except `/`, `**` any run at all,
/// `?` one character except `/`. Anything else matches itself.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    fn go(p: &[char], t: &[char]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some('*') => {
                let double = p.get(1) == Some(&'*');
                let rest = if double { &p[2..] } else { &p[1..] };
                // a run of the text, as long as it may be
                (0..=t.len()).any(|n| {
                    let run_ok = double || !t[..n].contains(&'/');
                    run_ok && go(rest, &t[n..])
                })
            }
            Some('?') => t.first().is_some_and(|c| *c != '/') && go(&p[1..], &t[1..]),
            Some(c) => t.first() == Some(c) && go(&p[1..], &t[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    go(&p, &t)
}

/// The combined rules for a branch, or None when no rule matches it.
pub fn effective(rules: &[BranchProtection], branch: &str) -> Option<Effective> {
    let mut out: Option<Effective> = None;
    for r in rules.iter().filter(|r| glob_match(&r.pattern, branch)) {
        let e = out.get_or_insert_with(Effective::default);
        e.restrict_pushes |= r.restrict_pushes;
        e.block_force_push |= r.block_force_push;
        e.block_deletion |= r.block_deletion;
        e.required_approvals = e.required_approvals.max(r.required_approvals);
        e.dismiss_stale |= r.dismiss_stale;
        e.block_changes_requested |= r.block_changes_requested;
        e.enforce_admins |= r.enforce_admins;
    }
    out
}

/// A branch pattern as typed: 1 to 200 characters, no spaces or control characters.
pub fn clean_pattern(p: &str) -> Result<String, ApiError> {
    let p = p.trim();
    let bad = p.is_empty()
        || p.chars().count() > 200
        || p.chars().any(|c| c.is_control() || c.is_whitespace())
        || p.starts_with("refs/")
        || p.starts_with('/')
        || p.contains("..");
    if bad {
        return Err(ApiError::bad_request(
            "A branch pattern is a branch name such as main, or a pattern such as release/* (no spaces, no refs/ prefix)",
        ));
    }
    Ok(p.to_string())
}

fn store_err(what: &'static str) -> impl Fn(Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

pub async fn rules_of(state: &AppState, repo_id: &str) -> Result<Vec<BranchProtection>, ApiError> {
    state
        .store
        .list_branch_protections(repo_id)
        .await
        .map_err(store_err("Failed to load the branch protection rules"))
}

/// Whether this person may ignore rules that do not `enforce_admins`: a repository administrator.
pub async fn is_repo_admin(state: &AppState, principal: &Principal, repo: &Repo) -> bool {
    check_repo_permission(
        state.store.as_ref(),
        principal,
        repo,
        Permission::REPO_ADMIN,
    )
    .await
    .unwrap_or(false)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// A commit on the branch, or the branch being made or moved.
    Update,
    Delete,
    /// The branch being moved to something that does not contain what it points at now.
    Rewrite,
}

/// Refuses a direct change to a protected branch (a file edit, upload, ref change). Administrators
/// pass unless the rule says `enforce_admins`.
pub async fn guard(
    state: &AppState,
    principal: &Principal,
    repo: &Repo,
    branch: &str,
    change: Change,
) -> Result<(), ApiError> {
    let rules = rules_of(state, &repo.id).await?;
    let Some(e) = effective(&rules, branch) else {
        return Ok(());
    };
    let blocked = match change {
        Change::Update => e.restrict_pushes,
        Change::Delete => e.restrict_pushes || e.block_deletion,
        Change::Rewrite => e.restrict_pushes || e.block_force_push,
    };
    if !blocked {
        return Ok(());
    }
    if !e.enforce_admins && is_repo_admin(state, principal, repo).await {
        return Ok(());
    }
    Err(ApiError::forbidden(match change {
        Change::Update => {
            format!("The branch {branch} is protected: changes must come through a pull request")
        }
        Change::Delete => format!("The branch {branch} is protected and cannot be deleted"),
        Change::Rewrite => {
            format!("The branch {branch} is protected: force pushes are not allowed")
        }
    })
    .with_code("branch_protected"))
}

// ---------- pushes ----------

/// What a `git receive-pack` needs to know to enforce the rules on one push.
#[derive(Clone)]
pub struct PushPolicy {
    /// One rule per line: flags, a tab, the pattern. Flags: `p` no direct pushes, `f` no force
    /// pushes, `d` no deletion.
    pub rules: String,
    pub hooks_dir: PathBuf,
    pub exe: PathBuf,
}

impl PushPolicy {
    /// Sets the environment that makes git run girust's `pre-receive` hook.
    pub fn apply(&self, cmd: &mut tokio::process::Command) {
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "core.hooksPath")
            .env("GIT_CONFIG_VALUE_0", &self.hooks_dir)
            .env("GIRUST_PROTECT", &self.rules)
            .env("GIRUST_EXE", &self.exe);
    }
}

const HOOK_SCRIPT: &str = "#!/bin/sh\n# written by girust: enforces branch protection on pushes\nexec \"$GIRUST_EXE\" hook pre-receive\n";

/// The directory with girust's hooks, made if need be.
fn ensure_hooks(data_dir: &FsPath) -> std::io::Result<PathBuf> {
    let dir = data_dir.join("hooks");
    let file = dir.join("pre-receive");
    if std::fs::read_to_string(&file).is_ok_and(|s| s == HOOK_SCRIPT) {
        return Ok(dir);
    }
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".pre-receive.{}", Uuid::new_v4()));
    std::fs::write(&tmp, HOOK_SCRIPT)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, &file)?;
    Ok(dir)
}

fn own_exe() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("girust"));
    // a binary replaced while it runs shows up as "path (deleted)" on Linux
    match exe.to_str().and_then(|s| s.strip_suffix(" (deleted)")) {
        Some(s) => PathBuf::from(s),
        None => exe,
    }
}

/// The policy for a push by `principal` (None: the rules do not restrict this pusher).
pub async fn push_policy(
    state: &AppState,
    principal: Option<&Principal>,
    repo: &Repo,
) -> Result<Option<PushPolicy>, ApiError> {
    let rules = rules_of(state, &repo.id).await?;
    if rules
        .iter()
        .all(|r| !(r.restrict_pushes || r.block_force_push || r.block_deletion))
    {
        return Ok(None);
    }
    let admin = match principal {
        Some(p) => is_repo_admin(state, p, repo).await,
        None => false,
    };
    let mut lines = Vec::new();
    for r in &rules {
        if admin && !r.enforce_admins {
            continue;
        }
        let mut flags = String::new();
        if r.restrict_pushes {
            flags.push('p');
        }
        if r.block_force_push {
            flags.push('f');
        }
        if r.block_deletion {
            flags.push('d');
        }
        if !flags.is_empty() {
            lines.push(format!("{flags}\t{}", r.pattern));
        }
    }
    if lines.is_empty() {
        return Ok(None);
    }
    let hooks_dir = ensure_hooks(&state.data_dir).map_err(|e| {
        tracing::error!("cannot write the git hook: {e}");
        ApiError::internal("Branch protection could not be set up for this push")
    })?;
    Ok(Some(PushPolicy {
        rules: lines.join("\n"),
        hooks_dir,
        exe: own_exe(),
    }))
}

// ---------- the rules API ----------

async fn repo_with(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
    id: &str,
    need: Permission,
) -> Result<Repo, ApiError> {
    let repo = state
        .store
        .get_repo_by_id(id)
        .await
        .map_err(store_err("Failed to load repository"))?
        .ok_or_else(|| ApiError::not_found("Repository not found"))?;
    let ok = auth.token.scope_allows(&repo.id, need)
        && check_repo_permission(state.store.as_ref(), &auth.principal, &repo, need)
            .await
            .unwrap_or(false);
    if !ok {
        // someone who cannot even read it learns nothing
        let can_read = repo.publicly_readable()
            || check_repo_permission(
                state.store.as_ref(),
                &auth.principal,
                &repo,
                Permission::REPO_READ,
            )
            .await
            .unwrap_or(false);
        return Err(if can_read {
            ApiError::forbidden("You need administrator access to this repository for that")
        } else {
            ApiError::not_found("Repository not found")
        });
    }
    Ok(repo)
}

async fn list_rules(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = repo_with(&state, &auth, &id, Permission::REPO_WRITE).await?;
    Ok(Json(ApiResponse::success(
        rules_of(&state, &repo.id).await?,
    )))
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
struct RuleReq {
    pattern: String,
    #[serde(default)]
    restrict_pushes: bool,
    #[serde(default = "yes")]
    block_force_push: bool,
    #[serde(default = "yes")]
    block_deletion: bool,
    #[serde(default)]
    required_approvals: u32,
    #[serde(default = "yes")]
    dismiss_stale: bool,
    #[serde(default = "yes")]
    block_changes_requested: bool,
    #[serde(default)]
    enforce_admins: bool,
}

async fn save_rule(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<RuleReq>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = repo_with(&state, &auth, &id, Permission::REPO_ADMIN).await?;
    if req.required_approvals > 10 {
        return Err(ApiError::bad_request(
            "required_approvals is between 0 and 10",
        ));
    }
    let rule = BranchProtection {
        id: Uuid::new_v4().to_string(),
        repo_id: repo.id.clone(),
        pattern: clean_pattern(&req.pattern)?,
        restrict_pushes: req.restrict_pushes,
        block_force_push: req.block_force_push,
        block_deletion: req.block_deletion,
        required_approvals: req.required_approvals,
        dismiss_stale: req.dismiss_stale,
        block_changes_requested: req.block_changes_requested,
        enforce_admins: req.enforce_admins,
        created_at: Timestamp::now(),
    };
    let saved = state
        .store
        .save_branch_protection(&rule, MAX_RULES)
        .await
        .map_err(|e| match e {
            Error::LimitExceeded(m) => ApiError::conflict(format!("Limit reached: {m}")),
            other => ApiError::from_store(other, "Failed to save the rule"),
        })?;
    Ok((StatusCode::OK, Json(ApiResponse::success(saved))))
}

async fn remove_rule(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path((id, rule)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let repo = repo_with(&state, &auth, &id, Permission::REPO_ADMIN).await?;
    let gone = state
        .store
        .delete_branch_protection(&repo.id, &rule)
        .await
        .map_err(store_err("Failed to remove the rule"))?;
    if !gone {
        return Err(ApiError::not_found("That rule does not exist"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(pattern: &str) -> BranchProtection {
        BranchProtection {
            id: "i".into(),
            repo_id: "r".into(),
            pattern: pattern.into(),
            restrict_pushes: false,
            block_force_push: false,
            block_deletion: false,
            required_approvals: 0,
            dismiss_stale: false,
            block_changes_requested: false,
            enforce_admins: false,
            created_at: Timestamp::now(),
        }
    }

    #[test]
    fn globs() {
        assert!(glob_match("main", "main"));
        assert!(!glob_match("main", "main2"));
        assert!(glob_match("release/*", "release/1.0"));
        assert!(!glob_match("release/*", "release/1.0/rc"));
        assert!(glob_match("release/**", "release/1.0/rc"));
        assert!(glob_match("**", "a/b/c"));
        assert!(!glob_match("*", "a/b"));
        assert!(glob_match("v?.0", "v1.0"));
        assert!(!glob_match("v?.0", "v/.0"));
        assert!(glob_match("feat*", "feature"));
        assert!(glob_match("*", ""));
    }

    #[test]
    fn rules_add_up_to_the_strictest() {
        let mut a = rule("main");
        a.required_approvals = 1;
        a.block_force_push = true;
        let mut b = rule("*");
        b.required_approvals = 2;
        b.restrict_pushes = true;
        let rules = [a, b, rule("other")];
        let e = effective(&rules, "main").unwrap();
        assert_eq!(e.required_approvals, 2);
        assert!(e.restrict_pushes && e.block_force_push && !e.block_deletion);
        assert!(effective(&rules, "x/y").is_none());
    }

    #[test]
    fn patterns_are_checked() {
        assert_eq!(clean_pattern(" main ").ok().as_deref(), Some("main"));
        assert!(clean_pattern("").is_err());
        assert!(clean_pattern("a b").is_err());
        assert!(clean_pattern("refs/heads/main").is_err());
        assert!(clean_pattern("a..b").is_err());
        assert!(clean_pattern(&"x".repeat(201)).is_err());
    }
}
