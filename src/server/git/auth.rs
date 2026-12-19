use std::sync::Arc;

use axum::http::HeaderMap;

use crate::auth::{TokenValidationError, extract_token_from_header, validate_token};
use crate::server::AppState;
use crate::server::user::access::{check_namespace_permission, check_repo_permission};
use crate::types::{Namespace, Permission, Principal, Repo, SshKey, Token};

pub struct GitAuth {
    pub principal: Option<Principal>,
    pub token: Option<Token>,
    /// The SSH key the request authenticated with (SSH only). A deploy key narrows access to one
    /// repository, exactly like a scoped token does.
    pub ssh_key: Option<SshKey>,
}

impl GitAuth {
    /// Does the credential's own scope (scoped token or deploy key) allow `required` on `repo`?
    /// Unscoped credentials are not narrowed here; the principal's permissions still apply.
    fn scope_permits(&self, repo_id: &str, required: Permission) -> bool {
        if let Some(token) = self.token.as_ref().filter(|t| t.is_scoped()) {
            return token.scope_allows(repo_id, required);
        }
        if let Some(key) = self.ssh_key.as_ref().filter(|k| k.is_deploy_key()) {
            return key.scope_allows(repo_id, required);
        }
        true
    }

    /// True if the credential is limited to a single repository.
    fn is_scoped(&self) -> bool {
        self.token.as_ref().is_some_and(|t| t.is_scoped())
            || self.ssh_key.as_ref().is_some_and(|k| k.is_deploy_key())
    }
}

#[derive(Debug)]
pub enum GitAuthError {
    InvalidCredentials,
    TokenExpired,
    AdminTokenNotAllowed,
    /// The owner protects their API tokens with two-factor and this one is not unlocked.
    TokenLocked,
    AuthRequired,
    NamespaceNotFound,
    RepoNotFound,
    PermissionDenied,
    InternalError,
    InvalidRepoName,
}

impl GitAuthError {
    pub fn status_code(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode;
        match self {
            Self::InvalidCredentials | Self::TokenExpired | Self::AuthRequired => {
                StatusCode::UNAUTHORIZED
            }
            // 403, not 401: a 401 makes git forget the credential and ask again in a loop
            Self::AdminTokenNotAllowed | Self::PermissionDenied | Self::TokenLocked => {
                StatusCode::FORBIDDEN
            }
            Self::NamespaceNotFound | Self::RepoNotFound => StatusCode::NOT_FOUND,
            Self::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::InvalidRepoName => StatusCode::BAD_REQUEST,
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            Self::InvalidCredentials => "Invalid credentials",
            Self::TokenExpired => "Token expired",
            Self::AdminTokenNotAllowed => "Admin token cannot be used for git operations",
            Self::TokenLocked => {
                "Two-factor authentication is required for this token: unlock it with POST /api/v1/auth/token/unlock and a code"
            }
            Self::AuthRequired => "Authentication required",
            Self::NamespaceNotFound => "Namespace not found",
            Self::RepoNotFound => "Repository not found",
            Self::PermissionDenied => "Permission denied",
            Self::InternalError => "Internal server error",
            Self::InvalidRepoName => "Invalid repository name",
        }
    }

    pub fn requires_auth_header(&self) -> bool {
        matches!(
            self,
            Self::InvalidCredentials | Self::TokenExpired | Self::AuthRequired
        )
    }
}

pub async fn extract_git_auth(
    headers: &HeaderMap,
    state: &Arc<AppState>,
) -> Result<GitAuth, GitAuthError> {
    let auth_header = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    let raw_token = match extract_token_from_header(auth_header) {
        Ok(Some(token)) => token,
        Ok(None) => {
            return Ok(GitAuth {
                principal: None,
                token: None,
                ssh_key: None,
            });
        }
        Err(_) => return Err(GitAuthError::InvalidCredentials),
    };

    let validated = validate_token(state, &raw_token, false)
        .await
        .map_err(|e| match e {
            TokenValidationError::InvalidScheme | TokenValidationError::InvalidToken => {
                GitAuthError::InvalidCredentials
            }
            TokenValidationError::TokenExpired => GitAuthError::TokenExpired,
            TokenValidationError::AdminTokenNotAllowed => GitAuthError::AdminTokenNotAllowed,
            TokenValidationError::SecondFactorRequired => GitAuthError::TokenLocked,
            TokenValidationError::InternalError => GitAuthError::InternalError,
        })?;

    Ok(GitAuth {
        principal: validated.principal,
        token: Some(validated.token),
        ssh_key: None,
    })
}

pub async fn check_git_access(
    state: &Arc<AppState>,
    git_auth: &GitAuth,
    namespace: &Namespace,
    repo: Option<&Repo>,
    is_write: bool,
) -> Result<(), GitAuthError> {
    let is_public_read = !is_write && repo.is_some_and(|r| r.publicly_readable());

    let principal = match &git_auth.principal {
        Some(p) => p,
        None if is_public_read => return Ok(()),
        None => return Err(GitAuthError::AuthRequired),
    };

    // A private repo the caller cannot read must look exactly like a missing repo,
    // otherwise 403-vs-404 reveals which private repos exist.
    if let Some(r) = repo.filter(|r| !r.publicly_readable()) {
        let scope_ok = git_auth.scope_permits(&r.id, Permission::REPO_READ);
        let can_read = scope_ok
            && check_repo_permission(state.store.as_ref(), principal, r, Permission::REPO_READ)
                .await
                .map_err(|_| GitAuthError::InternalError)?;
        if !can_read {
            return Err(GitAuthError::RepoNotFound);
        }
    }

    if git_auth.is_scoped() {
        let required = if is_write {
            Permission::REPO_WRITE
        } else {
            Permission::REPO_READ
        };

        // a scoped credential can never create repositories (no repo yet => not allowed)
        if !repo.is_some_and(|r| git_auth.scope_permits(&r.id, required)) {
            return Err(GitAuthError::PermissionDenied);
        }
    }

    if is_write {
        check_write_access(state, principal, namespace, repo).await
    } else {
        check_read_access(state, principal, repo).await
    }
}

async fn check_write_access(
    state: &Arc<AppState>,
    principal: &Principal,
    namespace: &Namespace,
    repo: Option<&Repo>,
) -> Result<(), GitAuthError> {
    let has_permission = match repo {
        Some(r) => {
            check_repo_permission(state.store.as_ref(), principal, r, Permission::REPO_WRITE).await
        }
        None => {
            check_namespace_permission(
                state.store.as_ref(),
                principal,
                &namespace.id,
                Permission::NAMESPACE_WRITE,
            )
            .await
        }
    };

    if !has_permission.map_err(|_| GitAuthError::InternalError)? {
        return Err(GitAuthError::PermissionDenied);
    }

    Ok(())
}

async fn check_read_access(
    state: &Arc<AppState>,
    principal: &Principal,
    repo: Option<&Repo>,
) -> Result<(), GitAuthError> {
    let r = repo.ok_or(GitAuthError::RepoNotFound)?;

    if r.publicly_readable() {
        return Ok(());
    }

    let has_read = check_repo_permission(state.store.as_ref(), principal, r, Permission::REPO_READ)
        .await
        .map_err(|_| GitAuthError::InternalError)?;

    if !has_read {
        return Err(GitAuthError::PermissionDenied);
    }

    Ok(())
}
