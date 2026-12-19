//! Human accounts over the API: login/logout, the current user, password change, sessions,
//! and admin user management.
//!
//! A login does not introduce a new credential type: it mints an ordinary expiring API token
//! (marked in `login_sessions`), which works for the REST API and as the password for git over
//! HTTP. Cookie sessions and CSRF protection only matter for a browser UI and are not part of this.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode, header::USER_AGENT},
    response::IntoResponse,
    routing::{delete, get, patch, post, put},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::password::{
    dummy_verify, hash_password_async, needs_rehash, validate_password_policy,
    verify_password_async,
};
use crate::auth::{RequireAdmin, RequirePrincipal, TokenGenerator};
use crate::error::Error;
use crate::server::AppState;
use crate::server::ratelimit::{ClientKey, client_ip};
use crate::server::response::{ApiError, ApiResponse, PaginatedResponse, paginate};
use crate::server::validation::validate_namespace_name;
use crate::types::{LoginSession, Namespace, Principal, Token, User};

const MAX_EMAIL_LEN: usize = 254;
const MAX_DISPLAY_NAME_CHARS: usize = 100;
const DEFAULT_PAGE_SIZE: i32 = 50;

pub fn public_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/auth/login", post(login))
        .route("/auth/logout", post(logout))
        .route("/user", get(get_me))
        .route("/user", patch(update_me))
        .route("/user/password", put(change_password))
        .route("/user/sessions", get(list_sessions))
        .route("/user/sessions", delete(revoke_other_sessions))
}

pub fn admin_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/users", post(admin_create_user))
        .route("/users", get(admin_list_users))
        .route("/users/{id}", get(admin_get_user))
        .route("/users/{id}", patch(admin_update_user))
        .route(
            "/instance",
            get(crate::server::setup::admin_get).put(crate::server::setup::admin_put),
        )
}

// ---------------------------------------------------------------------------------------------
// validation

pub fn validate_email(email: &str) -> Result<(), String> {
    if email.len() > MAX_EMAIL_LEN {
        return Err("Email address is too long".into());
    }
    if email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("Email address cannot contain whitespace".into());
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err("Email address must contain '@'".into());
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err("Email address is not valid".into());
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return Err("Email address is not valid".into());
    }
    Ok(())
}

fn validate_display_name(name: &str) -> Result<(), String> {
    if name.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err(format!(
            "Display name cannot exceed {MAX_DISPLAY_NAME_CHARS} characters"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("Display name cannot contain control characters".into());
    }
    Ok(())
}

pub(crate) fn store_err(what: &'static str) -> impl Fn(Error) -> ApiError {
    move |e| ApiError::from_store(e, what)
}

// ---------------------------------------------------------------------------------------------
// login / logout

#[derive(Deserialize)]
pub struct LoginRequest {
    /// Username or email address.
    pub login: String,
    pub password: String,
    /// Authenticator-app code or recovery code; required only if the account has two-factor on.
    #[serde(default)]
    pub otp: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct LoginResponse {
    pub(crate) token: String,
    pub(crate) expires_at: Timestamp,
    pub(crate) user: User,
}

pub(crate) fn invalid_credentials() -> ApiError {
    // One message for every failure (unknown user, wrong password, disabled, locked) so the
    // response does not reveal which accounts exist.
    ApiError::unauthorized("Invalid credentials")
}

/// Mints an expiring API token for the user and records it as a login session.
pub(crate) async fn issue_login_token(
    state: &Arc<AppState>,
    user: &User,
    user_agent: Option<String>,
    ip: Option<String>,
) -> Result<(String, Timestamp), ApiError> {
    let generator = TokenGenerator::new();
    let now = Timestamp::now();
    let expires_at = now + state.session_ttl;

    for _ in 0..3 {
        let (raw, lookup, hash) = generator
            .generate()
            .map_err(store_err("Failed to create token"))?;
        let token = Token {
            id: Uuid::new_v4().to_string(),
            token_hash: hash,
            token_lookup: lookup,
            is_admin: false,
            principal_id: Some(user.principal_id.clone()),
            created_at: now,
            expires_at: Some(expires_at),
            last_used_at: None,
            scope_repo_id: None,
            scope: None,
        };
        let session = LoginSession {
            token_id: token.id.clone(),
            user_id: user.id.clone(),
            ip: ip.clone(),
            user_agent: user_agent.clone().map(|ua| ua.chars().take(200).collect()),
            created_at: now,
        };
        match state.store.create_login_session(&token, &session).await {
            Ok(()) => return Ok((raw, expires_at)),
            Err(Error::TokenLookupCollision) => continue,
            Err(e) => return Err(store_err("Failed to create session")(e)),
        }
    }
    Err(ApiError::internal("Failed to create session"))
}

/// Counts a failed login on the account, locking it once the configured number is reached.
pub(crate) async fn record_login_failure(
    state: &Arc<AppState>,
    user: &mut User,
    now: Timestamp,
) -> Result<(), ApiError> {
    user.failed_login_count += 1;
    if user.failed_login_count >= state.limits.account_lockout_failures {
        user.locked_until = Some(now + crate::time::minutes(state.limits.account_lockout_minutes));
        user.failed_login_count = 0;
    }
    state
        .store
        .update_user(user)
        .await
        .map_err(store_err("Failed to record login failure"))
}

/// Wait the client is told to observe after hitting a login limit.
fn too_many_logins(wait: std::time::Duration) -> ApiError {
    ApiError::too_many_requests("Too many login attempts, try again later", wait)
}

pub async fn login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let login = login_core(&state, peer, &headers, req).await?;
    Ok(Json(ApiResponse::success(login)))
}

/// A password login, with every check (rate limits, lockout, two-factor), returning the session
/// it created. The token login and the cookie login (`web_login`) both go through here.
pub(crate) async fn login_core(
    state: &Arc<AppState>,
    peer: std::net::SocketAddr,
    headers: &HeaderMap,
    req: LoginRequest,
) -> Result<LoginResponse, ApiError> {
    let ip = client_ip(peer, headers, &state.trusted_proxies);
    let key = ClientKey::from_ip(ip);
    let now = std::time::Instant::now();

    // Refused before any password work is done. Limits are per client address; a blocked client
    // is refused even with the right password until the window passes.
    state
        .login_limits
        .failures
        .check(key, now)
        .map_err(too_many_logins)?;
    state
        .login_limits
        .attempts
        .check_and_record(key, now)
        .map_err(too_many_logins)?;

    let result = login_inner(state, headers, req, ip).await;
    if let Err(e) = &result {
        // asking for the second factor is not a failed attempt
        if e.status == StatusCode::UNAUTHORIZED && e.code != Some("two_factor_required") {
            // every kind of credential failure counts: unknown user, wrong password, locked...
            state.login_limits.failures.record(key, now);
        }
    }
    result
}

/// With `email_verification = "required"` a non-administrator whose address is unconfirmed cannot
/// get a session. Called only after the password (or passkey) has been proven, so it says nothing
/// to someone who does not know the credentials.
pub(crate) fn require_confirmed_email(state: &AppState, user: &User) -> Result<(), ApiError> {
    if state.email_verification() == crate::config::EmailVerification::Required
        && !user.is_admin
        && !user.email_verified
    {
        return Err(ApiError::forbidden(
            "Confirm your email address first: use the link we sent you.",
        )
        .with_code("email_not_verified"));
    }
    Ok(())
}

async fn login_inner(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    req: LoginRequest,
    ip: std::net::IpAddr,
) -> Result<LoginResponse, ApiError> {
    let login = req.login.trim();
    let user = if login.contains('@') {
        state.store.get_user_by_email(login).await
    } else {
        state
            .store
            .get_user_by_username(&login.to_lowercase())
            .await
    }
    .map_err(store_err("Failed to look up user"))?;

    let now = Timestamp::now();

    // Every failure path below spends the cost of one verification so timing does not reveal
    // whether the account exists, is disabled, or is locked.
    let Some(mut user) = user else {
        dummy_verify(req.password).await;
        return Err(invalid_credentials());
    };

    let locked = user.locked_until.is_some_and(|until| until > now);
    // A suspended account is told so, but only by someone who proves they know its password;
    // anyone else sees the same "wrong login" as for an account that does not exist.
    if !user.is_active
        && !locked
        && let Some(hash) = user.password_hash.clone()
    {
        let ok = verify_password_async(req.password.clone(), hash)
            .await
            .map_err(store_err("Failed to verify password"))?;
        if !ok {
            record_login_failure(state, &mut user, now).await?;
            return Err(invalid_credentials());
        }
        let reason = state
            .store
            .get_suspension_reason(&user.id)
            .await
            .map_err(store_err("Failed to load the suspension"))?
            .filter(|r| !r.is_empty());
        let message = match reason {
            Some(r) => format!("This account has been suspended: {r}"),
            None => "This account has been suspended.".to_string(),
        };
        return Err(ApiError::forbidden(message).with_code("account_suspended"));
    }
    let Some(hash) = user
        .password_hash
        .clone()
        .filter(|_| user.is_active && !locked)
    else {
        dummy_verify(req.password).await;
        return Err(invalid_credentials());
    };

    let password = req.password;
    let ok = verify_password_async(password.clone(), hash.clone())
        .await
        .map_err(store_err("Failed to verify password"))?;

    if !ok {
        record_login_failure(state, &mut user, now).await?;
        return Err(invalid_credentials());
    }

    require_confirmed_email(state, &user)?;

    // Second factor, if the account has one. Reached only with the right password. Asking for
    // the code is not a failure; a wrong code counts like a wrong password (lockout included).
    let totp = state
        .store
        .get_totp(&user.id)
        .await
        .map_err(store_err("Failed to load two-factor settings"))?
        .filter(|c| c.confirmed);
    if let Some(cred) = totp {
        let otp = req.otp.as_deref().map(str::trim).unwrap_or_default();
        if otp.is_empty() {
            return Err(
                ApiError::unauthorized("Two-factor code required").with_code("two_factor_required")
            );
        }
        if !crate::server::two_factor::verify_second_factor(state, &user.id, &cred, otp).await? {
            record_login_failure(state, &mut user, now).await?;
            return Err(invalid_credentials());
        }
    }

    user.failed_login_count = 0;
    user.locked_until = None;
    user.last_login_at = Some(now);
    if needs_rehash(&hash) {
        // upgrade weaker/older hashes transparently
        user.password_hash = Some(
            hash_password_async(password)
                .await
                .map_err(store_err("Failed to upgrade password hash"))?,
        );
    }
    state
        .store
        .update_user(&user)
        .await
        .map_err(store_err("Failed to update user"))?;

    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let (token, expires_at) =
        issue_login_token(state, &user, user_agent, Some(ip.to_string())).await?;

    Ok(LoginResponse {
        token,
        expires_at,
        user,
    })
}

pub async fn logout(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    state
        .store
        .delete_token(&auth.token.id)
        .await
        .map_err(store_err("Failed to log out"))?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// the current user

pub(crate) async fn current_user(
    state: &Arc<AppState>,
    auth: &RequirePrincipal,
) -> Result<User, ApiError> {
    state
        .store
        .get_user_by_principal_id(&auth.principal.id)
        .await
        .map_err(store_err("Failed to load user"))?
        .ok_or_else(|| ApiError::not_found("This principal has no user account"))
}

pub async fn get_me(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(ApiResponse::success(
        current_user(&state, &auth).await?,
    )))
}

#[derive(Deserialize)]
pub struct UpdateMeRequest {
    pub email: Option<String>,
    pub display_name: Option<String>,
}

pub async fn update_me(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<UpdateMeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    // the address decides where password-reset mail goes; the display name is just a label
    if req.email.is_some() {
        crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    }
    let mut user = current_user(&state, &auth).await?;

    let mut email_changed = false;
    if let Some(email) = req.email {
        let email = email.trim().to_string();
        validate_email(&email).map_err(ApiError::bad_request)?;
        email_changed = email != user.email;
        user.email = email;
    }
    if let Some(name) = req.display_name {
        let name = name.trim().to_string();
        validate_display_name(&name).map_err(ApiError::bad_request)?;
        user.display_name = name;
    }

    match state.store.update_user(&user).await {
        Ok(()) => {}
        Err(Error::AlreadyExists) => return Err(ApiError::conflict("Email already in use")),
        Err(e) => return Err(store_err("Failed to update user")(e)),
    }
    // a new address is unconfirmed until its owner follows the link (the old confirmation was for
    // the old address); the mail goes out in the background so a slow mail server cannot hold up
    // the request
    if email_changed && state.email_verification().sends_mail() && state.mailer.is_some() {
        let background = Arc::clone(&state);
        let u = user.clone();
        tokio::spawn(async move {
            if let Err(e) =
                crate::server::account_mail::send_verification_mail(&background, &u).await
            {
                tracing::warn!(
                    "confirmation mail for a changed address not sent: {}",
                    e.message
                );
            }
        });
    }

    Ok(Json(ApiResponse::success(
        current_user(&state, &auth).await?,
    )))
}

#[derive(Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<ChangePasswordRequest>,
) -> Result<impl IntoResponse, ApiError> {
    crate::server::two_factor::require_session_if_two_factor(&state, &auth).await?;
    let mut user = current_user(&state, &auth).await?;

    let Some(hash) = user.password_hash.clone() else {
        return Err(ApiError::bad_request(
            "Password login is disabled for this account",
        ));
    };
    let ok = verify_password_async(req.current_password, hash)
        .await
        .map_err(store_err("Failed to verify password"))?;
    if !ok {
        // 403, not 401: the caller IS authenticated, the extra confirmation failed
        return Err(ApiError::forbidden("Current password is incorrect"));
    }

    validate_password_policy(&req.new_password).map_err(ApiError::bad_request)?;
    user.password_hash = Some(
        hash_password_async(req.new_password)
            .await
            .map_err(store_err("Failed to hash password"))?,
    );
    state
        .store
        .update_user(&user)
        .await
        .map_err(store_err("Failed to update password"))?;

    // every other login session is revoked; API tokens are left alone on purpose
    state
        .store
        .delete_user_login_tokens(&user.id, Some(&auth.token.id))
        .await
        .map_err(store_err("Failed to revoke sessions"))?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct SessionResponse {
    token_id: String,
    current: bool,
    created_at: Timestamp,
    expires_at: Option<Timestamp>,
    last_used_at: Option<Timestamp>,
    user_agent: Option<String>,
    ip: Option<String>,
}

pub async fn list_sessions(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    let sessions = state
        .store
        .list_user_login_sessions(&user.id)
        .await
        .map_err(store_err("Failed to list sessions"))?;

    let mut out = Vec::with_capacity(sessions.len());
    for s in sessions {
        let token = state
            .store
            .get_token_by_id(&s.token_id)
            .await
            .map_err(store_err("Failed to load session token"))?;
        out.push(SessionResponse {
            current: s.token_id == auth.token.id,
            expires_at: token.as_ref().and_then(|t| t.expires_at),
            last_used_at: token.as_ref().and_then(|t| t.last_used_at),
            token_id: s.token_id,
            created_at: s.created_at,
            user_agent: s.user_agent,
            ip: s.ip,
        });
    }
    Ok(Json(ApiResponse::success(out)))
}

/// "Log out everywhere else": revokes every login session except the one making the request.
pub async fn revoke_other_sessions(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    state
        .store
        .delete_user_login_tokens(&user.id, Some(&auth.token.id))
        .await
        .map_err(store_err("Failed to revoke sessions"))?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// admin: user management

#[derive(Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
    /// Make the new account an administrator (default: no).
    #[serde(default)]
    pub is_admin: bool,
    /// The administrator vouches for the address, so it counts as confirmed (default: no).
    #[serde(default)]
    pub email_verified: bool,
}

pub async fn admin_create_user(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateUserRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let user = create_user_core(
        &state,
        req.username,
        &req.email,
        &req.display_name,
        req.password,
        req.is_admin,
        req.email_verified,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(ApiResponse::success(user))))
}

/// Validates and creates an account (namespace, principal and user in one transaction). Used by the
/// administrator's create-user call and by sign-up, so both follow the very same rules.
pub(crate) async fn create_user_core(
    state: &Arc<AppState>,
    username: String,
    email: &str,
    display_name: &str,
    password: String,
    is_admin: bool,
    email_verified: bool,
) -> Result<User, ApiError> {
    validate_namespace_name(&username).map_err(ApiError::bad_request)?;
    let email = email.trim().to_string();
    validate_email(&email).map_err(ApiError::bad_request)?;
    let display_name = display_name.trim().to_string();
    validate_display_name(&display_name).map_err(ApiError::bad_request)?;
    validate_password_policy(&password).map_err(ApiError::bad_request)?;

    let password_hash = hash_password_async(password)
        .await
        .map_err(store_err("Failed to hash password"))?;

    let now = Timestamp::now();
    let ns = Namespace {
        id: Uuid::new_v4().to_string(),
        name: username.clone(),
        created_at: now,
        repo_limit: None,
        storage_limit_bytes: None,
        external_id: None,
    };
    let principal = Principal {
        id: Uuid::new_v4().to_string(),
        primary_namespace_id: ns.id.clone(),
        created_at: now,
        updated_at: now,
    };
    let user = User {
        id: Uuid::new_v4().to_string(),
        principal_id: principal.id.clone(),
        username,
        email,
        display_name,
        password_hash: Some(password_hash),
        is_active: true,
        is_admin,
        email_verified: false,
        failed_login_count: 0,
        locked_until: None,
        last_login_at: None,
        created_at: now,
        updated_at: now,
    };

    match state
        .store
        .create_user_account(&ns, &principal, &user)
        .await
    {
        Ok(()) => {}
        Err(Error::AlreadyExists) => {
            return Err(ApiError::conflict("Username or email already in use"));
        }
        Err(e) => return Err(store_err("Failed to create user")(e)),
    }
    let mut user = user;
    if email_verified {
        // an administrator vouching for the address
        state
            .store
            .set_email_verified(&user.id, &user.email, &Timestamp::now())
            .await
            .map_err(store_err("Failed to record verification"))?;
        user.email_verified = true;
    }
    Ok(user)
}

#[derive(Deserialize)]
pub struct ListUsersQuery {
    pub cursor: Option<String>,
}

pub async fn admin_list_users(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListUsersQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let cursor = query.cursor.as_deref().unwrap_or("");
    let users = state
        .store
        .list_users(cursor, DEFAULT_PAGE_SIZE + 1)
        .await
        .map_err(store_err("Failed to list users"))?;
    let (users, next_cursor, has_more) =
        paginate(users, DEFAULT_PAGE_SIZE as usize, |u| u.id.clone());
    Ok(Json(PaginatedResponse::new(users, next_cursor, has_more)))
}

pub async fn admin_get_user(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let user = state
        .store
        .get_user(&id)
        .await
        .map_err(store_err("Failed to load user"))?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    Ok(Json(ApiResponse::success(user)))
}

#[derive(Deserialize)]
pub struct AdminUpdateUserRequest {
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub is_active: Option<bool>,
    /// With `is_active: false`: why. The person is shown it when they sign in.
    #[serde(default)]
    pub suspend_reason: Option<String>,
    /// Grants or removes administrator rights. Takes effect immediately for existing tokens.
    pub is_admin: Option<bool>,
    /// Sets a new password and revokes the user's login sessions.
    pub password: Option<String>,
    /// Clears a lockout early.
    #[serde(default)]
    pub unlock: bool,
    /// Switches the user's two-factor authentication off (they lost their device and codes).
    #[serde(default)]
    pub reset_two_factor: bool,
    /// `true`: the administrator vouches for the user's current address (it counts as confirmed).
    #[serde(default)]
    pub email_verified: Option<bool>,
}

pub async fn admin_update_user(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<AdminUpdateUserRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let mut user = state
        .store
        .get_user(&id)
        .await
        .map_err(store_err("Failed to load user"))?
        .ok_or_else(|| ApiError::not_found("User not found"))?;

    // An admin acting through their own account cannot demote or disable themselves; that is how
    // people lock themselves out. (Another admin, or the bootstrap admin token, can.)
    if admin.user_id.as_deref() == Some(user.id.as_str())
        && (req.is_admin == Some(false) || req.is_active == Some(false))
    {
        return Err(ApiError::conflict(
            "You cannot remove your own admin rights or disable your own account; ask another admin",
        ));
    }

    let mut revoke_logins = false;
    let mut disable = false;

    if let Some(email) = req.email {
        let email = email.trim().to_string();
        validate_email(&email).map_err(ApiError::bad_request)?;
        user.email = email;
    }
    if let Some(name) = req.display_name {
        let name = name.trim().to_string();
        validate_display_name(&name).map_err(ApiError::bad_request)?;
        user.display_name = name;
    }
    if let Some(password) = req.password {
        validate_password_policy(&password).map_err(ApiError::bad_request)?;
        user.password_hash = Some(
            hash_password_async(password)
                .await
                .map_err(store_err("Failed to hash password"))?,
        );
        revoke_logins = true;
    }
    let mut suspension = None; // Some(Some(reason)) = suspend, Some(None) = lift
    if let Some(active) = req.is_active {
        disable = user.is_active && !active;
        user.is_active = active;
        suspension = Some(if active {
            None
        } else {
            let reason = req
                .suspend_reason
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_string();
            if reason.chars().count() > 500 {
                return Err(ApiError::bad_request("The reason is too long"));
            }
            Some(reason)
        });
    }
    if let Some(is_admin) = req.is_admin {
        user.is_admin = is_admin;
    }
    if req.unlock {
        user.locked_until = None;
        user.failed_login_count = 0;
    }

    if req.reset_two_factor {
        state
            .store
            .disable_totp(&user.id)
            .await
            .map_err(store_err("Failed to reset two-factor authentication"))?;
    }

    match state.store.update_user(&user).await {
        Ok(()) => {}
        Err(Error::AlreadyExists) => return Err(ApiError::conflict("Email already in use")),
        Err(e) => return Err(store_err("Failed to update user")(e)),
    }

    match suspension {
        Some(Some(reason)) => state
            .store
            .set_suspension(&user.id, &reason, &Timestamp::now())
            .await
            .map_err(store_err("Failed to record the suspension"))?,
        Some(None) => state
            .store
            .clear_suspension(&user.id)
            .await
            .map_err(store_err("Failed to lift the suspension"))?,
        None => {}
    }

    if req.email_verified == Some(true) {
        state
            .store
            .set_email_verified(&user.id, &user.email, &Timestamp::now())
            .await
            .map_err(store_err("Failed to record verification"))?;
    }

    if disable {
        // a disabled account loses ALL access: API tokens as well as login sessions
        let tokens = state
            .store
            .list_principal_tokens(&user.principal_id)
            .await
            .map_err(store_err("Failed to list tokens"))?;
        for t in tokens {
            state
                .store
                .delete_token(&t.id)
                .await
                .map_err(store_err("Failed to revoke token"))?;
        }
    } else if revoke_logins {
        state
            .store
            .delete_user_login_tokens(&user.id, None)
            .await
            .map_err(store_err("Failed to revoke sessions"))?;
    }

    let user = state
        .store
        .get_user(&id)
        .await
        .map_err(store_err("Failed to load user"))?
        .ok_or_else(|| ApiError::not_found("User not found"))?;
    Ok(Json(ApiResponse::success(user)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation() {
        for ok in ["a@b.co", "first.last+tag@sub.example.org", "x@y.z"] {
            assert!(validate_email(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "plain", "@b.co", "a@", "a@b", "a@@b.co", "a b@c.de", "a@b..", "a@.b.c", "a@b.c.",
            "a\n@b.co",
        ] {
            assert!(validate_email(bad).is_err(), "{bad:?}");
        }
        assert!(validate_email(&format!("{}@b.co", "a".repeat(260))).is_err());
    }

    #[test]
    fn display_name_validation() {
        assert!(validate_display_name("Ada Lovelace — 🦀").is_ok());
        assert!(validate_display_name("").is_ok());
        assert!(validate_display_name("bad\nname").is_err());
        assert!(validate_display_name(&"x".repeat(101)).is_err());
    }
}
