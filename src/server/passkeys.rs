//! Passkeys (WebAuthn) for passwordless sign-in.
//!
//! * **Registration** (signed in): `POST /user/passkeys/register/start` (password) returns the
//!   options for `navigator.credentials.create`; `.../finish` verifies the authenticator's answer
//!   and stores the credential. Credentials are requested as *discoverable* (resident), so the
//!   user can later sign in without typing a username.
//! * **Sign-in** (public): `POST /auth/passkey/start` returns options for
//!   `navigator.credentials.get`; `.../finish` verifies the assertion and returns the same login
//!   response as a password login. User verification (PIN or biometrics) is *required*, so a
//!   passkey sign-in is multi-factor on its own and is not asked for a TOTP code.
//!
//! Verification of the WebAuthn messages (origin, relying-party id hash, challenge, signature,
//! flags, signature counter) is done by the `webauthn-rs` crate; this module does not parse or
//! verify any WebAuthn data itself. Pending challenges live in memory with a short lifetime: a
//! restart discards them and the user simply starts again.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode, header::USER_AGENT},
    response::IntoResponse,
    routing::{delete, get, post},
};
use base64::Engine;
use jiff::Timestamp;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Url, Webauthn, WebauthnBuilder,
};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::auth::RequirePrincipal;
use crate::error::Error;
use crate::server::AppState;
use crate::server::account_mail::limit_public_attempt;
use crate::server::accounts::{LoginResponse, current_user, issue_login_token, store_err};
use crate::server::response::{ApiError, ApiResponse};
use crate::server::two_factor::{
    check_budget, check_password, client_key, require_session_if_two_factor,
};
use crate::types::PasskeyRecord;

pub const MAX_PASSKEYS_PER_USER: usize = 20;
const MAX_NAME_CHARS: usize = 60;
const CEREMONY_TTL: Duration = Duration::from_secs(5 * 60);
/// Pending ceremonies kept at once. `/auth/passkey/start` is public, so this is what stops it
/// from being used to fill memory.
const MAX_PENDING: usize = 5_000;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/user/passkeys", get(list))
        .route("/user/passkeys/register/start", post(register_start))
        .route("/user/passkeys/register/finish", post(register_finish))
        .route("/user/passkeys/{id}", delete(remove))
        .route("/auth/passkey/start", post(login_start))
        .route("/auth/passkey/finish", post(login_finish))
}

// ---------------------------------------------------------------------------------------------
// relying party settings

/// Builds the WebAuthn relying party from the server's public URL.
///
/// WebAuthn is bound to an exact origin, so the public URL must be known and must be `https`
/// (browsers also treat `http://localhost` as secure, which is allowed for development). The
/// relying-party id is the host unless `rp_id` widens it to a parent domain.
pub fn build_webauthn(public_base_url: &str, rp_id: Option<&str>) -> Result<Webauthn, String> {
    let url = Url::parse(public_base_url).map_err(|e| format!("public_base_url: {e}"))?;
    let host = url
        .domain()
        .ok_or("public_base_url must use a domain name, not an IP address, for passkeys")?
        .to_string();
    let local = host == "localhost" || host.ends_with(".localhost");
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return Err("passkeys need public_base_url to be https (or http://localhost)".into()),
    }
    // an origin has no path
    let origin = Url::parse(&url.origin().ascii_serialization())
        .map_err(|e| format!("public_base_url: {e}"))?;
    let rp_id = rp_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host);
    WebauthnBuilder::new(rp_id, &origin)
        .map_err(|e| format!("passkey relying party: {e}"))?
        .rp_name("girust")
        .build()
        .map_err(|e| format!("passkey relying party: {e}"))
}

// ---------------------------------------------------------------------------------------------
// pending ceremonies

pub enum Pending {
    Register {
        user_id: String,
        name: String,
        state: PasskeyRegistration,
    },
    Login {
        state: DiscoverableAuthentication,
    },
}

struct Entry {
    pending: Pending,
    expires: Instant,
}

/// Challenges that have been sent and not yet answered. Each can be used once.
#[derive(Default)]
pub struct Ceremonies {
    map: Mutex<HashMap<String, Entry>>,
}

impl Ceremonies {
    /// Stores a pending ceremony and returns its id; `None` if too many are waiting.
    pub fn insert(&self, pending: Pending) -> Option<String> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        map.retain(|_, e| e.expires > now);
        if map.len() >= MAX_PENDING {
            return None;
        }
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        map.insert(
            id.clone(),
            Entry {
                pending,
                expires: now + CEREMONY_TTL,
            },
        );
        Some(id)
    }

    /// Removes and returns a pending ceremony, if it exists and has not expired.
    pub fn take(&self, id: &str) -> Option<Pending> {
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let e = map.remove(id)?;
        (e.expires > Instant::now()).then_some(e.pending)
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn webauthn(state: &AppState) -> Result<Arc<Webauthn>, ApiError> {
    state.webauthn.clone().ok_or_else(|| {
        ApiError::not_implemented(
            "Passkeys are not available: set public_base_url to the server's https address",
        )
    })
}

fn credential_id_text(passkey: &Passkey) -> String {
    let id: &[u8] = passkey.cred_id().as_ref();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id)
}

// ---------------------------------------------------------------------------------------------
// registered passkeys

#[derive(Serialize)]
struct PasskeySummary {
    id: String,
    name: String,
    created_at: Timestamp,
    last_used_at: Option<Timestamp>,
}

impl From<&PasskeyRecord> for PasskeySummary {
    fn from(p: &PasskeyRecord) -> Self {
        Self {
            id: p.id.clone(),
            name: p.name.clone(),
            created_at: p.created_at,
            last_used_at: p.last_used_at,
        }
    }
}

pub async fn list(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
) -> Result<impl IntoResponse, ApiError> {
    let user = current_user(&state, &auth).await?;
    let records = state
        .store
        .list_user_passkeys(&user.id)
        .await
        .map_err(store_err("Failed to list passkeys"))?;
    Ok(Json(ApiResponse::success(
        records.iter().map(PasskeySummary::from).collect::<Vec<_>>(),
    )))
}

#[derive(Deserialize)]
pub struct RegisterStart {
    pub password: String,
    #[serde(default)]
    pub name: Option<String>,
}

pub async fn register_start(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RegisterStart>,
) -> Result<impl IntoResponse, ApiError> {
    let wa = webauthn(&state)?;
    require_session_if_two_factor(&state, &auth).await?;
    let user = current_user(&state, &auth).await?;
    let key = client_key(&state, peer, &headers);
    check_budget(&state, key)?;
    check_password(&state, &user, req.password, key).await?;

    let name = req.name.as_deref().map(str::trim).unwrap_or_default();
    let name = if name.is_empty() { "Passkey" } else { name };
    if name.chars().count() > MAX_NAME_CHARS || name.chars().any(char::is_control) {
        return Err(ApiError::bad_request(format!(
            "Name must be at most {MAX_NAME_CHARS} characters without control characters"
        )));
    }

    let existing = state
        .store
        .list_user_passkeys(&user.id)
        .await
        .map_err(store_err("Failed to list passkeys"))?;
    if existing.len() >= MAX_PASSKEYS_PER_USER {
        return Err(ApiError::conflict(format!(
            "You can have at most {MAX_PASSKEYS_PER_USER} passkeys"
        )));
    }
    // an authenticator that already holds one of these refuses to register again
    let exclude: Vec<_> = existing
        .iter()
        .filter_map(|r| serde_json::from_str::<Passkey>(&r.passkey_json).ok())
        .map(|p| p.cred_id().clone())
        .collect();

    // the user handle is our user id: stable, and no personal data
    let handle = Uuid::parse_str(&user.id)
        .map_err(|_| ApiError::internal("Account id is not usable as a passkey user handle"))?;
    let display = if user.display_name.is_empty() {
        user.username.as_str()
    } else {
        user.display_name.as_str()
    };
    let (mut options, reg) = wa
        .start_passkey_registration(handle, &user.username, display, Some(exclude))
        .map_err(|e| {
            tracing::error!("passkey registration could not start: {e}");
            ApiError::internal("Could not start passkey registration")
        })?;
    // discoverable credentials, so that sign-in needs no username
    if let Some(sel) = options.public_key.authenticator_selection.as_mut() {
        sel.resident_key = Some(ResidentKeyRequirement::Required);
        sel.require_resident_key = true;
    }
    let id = state
        .ceremonies
        .insert(Pending::Register {
            user_id: user.id.clone(),
            name: name.to_string(),
            state: reg,
        })
        .ok_or_else(|| ApiError::service_unavailable("Too many pending passkey requests"))?;
    Ok(Json(ApiResponse::success(json!({
        "registration_id": id,
        "options": options,
    }))))
}

#[derive(Deserialize)]
pub struct RegisterFinish {
    pub registration_id: String,
    pub credential: RegisterPublicKeyCredential,
}

pub async fn register_finish(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Json(req): Json<RegisterFinish>,
) -> Result<impl IntoResponse, ApiError> {
    let wa = webauthn(&state)?;
    require_session_if_two_factor(&state, &auth).await?;
    let user = current_user(&state, &auth).await?;
    let invalid = || ApiError::bad_request("Invalid or expired passkey registration");

    // taken (used up) even if what follows fails: a challenge is answered once
    let Some(Pending::Register {
        user_id,
        name,
        state: reg,
    }) = state.ceremonies.take(&req.registration_id)
    else {
        return Err(invalid());
    };
    if user_id != user.id {
        return Err(invalid());
    }
    let passkey = wa
        .finish_passkey_registration(&req.credential, &reg)
        .map_err(|e| {
            tracing::info!("passkey registration refused: {e}");
            ApiError::bad_request("The authenticator's answer was not accepted")
        })?;
    let record = PasskeyRecord {
        id: Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        credential_id: credential_id_text(&passkey),
        name,
        passkey_json: serde_json::to_string(&passkey)
            .map_err(|_| ApiError::internal("Could not store the passkey"))?,
        created_at: Timestamp::now(),
        last_used_at: None,
    };
    match state.store.create_passkey(&record).await {
        Ok(()) => {}
        Err(Error::AlreadyExists) => {
            return Err(ApiError::conflict("That passkey is already registered"));
        }
        Err(e) => return Err(store_err("Failed to store the passkey")(e)),
    }
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::success(PasskeySummary::from(&record))),
    ))
}

pub async fn remove(
    auth: RequirePrincipal,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    require_session_if_two_factor(&state, &auth).await?;
    let user = current_user(&state, &auth).await?;
    let removed = state
        .store
        .delete_passkey(&user.id, &id)
        .await
        .map_err(store_err("Failed to remove the passkey"))?;
    if removed {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("No such passkey"))
    }
}

// ---------------------------------------------------------------------------------------------
// signing in

pub async fn login_start(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let wa = webauthn(&state)?;
    limit_public_attempt(&state, peer, &headers)?;
    let (options, auth_state) = wa.start_discoverable_authentication().map_err(|e| {
        tracing::error!("passkey sign-in could not start: {e}");
        ApiError::internal("Could not start passkey sign-in")
    })?;
    let id = state
        .ceremonies
        .insert(Pending::Login { state: auth_state })
        .ok_or_else(|| ApiError::service_unavailable("Too many pending passkey requests"))?;
    Ok(Json(ApiResponse::success(json!({
        "authentication_id": id,
        "options": options,
    }))))
}

#[derive(Deserialize)]
pub struct LoginFinish {
    pub authentication_id: String,
    pub credential: PublicKeyCredential,
}

/// One answer for every way a passkey sign-in can fail, so nothing says which part was wrong.
fn sign_in_failed() -> ApiError {
    ApiError::unauthorized("Passkey sign-in failed")
}

pub async fn login_finish(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<LoginFinish>,
) -> Result<impl IntoResponse, ApiError> {
    let login = passkey_login_core(&state, peer, &headers, req).await?;
    Ok(Json(ApiResponse::success(login)))
}

/// A passkey sign-in with every check, returning the session it created. The token sign-in and the
/// cookie sign-in (`web_passkey_finish`) both go through here.
pub(crate) async fn passkey_login_core(
    state: &Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    req: LoginFinish,
) -> Result<LoginResponse, ApiError> {
    let wa = webauthn(state)?;
    let key = client_key(state, peer, headers);
    let now = Instant::now();
    state
        .login_limits
        .failures
        .check(key, now)
        .map_err(|wait| {
            ApiError::too_many_requests("Too many failed attempts, try again later", wait)
        })?;
    limit_public_attempt(state, peer, headers)?;

    let result = finish_sign_in(state, &wa, headers, peer, req).await;
    if matches!(&result, Err(e) if e.status == StatusCode::UNAUTHORIZED) {
        state.login_limits.failures.record(key, now);
    }
    result
}

async fn finish_sign_in(
    state: &Arc<AppState>,
    wa: &Webauthn,
    headers: &HeaderMap,
    peer: SocketAddr,
    req: LoginFinish,
) -> Result<LoginResponse, ApiError> {
    let Some(Pending::Login { state: auth_state }) = state.ceremonies.take(&req.authentication_id)
    else {
        return Err(sign_in_failed());
    };
    // who the authenticator says this is, and which credential it used
    let (handle, cred_id) = wa
        .identify_discoverable_authentication(&req.credential)
        .map_err(|_| sign_in_failed())?;
    let credential_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cred_id);
    let record = state
        .store
        .get_passkey_by_credential_id(&credential_id)
        .await
        .map_err(store_err("Failed to look up the passkey"))?
        .ok_or_else(sign_in_failed)?;
    // the handle the authenticator sent must belong to the credential's owner
    if record.user_id != handle.to_string() {
        return Err(sign_in_failed());
    }
    let mut user = state
        .store
        .get_user(&record.user_id)
        .await
        .map_err(store_err("Failed to load user"))?
        .filter(|u| u.is_active)
        .ok_or_else(sign_in_failed)?;
    let mut passkey: Passkey =
        serde_json::from_str(&record.passkey_json).map_err(|_| sign_in_failed())?;

    // signature, origin, relying-party id, challenge, user verification and counter are all
    // checked here by webauthn-rs
    let outcome = wa
        .finish_discoverable_authentication_v2(&req.credential, auth_state, &passkey)
        .map_err(|e| {
            tracing::info!("passkey sign-in refused: {e}");
            sign_in_failed()
        })?;

    // remember the new signature counter / backup state
    let _ = passkey.update_credential(&outcome);
    let now = Timestamp::now();
    if let Ok(json) = serde_json::to_string(&passkey) {
        state
            .store
            .update_passkey_credential(&record.id, &json, &now)
            .await
            .map_err(store_err("Failed to update the passkey"))?;
    }

    // proven with the passkey; an unconfirmed address may still bar a new account (see accounts)
    crate::server::accounts::require_confirmed_email(state, &user)?;

    user.last_login_at = Some(now);
    state
        .store
        .update_user(&user)
        .await
        .map_err(store_err("Failed to update user"))?;
    let user_agent = headers
        .get(USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let ip = crate::server::ratelimit::client_ip(peer, headers, &state.trusted_proxies);
    let (token, expires_at) =
        issue_login_token(state, &user, user_agent, Some(ip.to_string())).await?;
    Ok(LoginResponse {
        token,
        expires_at,
        user,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relying_party_needs_https_a_domain_and_a_matching_id() {
        assert!(build_webauthn("https://git.example.org", None).is_ok());
        assert!(build_webauthn("https://git.example.org/some/path", None).is_ok());
        assert!(build_webauthn("https://git.example.org:8443", None).is_ok());
        // a parent domain may be the id; an unrelated one may not
        assert!(build_webauthn("https://git.example.org", Some("example.org")).is_ok());
        assert!(build_webauthn("https://git.example.org", Some("example.com")).is_err());
        assert!(build_webauthn("https://git.example.org", Some("org.example")).is_err());
        // plain http only for localhost
        assert!(build_webauthn("http://localhost:8080", None).is_ok());
        assert!(build_webauthn("http://git.example.org", None).is_err());
        // no IP addresses, no junk
        assert!(build_webauthn("https://127.0.0.1", None).is_err());
        assert!(build_webauthn("https://[::1]:8080", None).is_err());
        assert!(build_webauthn("not a url", None).is_err());
        assert!(build_webauthn("ftp://git.example.org", None).is_err());
    }

    #[test]
    fn pending_ceremonies_are_single_use_expire_and_are_capped() {
        let wa = build_webauthn("http://localhost:8080", None).unwrap();
        let c = Ceremonies::default();
        let (_, st) = wa.start_discoverable_authentication().unwrap();
        let id = c.insert(Pending::Login { state: st }).unwrap();
        assert!(matches!(c.take(&id), Some(Pending::Login { .. })));
        assert!(c.take(&id).is_none(), "single use");
        assert!(c.take("never-issued").is_none());

        // expiry: age an entry by hand
        let (_, st) = wa.start_discoverable_authentication().unwrap();
        let id = c.insert(Pending::Login { state: st }).unwrap();
        c.map.lock().unwrap().get_mut(&id).unwrap().expires =
            Instant::now() - Duration::from_secs(1);
        assert!(c.take(&id).is_none(), "expired");

        // the cap
        let c = Ceremonies::default();
        for _ in 0..MAX_PENDING {
            let (_, st) = wa.start_discoverable_authentication().unwrap();
            assert!(c.insert(Pending::Login { state: st }).is_some());
        }
        let (_, st) = wa.start_discoverable_authentication().unwrap();
        assert!(c.insert(Pending::Login { state: st }).is_none(), "full");
        assert_eq!(c.len(), MAX_PENDING);
        // expired entries make room again
        for e in c.map.lock().unwrap().values_mut().take(10) {
            e.expires = Instant::now() - Duration::from_secs(1);
        }
        let (_, st) = wa.start_discoverable_authentication().unwrap();
        assert!(c.insert(Pending::Login { state: st }).is_some());
    }
}
