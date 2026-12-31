use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::{Router, routing::get};

use super::admin::admin_router;
use super::content::content_router;
use super::git::git_router;
use super::user::user_router;
use crate::store::Store;

pub struct AppState {
    pub store: Arc<dyn Store>,
    pub data_dir: PathBuf,
    /// Public base URL for external access. Used for LFS action URLs.
    pub public_base_url: Option<String>,
    /// The configured limits (see `config::Limits`).
    pub limits: crate::config::Limits,
    /// Size/time limits for streamed git push and fetch requests (derived from `limits`).
    pub git_limits: super::git::process::GitLimits,
    /// Lifetime of a login token (derived from `limits.session_days`).
    pub session_ttl: jiff::SignedDuration,
    /// Rate limits for password logins (per client address).
    pub login_limits: super::ratelimit::LoginLimits,
    /// Whether anyone may create an account (`signup = "open"`). Changed at run time by the setup
    /// page and the admin settings, so read it through [`AppState::signup_open`].
    signup_open: std::sync::atomic::AtomicBool,
    /// What the server does about email addresses (`email_verification`), as
    /// [`crate::config::EmailVerification`] numbered 0..=2; see [`AppState::email_verification`].
    email_verification: std::sync::atomic::AtomicU8,
    /// Set once any account exists; until then the web app offers the first-run setup.
    pub account_exists: std::sync::atomic::AtomicBool,
    /// Serializes the first-run setup so two requests cannot both create the first admin.
    pub setup_lock: tokio::sync::Mutex<()>,
    /// Ask search engines not to index the server.
    pub noindex: bool,
    /// Limits on account creation through sign-up.
    pub signup_limits: super::ratelimit::SignupLimits,
    /// Per-client request limits for `/api` and `/git`.
    pub request_limits: super::ratelimit::RequestLimits,
    /// Caps on expensive concurrent work and the disk-space check.
    pub guards: Arc<super::guards::Guards>,
    /// Largest Git LFS object accepted, in bytes, 0 = unlimited (derived from `limits`).
    pub lfs_max_object_bytes: u64,
    /// Reverse proxies whose `X-Forwarded-For` header is believed (empty = trust nobody).
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Keeps concurrent pushes and LFS uploads from overshooting storage limits.
    pub storage: Arc<super::storage_ledger::StorageLedger>,
    /// Delivers email (verification, password reset). `None`: those features answer 503.
    pub mailer: Option<Arc<dyn crate::mail::Mailer>>,
    /// Seals secrets stored in the database (two-factor secrets). `AppState::new` starts with a
    /// throwaway in-memory key; the server binary installs the real one with `with_secret_box`.
    pub secrets: Arc<crate::auth::secretbox::SecretBox>,
    /// WebAuthn relying party for passkeys. `None`: passkey endpoints answer 501.
    pub webauthn: Option<Arc<webauthn_rs::prelude::Webauthn>>,
    /// Passkey challenges that were sent and not yet answered.
    pub ceremonies: Arc<super::passkeys::Ceremonies>,
    /// Where the web app's files come from (embedded in the binary, or a directory).
    pub web: super::web::WebAssets,
}

impl AppState {
    /// Enables passkeys with this relying party.
    #[must_use]
    pub fn with_webauthn(mut self, webauthn: webauthn_rs::prelude::Webauthn) -> Self {
        self.webauthn = Some(Arc::new(webauthn));
        self
    }

    /// Serves the web app from a directory instead of the copy embedded in the binary.
    #[must_use]
    pub fn with_web_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.web = super::web::WebAssets::Dir(dir);
        self
    }

    /// Sets the key used to seal stored secrets.
    #[must_use]
    pub fn with_secret_box(mut self, secrets: Arc<crate::auth::secretbox::SecretBox>) -> Self {
        self.secrets = secrets;
        self
    }

    /// Sets how outgoing email is delivered.
    #[must_use]
    pub fn with_mailer(mut self, mailer: Arc<dyn crate::mail::Mailer>) -> Self {
        self.mailer = Some(mailer);
        self
    }

    /// Sets the reverse proxies whose `X-Forwarded-For` header is trusted.
    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: Vec<ipnet::IpNet>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Applies configured limits, rebuilding everything derived from them.
    #[must_use]
    pub fn with_limits(mut self, limits: crate::config::Limits) -> Self {
        self.git_limits = super::git::process::GitLimits::from_limits(&limits);
        self.session_ttl = crate::time::days(limits.session_days);
        self.lfs_max_object_bytes = limits.lfs_max_object_bytes;
        self.login_limits = super::ratelimit::LoginLimits::from_limits(&limits);
        self.signup_limits = super::ratelimit::SignupLimits::from_limits(&limits);
        self.request_limits = super::ratelimit::RequestLimits::from_limits(&limits);
        self.guards = Arc::new(super::guards::Guards::new(&limits, &self.data_dir));
        self.limits = limits;
        self
    }

    /// Sets the email verification policy.
    #[must_use]
    pub fn with_email_verification(self, mode: crate::config::EmailVerification) -> Self {
        self.set_email_verification(mode);
        self
    }

    /// Whether anyone may create an account.
    #[must_use]
    pub fn signup_open(&self) -> bool {
        self.signup_open.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_signup_open(&self, open: bool) {
        self.signup_open
            .store(open, std::sync::atomic::Ordering::Relaxed);
    }

    /// What the server does about email addresses.
    #[must_use]
    pub fn email_verification(&self) -> crate::config::EmailVerification {
        use crate::config::EmailVerification as V;
        match self
            .email_verification
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            1 => V::Optional,
            2 => V::Required,
            _ => V::Off,
        }
    }

    pub fn set_email_verification(&self, mode: crate::config::EmailVerification) {
        use crate::config::EmailVerification as V;
        let n = match mode {
            V::Off => 0,
            V::Optional => 1,
            V::Required => 2,
        };
        self.email_verification
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Asks search engines not to index the server.
    #[must_use]
    pub fn with_noindex(mut self, on: bool) -> Self {
        self.noindex = on;
        self
    }

    /// Opens (or closes) sign-up.
    #[must_use]
    pub fn with_signup(self, open: bool) -> Self {
        self.set_signup_open(open);
        self
    }

    /// A state with the built-in default limits. The server binary applies `server.toml` and the
    /// `GIRUST_*` environment through [`AppState::with_limits`].
    #[must_use]
    pub fn new(store: Arc<dyn Store>, data_dir: PathBuf, public_base_url: Option<String>) -> Self {
        let limits = crate::config::Limits::default();
        let guards = Arc::new(super::guards::Guards::new(&limits, &data_dir));
        Self {
            store,
            data_dir,
            public_base_url,
            git_limits: super::git::process::GitLimits::from_limits(&limits),
            session_ttl: crate::time::days(limits.session_days),
            lfs_max_object_bytes: limits.lfs_max_object_bytes,
            login_limits: super::ratelimit::LoginLimits::from_limits(&limits),
            signup_open: std::sync::atomic::AtomicBool::new(false),
            email_verification: std::sync::atomic::AtomicU8::new(0),
            account_exists: std::sync::atomic::AtomicBool::new(true),
            setup_lock: tokio::sync::Mutex::new(()),
            noindex: false,
            signup_limits: super::ratelimit::SignupLimits::from_limits(&limits),
            request_limits: super::ratelimit::RequestLimits::from_limits(&limits),
            guards,
            limits,
            trusted_proxies: Vec::new(),
            storage: Arc::default(),
            mailer: None,
            secrets: Arc::new(crate::auth::secretbox::SecretBox::ephemeral()),
            webauthn: None,
            ceremonies: Arc::default(),
            web: super::web::WebAssets::Embedded,
        }
    }
}

async fn health() -> &'static str {
    "OK"
}

async fn log_request(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let uri = request.uri().clone();
    let start = Instant::now();

    let response = next.run(request).await;

    let latency = start.elapsed();
    let status = response.status();

    tracing::info!(
        "{} {} {} {}ms",
        method,
        uri.path(),
        status.as_u16(),
        latency.as_millis()
    );

    response
}

pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .nest(
            "/api/v1/admin",
            admin_router()
                .merge(super::accounts::admin_router())
                .merge(super::audit::router())
                .merge(super::moderation::admin_router())
                .layer(middleware::from_fn_with_state(
                    state.clone(),
                    super::audit::record_admin_action,
                )),
        )
        .nest("/api/v1", user_router())
        .nest(
            "/api/v1",
            super::accounts::public_router()
                .merge(super::collaborators::router())
                .merge(super::discovery::router())
                .merge(super::forks::router())
                .merge(super::moderation::router())
                .merge(super::protection::router())
                .merge(super::notifications::router())
                .merge(super::webhooks::router())
                .merge(super::signup::router())
                .merge(super::setup::router())
                .merge(super::tracker::router())
                .merge(super::ssh_keys::router())
                .merge(super::user_tokens::router())
                .merge(super::account_mail::router())
                .merge(super::two_factor::router())
                .merge(super::passkeys::router())
                .merge(super::web_login::router()),
        )
        .nest("/api/v1", content_router())
        .nest("/git", git_router())
        // anything else is the web app (or its "not built" page); API and git addresses never are
        .fallback(super::web::fallback)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            super::loadguard::limit_requests,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            super::web::security_headers,
        ))
        .layer(middleware::from_fn(log_request))
        .with_state(state)
}
