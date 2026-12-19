use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::Permission;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Namespace {
    pub id: String,
    pub name: String,
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo_limit: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_limit_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Principal {
    pub id: String,
    pub primary_namespace_id: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Token {
    pub id: String,
    #[serde(skip)]
    pub token_hash: String,
    #[serde(skip)]
    pub token_lookup: String,
    pub is_admin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_repo_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<Permission>,
}

impl Token {
    #[must_use]
    pub fn is_scoped(&self) -> bool {
        self.scope_repo_id.is_some()
    }

    #[must_use]
    pub fn scope_allows(&self, repo_id: &str, required: Permission) -> bool {
        match (&self.scope_repo_id, self.scope) {
            (None, _) => true,
            (Some(scoped_repo_id), Some(scope)) => {
                scoped_repo_id == repo_id && scope.expand_implied().has(required)
            }
            (Some(_), None) => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repo {
    pub id: String,
    pub namespace_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub public: bool,
    /// An administrator has switched this repository off: nobody (not even the owner) can read or
    /// push to it until it is restored.
    #[serde(default)]
    pub taken_down: bool,
    pub size_bytes: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_push_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Repo {
    /// Anyone may read it without signing in. A taken-down repository is never public.
    pub fn publicly_readable(&self) -> bool {
        self.public && !self.taken_down
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tag {
    pub id: String,
    pub namespace_id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Folder {
    pub id: i64,
    pub namespace_id: String,
    pub path: String,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Folder {
    #[must_use]
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    #[must_use]
    pub fn parent_path(&self) -> Option<&str> {
        self.path
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .filter(|p| !p.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceGrant {
    pub principal_id: String,
    pub namespace_id: String,
    pub allow_bits: Permission,
    pub deny_bits: Permission,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoGrant {
    pub principal_id: String,
    pub repo_id: String,
    pub allow_bits: Permission,
    pub deny_bits: Permission,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LfsObject {
    pub repo_id: String,
    pub oid: String,
    pub size: i64,
    pub created_at: Timestamp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoWithTags {
    #[serde(flatten)]
    pub repo: Repo,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<Tag>,
}

/// A human account. It is a principal with credentials; the username is the name of the
/// principal's primary namespace (read-only here, filled from the `user_accounts` view).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub principal_id: String,
    pub username: String,
    pub email: String,
    pub display_name: String,
    #[serde(skip)]
    pub password_hash: Option<String>,
    pub is_active: bool,
    /// May use the admin API with an ordinary login or API token.
    pub is_admin: bool,
    /// The current email address has been confirmed. Changing the address resets this.
    #[serde(default)]
    pub email_verified: bool,
    #[serde(skip)]
    pub failed_login_count: i64,
    #[serde(skip)]
    pub locked_until: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Marks an API token as the result of a password login.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginSession {
    pub token_id: String,
    pub user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    pub created_at: Timestamp,
}

/// A single-use, expiring secret sent by email (the database keeps only its hash).
#[derive(Debug, Clone)]
pub struct OneTimeToken {
    pub id: String,
    pub user_id: String,
    /// `verify_email` or `password_reset`.
    pub purpose: String,
    pub token_hash: String,
    /// The address the token was sent to.
    pub email: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub used_at: Option<Timestamp>,
}

/// A registered passkey (WebAuthn credential).
#[derive(Debug, Clone)]
pub struct PasskeyRecord {
    pub id: String,
    pub user_id: String,
    /// base64url credential id; unique.
    pub credential_id: String,
    pub name: String,
    /// The serialised credential (public key, counter, flags). No secret in it.
    pub passkey_json: String,
    pub created_at: Timestamp,
    pub last_used_at: Option<Timestamp>,
}

/// A user's TOTP enrolment.
#[derive(Debug, Clone)]
pub struct TotpCredential {
    /// Base32.
    pub secret: String,
    /// False while enrolment is pending.
    pub confirmed: bool,
    pub last_used_step: i64,
    /// API tokens of this user must be unlocked with a code before they are accepted.
    pub gate_tokens: bool,
}

/// What the request path needs to know to decide whether a token may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenGateState {
    /// The owner has two-factor on *and* switched on protection of tokens.
    pub required: bool,
    /// The token is a login session (which passed the second factor when it was created).
    pub is_login_session: bool,
    pub unlocked_until: Option<Timestamp>,
}

pub const PURPOSE_VERIFY_EMAIL: &str = "verify_email";
pub const PURPOSE_PASSWORD_RESET: &str = "password_reset";

/// One state-changing request made through the admin API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Assigned by the store; ignored on insert.
    #[serde(default)]
    pub id: i64,
    pub at: Timestamp,
    /// `None` when the bootstrap admin token was used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<String>,
    /// Username, or `bootstrap-token`.
    pub actor_name: String,
    pub token_id: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKey {
    pub id: String,
    pub user_id: String,
    pub title: String,
    pub key_type: String,
    pub public_key: String,
    pub fingerprint_sha256: String,
    pub created_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// Set for deploy keys: the only repository this key may touch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_repo_id: Option<String>,
    /// Permission bits of a deploy key (`REPO_READ` or `REPO_WRITE`); `None` for account keys.
    /// Exposed to API clients as `read_only` instead (see the ssh_keys handlers).
    #[serde(skip)]
    pub scope: Option<Permission>,
}

impl SshKey {
    /// True if the key has an expiry and it has passed at `now`.
    #[must_use]
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.expires_at.is_some_and(|expiry| expiry <= now)
    }

    /// True for a deploy key (limited to one repository).
    #[must_use]
    pub fn is_deploy_key(&self) -> bool {
        self.scope_repo_id.is_some()
    }

    /// May this key perform an operation needing `required` on `repo_id`?
    /// Account keys are not narrowed here (their owner's permissions apply).
    #[must_use]
    pub fn scope_allows(&self, repo_id: &str, required: Permission) -> bool {
        match (&self.scope_repo_id, self.scope) {
            (None, _) => true,
            (Some(scoped), Some(bits)) => scoped == repo_id && bits.expand_implied().has(required),
            // a scope repo without bits can do nothing (fail closed)
            (Some(_), None) => false,
        }
    }
}

#[cfg(test)]
mod ssh_key_scope_tests {
    use super::*;

    fn key(scope_repo: Option<&str>, bits: Option<Permission>) -> SshKey {
        SshKey {
            id: "k".into(),
            user_id: "u".into(),
            title: "t".into(),
            key_type: "ssh-ed25519".into(),
            public_key: "ssh-ed25519 AAAA".into(),
            fingerprint_sha256: "SHA256:x".into(),
            created_at: Timestamp::now(),
            last_used_at: None,
            expires_at: None,
            scope_repo_id: scope_repo.map(String::from),
            scope: bits,
        }
    }

    #[test]
    fn expiry_is_inclusive_and_absent_means_never() {
        let now = Timestamp::now();
        let mut k = key(None, None);
        assert!(!k.is_expired_at(now), "no expiry never expires");
        k.expires_at = Some(now + crate::time::seconds(1));
        assert!(!k.is_expired_at(now));
        k.expires_at = Some(now);
        assert!(k.is_expired_at(now), "expires AT the instant, not after it");
        k.expires_at = Some(now - crate::time::days(1));
        assert!(k.is_expired_at(now));
    }

    #[test]
    fn account_keys_are_not_narrowed() {
        let k = key(None, None);
        assert!(!k.is_deploy_key());
        assert!(k.scope_allows("any-repo", Permission::REPO_ADMIN));
    }

    #[test]
    fn a_read_deploy_key_reads_only_its_own_repo() {
        let k = key(Some("r1"), Some(Permission::REPO_READ));
        assert!(k.is_deploy_key());
        assert!(k.scope_allows("r1", Permission::REPO_READ));
        assert!(!k.scope_allows("r1", Permission::REPO_WRITE));
        assert!(!k.scope_allows("r1", Permission::REPO_ADMIN));
        assert!(!k.scope_allows("r2", Permission::REPO_READ));
    }

    #[test]
    fn a_write_deploy_key_implies_read_but_never_admin() {
        let k = key(Some("r1"), Some(Permission::REPO_WRITE));
        assert!(k.scope_allows("r1", Permission::REPO_READ));
        assert!(k.scope_allows("r1", Permission::REPO_WRITE));
        assert!(!k.scope_allows("r1", Permission::REPO_ADMIN));
        assert!(!k.scope_allows("r2", Permission::REPO_WRITE));
    }

    #[test]
    fn a_scope_without_bits_fails_closed() {
        let k = key(Some("r1"), None);
        assert!(!k.scope_allows("r1", Permission::REPO_READ));
    }
}
