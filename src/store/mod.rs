#[cfg(feature = "sqlite")]
pub mod migrations;
pub mod path;
#[cfg(feature = "sqlite")]
mod pool;
#[cfg(feature = "sqlite")]
mod schema;
#[cfg(feature = "sqlite")]
mod sqlite;

mod async_store;
pub use async_store::{Store, blocking};
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStore;

use jiff::Timestamp;

use crate::error::Result;
use crate::types::*;

/// Synchronous database interface (the SQLite backend implements this directly).
/// The server uses the async [`Store`] built on top of it.
pub trait BlockingStore: Send + Sync {
    fn initialize(&self) -> Result<()>;
    fn initialize_with_extensions(&self, extensions: &[&str]) -> Result<()>;

    // Namespace operations
    fn create_namespace(&self, ns: &Namespace) -> Result<()>;
    fn get_namespace(&self, id: &str) -> Result<Option<Namespace>>;
    fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>>;
    fn list_namespaces(&self, cursor: &str, limit: i32) -> Result<Vec<Namespace>>;
    fn update_namespace(&self, ns: &Namespace) -> Result<()>;
    fn delete_namespace(&self, id: &str) -> Result<bool>;

    // Principal operations
    fn create_principal(&self, principal: &Principal) -> Result<()>;
    fn get_principal(&self, id: &str) -> Result<Option<Principal>>;
    fn get_principal_by_primary_namespace_id(
        &self,
        namespace_id: &str,
    ) -> Result<Option<Principal>>;
    fn list_principals(&self, cursor: &str, limit: i32) -> Result<Vec<Principal>>;
    fn update_principal(&self, principal: &Principal) -> Result<()>;
    fn delete_principal(&self, id: &str) -> Result<bool>;

    // Token operations
    fn create_token(&self, token: &Token) -> Result<()>;
    fn get_token_by_id(&self, id: &str) -> Result<Option<Token>>;
    fn get_token_by_lookup(&self, lookup: &str) -> Result<Option<Token>>;
    fn list_tokens(&self, cursor: &str, limit: i32) -> Result<Vec<Token>>;
    fn list_principal_tokens(&self, principal_id: &str) -> Result<Vec<Token>>;
    fn delete_token(&self, id: &str) -> Result<bool>;
    fn update_token_last_used(&self, id: &str) -> Result<()>;

    // Repo operations
    /// Creates a repository. Returns `LimitExceeded` if the namespace has a `repo_limit` and
    /// already holds that many repositories (checked in the same transaction as the insert).
    fn create_repo(&self, repo: &Repo) -> Result<()>;
    /// Storage a namespace uses: the recorded git size of its repositories (updated after each push)
    /// plus the sizes of all their LFS objects.
    fn namespace_storage_used(&self, namespace_id: &str) -> Result<i64>;
    fn get_repo(&self, namespace_id: &str, name: &str) -> Result<Option<Repo>>;
    fn get_repo_by_id(&self, id: &str) -> Result<Option<Repo>>;
    fn list_repos(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Repo>>;
    /// Public repositories with their owner's name, most recently active first. `query` filters by
    /// name, description or owner (empty = all); `cursor` is the opaque value of the last row seen.
    fn list_public_repos(
        &self,
        query: &str,
        cursor: &str,
        limit: i32,
    ) -> Result<Vec<(Repo, String, String)>>;
    fn update_repo(&self, repo: &Repo) -> Result<()>;
    fn delete_repo(&self, id: &str) -> Result<bool>;
    fn update_repo_last_push(&self, id: &str) -> Result<()>;
    fn update_repo_size(&self, id: &str, size_bytes: i64) -> Result<()>;

    // Tag operations (many-to-many with repos)
    fn create_tag(&self, tag: &Tag) -> Result<()>;
    fn get_tag_by_id(&self, id: &str) -> Result<Option<Tag>>;
    fn get_tag_by_name(&self, namespace_id: &str, name: &str) -> Result<Option<Tag>>;
    fn list_tags(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Tag>>;
    fn update_tag(&self, tag: &Tag) -> Result<()>;
    fn delete_tag(&self, id: &str) -> Result<bool>;
    fn count_tag_repos(&self, id: &str) -> Result<i32>;

    // Repo-Tag M2M operations
    fn add_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<()>;
    fn remove_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<bool>;
    fn list_repo_tags(&self, repo_id: &str) -> Result<Vec<Tag>>;
    fn list_tag_repos(&self, tag_id: &str) -> Result<Vec<Repo>>;
    fn set_repo_tags(&self, repo_id: &str, tag_ids: &[String]) -> Result<()>;

    // Folder operations (materialized path, one-to-many with repos)
    fn get_folder_by_id(&self, id: i64) -> Result<Option<Folder>>;
    fn get_folder_by_path(&self, namespace_id: &str, path: &str) -> Result<Option<Folder>>;
    fn ensure_folder_path(&self, namespace_id: &str, path: &str) -> Result<i64>;
    fn list_all_folders(&self, namespace_id: &str) -> Result<Vec<Folder>>;
    fn move_folder(&self, id: i64, new_path: &str) -> Result<()>;
    fn delete_folder(&self, id: i64) -> Result<bool>;

    // Repo-Folder operations (one-to-many)
    fn set_repo_folder(&self, repo_id: &str, folder_id: Option<i64>) -> Result<()>;
    fn set_repo_folder_by_path(
        &self,
        repo_id: &str,
        namespace_id: &str,
        path: Option<&str>,
    ) -> Result<Option<i64>>;
    fn list_folder_repos(
        &self,
        namespace_id: &str,
        path: &str,
        recursive: bool,
    ) -> Result<Vec<Repo>>;

    // Namespace grant operations
    fn upsert_namespace_grant(&self, grant: &NamespaceGrant) -> Result<()>;
    fn delete_namespace_grant(&self, principal_id: &str, namespace_id: &str) -> Result<bool>;
    fn get_namespace_grant(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Option<NamespaceGrant>>;
    fn list_principal_namespace_grants(&self, principal_id: &str) -> Result<Vec<NamespaceGrant>>;
    fn list_namespace_grants_for_namespace(
        &self,
        namespace_id: &str,
    ) -> Result<Vec<NamespaceGrant>>;
    fn count_namespace_principals(&self, namespace_id: &str) -> Result<i32>;

    // Repo grant operations
    fn upsert_repo_grant(&self, grant: &RepoGrant) -> Result<()>;
    fn delete_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<bool>;
    fn get_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<Option<RepoGrant>>;
    fn list_principal_repo_grants(&self, principal_id: &str) -> Result<Vec<RepoGrant>>;
    /// Every grant on one repository (who was given access to it), oldest first.
    fn list_repo_grants_for_repo(&self, repo_id: &str) -> Result<Vec<RepoGrant>>;
    fn list_principal_repos_with_grants(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Vec<Repo>>;
    fn has_repo_grants_in_namespace(&self, principal_id: &str, namespace_id: &str) -> Result<bool>;

    // LFS object operations
    fn create_lfs_object(&self, obj: &LfsObject) -> Result<()>;
    fn get_lfs_object(&self, repo_id: &str, oid: &str) -> Result<Option<LfsObject>>;
    fn list_lfs_objects(&self, repo_id: &str) -> Result<Vec<LfsObject>>;
    fn delete_lfs_object(&self, repo_id: &str, oid: &str) -> Result<bool>;
    fn get_repo_lfs_size(&self, repo_id: &str) -> Result<i64>;

    // User (account) operations
    /// Creates namespace, principal and user in ONE transaction. Returns `AlreadyExists` if the
    /// username (namespace name) or the email is taken.
    fn create_user_account(&self, ns: &Namespace, principal: &Principal, user: &User)
    -> Result<()>;
    fn get_user(&self, id: &str) -> Result<Option<User>>;
    fn get_user_by_principal_id(&self, principal_id: &str) -> Result<Option<User>>;
    fn get_user_by_username(&self, username: &str) -> Result<Option<User>>;
    fn get_user_by_email(&self, email: &str) -> Result<Option<User>>;
    fn list_users(&self, cursor: &str, limit: i32) -> Result<Vec<User>>;
    /// Updates email, display name, password hash, active flag and login bookkeeping.
    fn update_user(&self, user: &User) -> Result<()>;

    // Login sessions (API tokens minted by a password login)
    /// Inserts the token and its login-session marker in one transaction.
    fn create_login_session(&self, token: &Token, session: &LoginSession) -> Result<()>;
    fn list_user_login_sessions(&self, user_id: &str) -> Result<Vec<LoginSession>>;
    /// Deletes the user's login tokens (not their API tokens), optionally keeping one.
    /// Returns how many were deleted.
    fn delete_user_login_tokens(
        &self,
        user_id: &str,
        except_token_id: Option<&str>,
    ) -> Result<usize>;
    /// Deletes the principal's API tokens (everything except login sessions), optionally keeping
    /// one. Returns how many were deleted.
    fn delete_principal_api_tokens(
        &self,
        principal_id: &str,
        except_token_id: Option<&str>,
    ) -> Result<usize>;
    /// Deletes expired tokens of any kind. Returns how many were deleted.
    fn purge_expired_tokens(&self) -> Result<usize>;

    // One-time tokens (email verification, password reset)
    /// Stores a token and supersedes the user's earlier unused tokens for the same purpose, so
    /// only the newest link works. `LimitExceeded` if `max_per_hour` tokens were already created
    /// for the user and purpose in the last hour (stops mail flooding without locking anyone out).
    fn create_one_time_token(&self, token: &OneTimeToken, max_per_hour: i64) -> Result<()>;
    /// Marks a token used and returns it, if it exists, has this purpose, is unused and has not
    /// expired. Atomic: of two concurrent callers with the same token only one gets `Some`.
    fn consume_one_time_token(
        &self,
        token_hash: &str,
        purpose: &str,
        now: &Timestamp,
    ) -> Result<Option<OneTimeToken>>;
    fn delete_one_time_tokens(&self, user_id: &str, purpose: &str) -> Result<usize>;
    fn purge_expired_one_time_tokens(&self, now: &Timestamp) -> Result<usize>;
    /// Records that `email` belongs to the user. Only counts while it is still their address.
    fn set_email_verified(&self, user_id: &str, email: &str, at: &Timestamp) -> Result<()>;

    // Two-factor authentication
    /// Starts (or restarts) enrolment with a fresh secret. `AlreadyExists` if two-factor is
    /// already on: it has to be disabled first.
    fn begin_totp_setup(&self, user_id: &str, secret: &str, now: &Timestamp) -> Result<()>;
    fn get_totp(&self, user_id: &str) -> Result<Option<TotpCredential>>;
    /// Every stored two-factor secret as (user id, stored value), for re-sealing after a key
    /// rotation.
    fn list_totp_secrets(&self) -> Result<Vec<(String, String)>>;
    /// Switches protection of the user's API tokens on or off. False if two-factor is not on.
    fn set_totp_token_policy(&self, user_id: &str, on: bool) -> Result<bool>;
    /// The facts needed to decide whether `token_id` (owned by `principal_id`) may be used.
    /// `None` if the owner has no confirmed two-factor, so nothing applies.
    fn token_gate_state(
        &self,
        token_id: &str,
        principal_id: &str,
    ) -> Result<Option<TokenGateState>>;
    /// Names a token (personal access tokens); replaces an earlier name.
    fn set_token_name(&self, token_id: &str, name: &str) -> Result<()>;
    /// The principal's API tokens (not login sessions) with their names, newest first.
    fn list_user_api_tokens(&self, principal_id: &str) -> Result<Vec<(Token, String)>>;
    /// Marks the token as unlocked until the given time.
    fn unlock_token(&self, token_id: &str, until: &Timestamp) -> Result<()>;
    /// Replaces the stored secret (used to seal one that was stored in the clear).
    fn update_totp_secret(&self, user_id: &str, secret: &str) -> Result<()>;
    /// Finishes enrolment: marks the credential confirmed with `step` as already used and stores
    /// the (hashed) recovery codes, replacing any earlier ones. False if nothing was pending.
    fn confirm_totp(
        &self,
        user_id: &str,
        step: i64,
        now: &Timestamp,
        recovery_hashes: &[String],
    ) -> Result<bool>;
    /// Records `step` as used if it is newer than the last one. Atomic: of two logins presenting
    /// the same code, only one gets true.
    fn use_totp_step(&self, user_id: &str, step: i64) -> Result<bool>;
    /// Spends a recovery code. Atomic, like `use_totp_step`.
    fn use_recovery_code(&self, user_id: &str, code_hash: &str, now: &Timestamp) -> Result<bool>;
    fn count_recovery_codes(&self, user_id: &str) -> Result<i64>;
    fn replace_recovery_codes(&self, user_id: &str, recovery_hashes: &[String]) -> Result<()>;
    /// Removes the credential and the recovery codes. True if there was a credential.
    fn disable_totp(&self, user_id: &str) -> Result<bool>;

    // Passkeys
    /// `AlreadyExists` if that credential id is registered already (by anyone).
    fn create_passkey(&self, passkey: &PasskeyRecord) -> Result<()>;
    fn list_user_passkeys(&self, user_id: &str) -> Result<Vec<PasskeyRecord>>;
    fn get_passkey_by_credential_id(&self, credential_id: &str) -> Result<Option<PasskeyRecord>>;
    /// Stores the credential after a sign-in (the signature counter moves) and notes the time.
    fn update_passkey_credential(
        &self,
        id: &str,
        passkey_json: &str,
        used_at: &Timestamp,
    ) -> Result<()>;
    /// Removes one of the user's passkeys. False if the user has no such passkey.
    fn delete_passkey(&self, user_id: &str, id: &str) -> Result<bool>;

    // Admin audit log
    /// Deletes entries older than `before`. Returns how many.
    fn purge_audit(&self, before: &Timestamp) -> Result<usize>;
    fn record_audit(&self, entry: &AuditEntry) -> Result<()>;
    /// Newest first. `before_id` pages backwards; `actor_name` filters.
    fn list_audit(
        &self,
        before_id: Option<i64>,
        actor_name: Option<&str>,
        limit: i32,
    ) -> Result<Vec<AuditEntry>>;

    // SSH key operations
    /// Deletes every SSH key of the user, account keys and deploy keys alike. Returns how many.
    fn delete_user_ssh_keys(&self, user_id: &str) -> Result<usize>;
    fn create_ssh_key(&self, key: &SshKey) -> Result<()>;
    fn get_ssh_key(&self, id: &str) -> Result<Option<SshKey>>;
    fn get_ssh_key_by_fingerprint(&self, fingerprint: &str) -> Result<Option<SshKey>>;
    fn list_user_ssh_keys(&self, user_id: &str) -> Result<Vec<SshKey>>;
    /// Deploy keys scoped to the repository.
    fn list_repo_ssh_keys(&self, repo_id: &str) -> Result<Vec<SshKey>>;
    fn delete_ssh_key(&self, id: &str) -> Result<bool>;
    fn update_ssh_key_last_used(&self, id: &str) -> Result<()>;
    /// Sets (or, with `None`, clears) a key's expiry. Returns `false` if the key does not exist.
    fn update_ssh_key_expiry(&self, id: &str, expires_at: Option<Timestamp>) -> Result<bool>;

    // Admin token check
    fn has_admin_token(&self) -> Result<bool>;
    /// Whether any account exists (a fresh server has none until the first-run setup).
    fn has_any_user(&self) -> Result<bool>;
    fn get_instance_setting(&self, key: &str) -> Result<Option<String>>;
    fn set_instance_setting(&self, key: &str, value: &str) -> Result<()>;

    fn close(&self) -> Result<()>;

    // Issues and pull requests
    /// Creates an issue or pull request and gives it the next number of its repository.
    fn create_issue(&self, new: &NewIssue) -> Result<Issue>;
    fn get_issue(&self, repo_id: &str, number: i64) -> Result<Option<Issue>>;
    fn list_issues(
        &self,
        repo_id: &str,
        filter: &IssueFilter,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Issue>>;
    /// Open and closed counts for `filter` (its `state` is ignored).
    fn count_issues(&self, repo_id: &str, filter: &IssueFilter) -> Result<IssueCounts>;
    fn update_issue_text(&self, issue_id: &str, title: &str, body: &str) -> Result<()>;
    /// Moves an issue from `change.from` to `change.to` and records the event, atomically.
    /// Returns false (changing nothing) when it is no longer in the `from` state.
    fn change_issue_state(&self, issue_id: &str, change: &StateChange) -> Result<bool>;
    fn add_issue_comment(
        &self,
        issue_id: &str,
        author_id: &str,
        body: &str,
    ) -> Result<IssueComment>;
    fn list_issue_comments(&self, issue_id: &str) -> Result<Vec<IssueComment>>;
    /// A comment with the id of the repository it belongs to.
    fn get_issue_comment(&self, id: &str) -> Result<Option<(IssueComment, String)>>;
    fn update_issue_comment(&self, id: &str, body: &str) -> Result<()>;
    fn delete_issue_comment(&self, id: &str) -> Result<bool>;
    /// Issues, pull requests and comments written by a user since `since` (for spam control).
    fn count_tracker_posts_since(&self, author_id: &str, since: Timestamp) -> Result<i64>;
    fn find_open_pull(
        &self,
        repo_id: &str,
        base: &str,
        head: &str,
        head_repo_id: Option<&str>,
    ) -> Result<Option<Issue>>;

    // Labels and assignees
    fn list_labels(&self, repo_id: &str) -> Result<Vec<Label>>;
    fn get_label_by_name(&self, repo_id: &str, name: &str) -> Result<Option<Label>>;
    /// `Err(AlreadyExists)` when the repository already has a label of that name.
    fn create_label(&self, label: &Label) -> Result<()>;
    fn update_label(&self, label: &Label) -> Result<()>;
    fn delete_label(&self, repo_id: &str, id: &str) -> Result<bool>;
    /// "author" (the default) or "writers": see migration 18.
    fn get_label_policy(&self, repo_id: &str) -> Result<String>;
    fn set_label_policy(&self, repo_id: &str, policy: &str) -> Result<()>;
    /// Replaces the labels of an issue (ids of labels of the same repository).
    fn set_issue_labels(&self, issue_id: &str, label_ids: &[String]) -> Result<()>;
    /// Replaces the assignees of an issue (user ids).
    fn set_issue_assignees(&self, issue_id: &str, user_ids: &[String]) -> Result<()>;

    // Forks
    fn set_fork_parent(&self, repo_id: &str, parent_id: &str) -> Result<()>;
    /// The repository this one was forked from (`None` for an original, or if that was deleted).
    fn get_fork_parent(&self, repo_id: &str) -> Result<Option<String>>;
    /// Ids of the repositories forked from `parent_id`, newest first (at most 500).
    fn list_fork_ids(&self, parent_id: &str) -> Result<Vec<String>>;

    // Notifications
    /// Records the notifications (one per person and thread, newest event wins). Returns the
    /// ids of the people for whom it just became unread (they had none, or had read it).
    fn notify(&self, items: &[NewNotification]) -> Result<Vec<String>>;
    fn list_notifications(
        &self,
        user_id: &str,
        unread_only: bool,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<NotificationView>>;
    fn count_unread_notifications(&self, user_id: &str) -> Result<i64>;
    fn mark_notification_read(&self, user_id: &str, id: &str) -> Result<bool>;
    fn mark_thread_notification_read(&self, user_id: &str, issue_id: &str) -> Result<()>;
    fn mark_all_notifications_read(&self, user_id: &str) -> Result<usize>;
    /// Ids of the people who wrote the thread or commented on it.
    fn thread_participants(&self, issue_id: &str) -> Result<Vec<String>>;
    fn get_notify_email(&self, user_id: &str) -> Result<bool>;
    fn set_notify_email(&self, user_id: &str, on: bool) -> Result<()>;

    // Reviews
    /// Saves a review and its line comments together.
    fn add_review(&self, review: &NewReview) -> Result<Review>;
    /// Every review of a pull request, oldest first, with its line comments.
    fn list_reviews(&self, issue_id: &str) -> Result<Vec<Review>>;

    // Webhooks
    fn list_webhooks(&self, repo_id: &str) -> Result<Vec<Webhook>>;
    /// The active webhooks of a repository that want `event`.
    fn webhooks_for_event(&self, repo_id: &str, event: &str) -> Result<Vec<Webhook>>;
    fn get_webhook(&self, repo_id: &str, id: &str) -> Result<Option<Webhook>>;
    /// `LimitExceeded` past the per-repository cap.
    fn create_webhook(&self, hook: &Webhook, max_per_repo: usize) -> Result<()>;
    fn update_webhook(&self, hook: &Webhook) -> Result<bool>;
    fn delete_webhook(&self, repo_id: &str, id: &str) -> Result<bool>;
    /// Keeps the newest 50 deliveries per webhook.
    fn record_delivery(&self, delivery: &WebhookDelivery) -> Result<()>;
    fn list_deliveries(&self, hook_id: &str, limit: usize) -> Result<Vec<WebhookDelivery>>;
    /// Every stored webhook secret as (webhook id, stored value), for re-sealing after a key
    /// rotation. Webhooks without a secret are left out.
    fn list_webhook_secrets(&self) -> Result<Vec<(String, String)>>;
    fn update_webhook_secret(&self, id: &str, secret: &str) -> Result<()>;

    // Moderation
    /// Files a report. A second open report by the same person about the same thing is not added
    /// again (the existing one is returned); `LimitExceeded` past `max_open` open reports by them.
    fn create_report(&self, report: &Report, max_open: usize) -> Result<Report>;
    /// Reports with this status, newest first.
    fn list_reports(&self, status: &str, limit: usize) -> Result<Vec<Report>>;
    fn get_report(&self, id: &str) -> Result<Option<Report>>;
    fn count_open_reports(&self) -> Result<i64>;
    /// Closes a report as `actioned` or `dismissed`. False if it is not open.
    fn resolve_report(
        &self,
        id: &str,
        status: &str,
        note: &str,
        resolved_by: &str,
        at: &Timestamp,
    ) -> Result<bool>;
    /// Switches a repository off (or updates the reason).
    fn set_takedown(
        &self,
        repo_id: &str,
        reason: &str,
        taken_by: Option<&str>,
        at: &Timestamp,
    ) -> Result<()>;
    /// Switches it back on. False if it was not taken down.
    fn clear_takedown(&self, repo_id: &str) -> Result<bool>;
    fn get_takedown(&self, repo_id: &str) -> Result<Option<Takedown>>;
    fn list_takedowns(&self) -> Result<Vec<Takedown>>;
    /// The protection rules of a repository, oldest first.
    fn list_branch_protections(&self, repo_id: &str) -> Result<Vec<BranchProtection>>;
    /// Adds a rule, or replaces the one with the same pattern (the id of the stored one is kept).
    /// `LimitExceeded` past `max` rules.
    fn save_branch_protection(
        &self,
        rule: &BranchProtection,
        max: usize,
    ) -> Result<BranchProtection>;
    /// False if the repository has no such rule.
    fn delete_branch_protection(&self, repo_id: &str, id: &str) -> Result<bool>;
    fn set_suspension(&self, user_id: &str, reason: &str, at: &Timestamp) -> Result<()>;
    fn clear_suspension(&self, user_id: &str) -> Result<()>;
    fn get_suspension_reason(&self, user_id: &str) -> Result<Option<String>>;
}

/// Labels every new repository starts with (name, colour, description). Migration 17 holds the same list.
pub const DEFAULT_LABELS: &[(&str, &str, &str)] = &[
    ("bug", "#d73a4a", "Something is not working"),
    ("enhancement", "#1f9fb5", "A new feature or an improvement"),
    (
        "documentation",
        "#0075ca",
        "Improvements or additions to the documentation",
    ),
    ("question", "#b04fc6", "Further information is requested"),
    ("good first issue", "#7057ff", "Good for newcomers"),
    ("help wanted", "#008672", "Extra attention is needed"),
    ("duplicate", "#8b949e", "This already exists"),
    ("wontfix", "#6e7681", "This will not be worked on"),
];
