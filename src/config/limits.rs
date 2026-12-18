//! Tunable limits, in one place.
//!
//! Resolution order, lowest to highest: built-in defaults, the `[limits]` table of `server.toml`,
//! then environment variables (`GIRUST_*`). Values are validated when the server starts; an
//! invalid value stops it with a message naming the setting, instead of being silently ignored.

use anyhow::{Context, bail};
use serde::Deserialize;

/// Every tunable limit. `0` means "unlimited" only where the field documentation says so.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Largest git push/fetch request body, after gzip decoding. 0 = unlimited. (`GIRUST_MAX_PUSH_BYTES`)
    pub max_push_bytes: u64,
    /// Wall-clock limit for one git push/fetch, in seconds. (`GIRUST_GIT_TIMEOUT_SECS`)
    pub git_timeout_secs: u64,
    /// Largest single Git LFS object. 0 = unlimited. (`GIRUST_MAX_LFS_OBJECT_BYTES`)
    pub lfs_max_object_bytes: u64,
    /// Lifetime of a login token, in days. (`GIRUST_SESSION_DAYS`)
    pub session_days: i64,
    /// Login attempts allowed per minute from one client address. (`GIRUST_LOGIN_ATTEMPTS_PER_MINUTE`)
    pub login_attempts_per_minute: usize,
    /// Failed logins allowed per window from one client address. (`GIRUST_LOGIN_FAILURES_PER_WINDOW`)
    pub login_failures_per_window: usize,
    /// Length of that window, in minutes. (`GIRUST_LOGIN_FAILURE_WINDOW_MINUTES`)
    pub login_failure_window_minutes: u64,
    /// Consecutive failed logins that lock one account. (`GIRUST_ACCOUNT_LOCKOUT_FAILURES`)
    pub account_lockout_failures: i64,
    /// How long a locked account refuses logins, in minutes. (`GIRUST_ACCOUNT_LOCKOUT_MINUTES`)
    pub account_lockout_minutes: i64,
    /// SSH connections accepted per minute from one client address. (`GIRUST_SSH_CONNECTIONS_PER_MINUTE`)
    pub ssh_connections_per_minute: usize,
    /// SSH connections one client address may hold open at once. (`GIRUST_SSH_MAX_CONNECTIONS_PER_CLIENT`)
    pub ssh_max_connections_per_client: usize,
    /// Rejected SSH authentications per window (see `login_failure_window_minutes`) from one client
    /// address before further attempts are refused without a lookup. (`GIRUST_SSH_AUTH_FAILURES_PER_WINDOW`)
    pub ssh_auth_failures_per_window: usize,
    /// A connection that has not authenticated within this many seconds is closed.
    /// (`GIRUST_SSH_AUTH_TIMEOUT_SECS`)
    pub ssh_auth_timeout_secs: u64,
    /// How long an API token stays unlocked after its two-factor code was accepted, for users who
    /// switched on two-factor protection of tokens, in minutes. (`GIRUST_TOKEN_UNLOCK_MINUTES`)
    pub token_unlock_minutes: i64,
    /// Admin audit log entries older than this many days are deleted by the hourly maintenance.
    /// 0 keeps them forever. (`GIRUST_AUDIT_RETENTION_DAYS`)
    pub audit_retention_days: i64,
    /// Accounts one client address may create per hour when sign-up is open.
    /// (`GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT`)
    pub signups_per_hour_per_client: usize,
    /// Accounts the whole server accepts per day through sign-up; 0 = no cap.
    /// (`GIRUST_SIGNUPS_PER_DAY`)
    pub signups_per_day: usize,
    /// 1 lets webhooks call addresses on private networks (loopback, LAN, link-local); 0 refuses
    /// them, which keeps a repository admin from making this server probe its own network.
    /// (`GIRUST_WEBHOOKS_ALLOW_PRIVATE`)
    pub webhooks_allow_private: usize,
    /// Longest wait for a request header, and for a TLS handshake, in seconds. A client that is
    /// slower is disconnected (slow-loris protection; request bodies are not timed).
    /// (`GIRUST_HEADER_READ_TIMEOUT_SECS`)
    pub header_read_timeout_secs: u64,
    /// Most connections the web listener keeps open at once; beyond it new ones wait.
    /// (`GIRUST_MAX_CONNECTIONS`)
    pub max_connections: usize,
    /// Requests per minute from one client address without credentials (a visitor, a scraper)
    /// to `/api` and `/git`. LFS object transfers are not counted here. (`GIRUST_ANONYMOUS_REQUESTS_PER_MINUTE`)
    pub anonymous_requests_per_minute: usize,
    /// Requests per minute from one client address in total, with or without credentials.
    /// (`GIRUST_REQUESTS_PER_MINUTE`)
    pub requests_per_minute: usize,
    /// Git fetches and pushes running at once; more wait a few seconds, then get 503.
    /// 0 = twice the number of CPU cores, at least 4. (`GIRUST_MAX_CONCURRENT_GIT`)
    pub max_concurrent_git: usize,
    /// Archive downloads (ZIP / tar.gz) at once. (`GIRUST_MAX_CONCURRENT_ARCHIVES`)
    pub max_concurrent_archives: usize,
    /// Expensive history and diff computations at once. 0 = the number of CPU cores, at least 2.
    /// (`GIRUST_MAX_CONCURRENT_HEAVY`)
    pub max_concurrent_heavy: usize,
    /// Pushes, uploads and new repositories are refused while less than this many MiB are free on
    /// the data directory's disk, so a full disk cannot corrupt the database. 0 = no check.
    /// (`GIRUST_MIN_FREE_DISK_MB`)
    pub min_free_disk_mb: u64,
    /// Longest an ordinary API call may take, request body included, in seconds. Git, uploads,
    /// LFS and archives are exempt. (`GIRUST_API_CALL_TIMEOUT_SECS`)
    pub api_call_timeout_secs: u64,
    /// Number of database connections. Unset = one per core, between 2 and 8. (`GIRUST_DB_POOL_SIZE`)
    pub db_pool_size: Option<usize>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_push_bytes: 1024 * 1024 * 1024,
            git_timeout_secs: 3600,
            lfs_max_object_bytes: 4 * 1024 * 1024 * 1024,
            session_days: 30,
            login_attempts_per_minute: 30,
            login_failures_per_window: 20,
            login_failure_window_minutes: 15,
            account_lockout_failures: 10,
            account_lockout_minutes: 15,
            ssh_connections_per_minute: 120,
            ssh_max_connections_per_client: 32,
            ssh_auth_failures_per_window: 60,
            ssh_auth_timeout_secs: 60,
            token_unlock_minutes: 720,
            audit_retention_days: 0,
            signups_per_hour_per_client: 5,
            signups_per_day: 500,
            webhooks_allow_private: 0,
            header_read_timeout_secs: 30,
            max_connections: 10_000,
            anonymous_requests_per_minute: 600,
            requests_per_minute: 3000,
            max_concurrent_git: 0,
            max_concurrent_archives: 4,
            max_concurrent_heavy: 0,
            min_free_disk_mb: 512,
            api_call_timeout_secs: 120,
            db_pool_size: None,
        }
    }
}

/// Parses one environment value, naming the variable in the error.
fn parse_var<T: std::str::FromStr>(name: &str, value: &str) -> anyhow::Result<T> {
    value
        .trim()
        .parse::<T>()
        .map_err(|_| anyhow::anyhow!("{name} must be a whole number (got {value:?})"))
}

impl Limits {
    /// Applies `GIRUST_*` overrides read through `get` (injectable so tests need no real environment).
    pub fn apply_env_from(&mut self, get: impl Fn(&str) -> Option<String>) -> anyhow::Result<()> {
        macro_rules! set {
            ($var:literal, $field:expr) => {
                if let Some(v) = get($var) {
                    $field = parse_var($var, &v)?;
                }
            };
        }
        set!("GIRUST_MAX_PUSH_BYTES", self.max_push_bytes);
        set!("GIRUST_GIT_TIMEOUT_SECS", self.git_timeout_secs);
        set!("GIRUST_MAX_LFS_OBJECT_BYTES", self.lfs_max_object_bytes);
        set!("GIRUST_SESSION_DAYS", self.session_days);
        set!(
            "GIRUST_LOGIN_ATTEMPTS_PER_MINUTE",
            self.login_attempts_per_minute
        );
        set!(
            "GIRUST_LOGIN_FAILURES_PER_WINDOW",
            self.login_failures_per_window
        );
        set!(
            "GIRUST_LOGIN_FAILURE_WINDOW_MINUTES",
            self.login_failure_window_minutes
        );
        set!(
            "GIRUST_ACCOUNT_LOCKOUT_FAILURES",
            self.account_lockout_failures
        );
        set!(
            "GIRUST_ACCOUNT_LOCKOUT_MINUTES",
            self.account_lockout_minutes
        );
        set!(
            "GIRUST_SSH_CONNECTIONS_PER_MINUTE",
            self.ssh_connections_per_minute
        );
        set!(
            "GIRUST_SSH_MAX_CONNECTIONS_PER_CLIENT",
            self.ssh_max_connections_per_client
        );
        set!(
            "GIRUST_SSH_AUTH_FAILURES_PER_WINDOW",
            self.ssh_auth_failures_per_window
        );
        set!("GIRUST_SSH_AUTH_TIMEOUT_SECS", self.ssh_auth_timeout_secs);
        set!("GIRUST_TOKEN_UNLOCK_MINUTES", self.token_unlock_minutes);
        set!("GIRUST_AUDIT_RETENTION_DAYS", self.audit_retention_days);
        set!(
            "GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT",
            self.signups_per_hour_per_client
        );
        set!("GIRUST_SIGNUPS_PER_DAY", self.signups_per_day);
        set!("GIRUST_WEBHOOKS_ALLOW_PRIVATE", self.webhooks_allow_private);
        set!(
            "GIRUST_HEADER_READ_TIMEOUT_SECS",
            self.header_read_timeout_secs
        );
        set!("GIRUST_MAX_CONNECTIONS", self.max_connections);
        set!(
            "GIRUST_ANONYMOUS_REQUESTS_PER_MINUTE",
            self.anonymous_requests_per_minute
        );
        set!("GIRUST_REQUESTS_PER_MINUTE", self.requests_per_minute);
        set!("GIRUST_MAX_CONCURRENT_GIT", self.max_concurrent_git);
        set!(
            "GIRUST_MAX_CONCURRENT_ARCHIVES",
            self.max_concurrent_archives
        );
        set!("GIRUST_MAX_CONCURRENT_HEAVY", self.max_concurrent_heavy);
        set!("GIRUST_MIN_FREE_DISK_MB", self.min_free_disk_mb);
        set!("GIRUST_API_CALL_TIMEOUT_SECS", self.api_call_timeout_secs);
        if let Some(v) = get("GIRUST_DB_POOL_SIZE") {
            self.db_pool_size = Some(parse_var("GIRUST_DB_POOL_SIZE", &v)?);
        }
        Ok(())
    }

    /// Applies overrides from the process environment.
    pub fn apply_env(&mut self) -> anyhow::Result<()> {
        self.apply_env_from(|name| std::env::var(name).ok())
    }

    /// Rejects values that would break or silently disable a safeguard.
    pub fn validate(&self) -> anyhow::Result<()> {
        fn within<T: PartialOrd + std::fmt::Display>(
            name: &str,
            value: T,
            min: T,
            max: T,
        ) -> anyhow::Result<()> {
            if value < min || value > max {
                bail!("limits.{name} must be between {min} and {max} (got {value})");
            }
            Ok(())
        }
        within("git_timeout_secs", self.git_timeout_secs, 1, 7 * 24 * 3600)?;
        within("session_days", self.session_days, 1, 3650)?;
        within(
            "login_attempts_per_minute",
            self.login_attempts_per_minute,
            1,
            100_000,
        )?;
        within(
            "login_failures_per_window",
            self.login_failures_per_window,
            1,
            100_000,
        )?;
        within(
            "login_failure_window_minutes",
            self.login_failure_window_minutes,
            1,
            24 * 60,
        )?;
        within(
            "account_lockout_failures",
            self.account_lockout_failures,
            1,
            1000,
        )?;
        within(
            "account_lockout_minutes",
            self.account_lockout_minutes,
            1,
            7 * 24 * 60,
        )?;
        within("audit_retention_days", self.audit_retention_days, 0, 36_500)?;
        within(
            "signups_per_hour_per_client",
            self.signups_per_hour_per_client,
            1,
            10_000,
        )?;
        within("signups_per_day", self.signups_per_day, 0, 1_000_000)?;
        within("webhooks_allow_private", self.webhooks_allow_private, 0, 1)?;
        within(
            "header_read_timeout_secs",
            self.header_read_timeout_secs,
            1,
            600,
        )?;
        within("max_connections", self.max_connections, 1, 1_000_000)?;
        within(
            "anonymous_requests_per_minute",
            self.anonymous_requests_per_minute,
            1,
            10_000_000,
        )?;
        within(
            "requests_per_minute",
            self.requests_per_minute,
            1,
            10_000_000,
        )?;
        within("max_concurrent_git", self.max_concurrent_git, 0, 10_000)?;
        within(
            "max_concurrent_archives",
            self.max_concurrent_archives,
            1,
            10_000,
        )?;
        within("max_concurrent_heavy", self.max_concurrent_heavy, 0, 10_000)?;
        within("min_free_disk_mb", self.min_free_disk_mb, 0, 100_000_000)?;
        within("api_call_timeout_secs", self.api_call_timeout_secs, 1, 3600)?;
        within(
            "ssh_connections_per_minute",
            self.ssh_connections_per_minute,
            1,
            1_000_000,
        )?;
        within(
            "ssh_max_connections_per_client",
            self.ssh_max_connections_per_client,
            1,
            100_000,
        )?;
        within(
            "ssh_auth_failures_per_window",
            self.ssh_auth_failures_per_window,
            1,
            1_000_000,
        )?;
        within("ssh_auth_timeout_secs", self.ssh_auth_timeout_secs, 1, 3600)?;
        within(
            "token_unlock_minutes",
            self.token_unlock_minutes,
            1,
            7 * 24 * 60,
        )?;
        if let Some(n) = self.db_pool_size {
            within("db_pool_size", n, 1, 64)?;
        }
        Ok(())
    }

    /// Environment first, then validation: the one call the server makes at start-up.
    pub fn resolve(mut self) -> anyhow::Result<Self> {
        self.apply_env()
            .context("invalid limit in the environment")?;
        self.validate().context("invalid limits configuration")?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn defaults_are_valid_and_match_the_documented_numbers() {
        let l = Limits::default();
        l.validate().unwrap();
        assert_eq!(l.max_push_bytes, 1 << 30);
        assert_eq!(l.lfs_max_object_bytes, 4 << 30);
        assert_eq!(
            (l.login_attempts_per_minute, l.login_failures_per_window),
            (30, 20)
        );
        assert_eq!(
            (l.account_lockout_failures, l.account_lockout_minutes),
            (10, 15)
        );
        assert_eq!(l.session_days, 30);
        assert_eq!(l.db_pool_size, None);
        assert_eq!(l.token_unlock_minutes, 720);
        assert_eq!(l.audit_retention_days, 0);
    }

    #[test]
    fn the_example_config_parses_and_documents_exactly_the_defaults() {
        let example = include_str!("../../server.toml.example");
        let parsed: crate::config::ServerConfig = toml::from_str(example).expect("example parses");
        assert_eq!(
            parsed.limits,
            Limits::default(),
            "server.toml.example must list every default, unchanged"
        );
        parsed.limits.validate().unwrap();
        // every GIRUST_* variable the code reads is documented in the example
        for var in [
            "GIRUST_MAX_PUSH_BYTES",
            "GIRUST_GIT_TIMEOUT_SECS",
            "GIRUST_MAX_LFS_OBJECT_BYTES",
            "GIRUST_SESSION_DAYS",
            "GIRUST_LOGIN_ATTEMPTS_PER_MINUTE",
            "GIRUST_LOGIN_FAILURES_PER_WINDOW",
            "GIRUST_LOGIN_FAILURE_WINDOW_MINUTES",
            "GIRUST_ACCOUNT_LOCKOUT_FAILURES",
            "GIRUST_ACCOUNT_LOCKOUT_MINUTES",
            "GIRUST_SSH_CONNECTIONS_PER_MINUTE",
            "GIRUST_SSH_MAX_CONNECTIONS_PER_CLIENT",
            "GIRUST_SSH_AUTH_FAILURES_PER_WINDOW",
            "GIRUST_SSH_AUTH_TIMEOUT_SECS",
            "GIRUST_TOKEN_UNLOCK_MINUTES",
            "GIRUST_AUDIT_RETENTION_DAYS",
            "GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT",
            "GIRUST_SIGNUPS_PER_DAY",
            "GIRUST_WEBHOOKS_ALLOW_PRIVATE",
            "GIRUST_HEADER_READ_TIMEOUT_SECS",
            "GIRUST_MAX_CONNECTIONS",
            "GIRUST_ANONYMOUS_REQUESTS_PER_MINUTE",
            "GIRUST_REQUESTS_PER_MINUTE",
            "GIRUST_MAX_CONCURRENT_GIT",
            "GIRUST_MAX_CONCURRENT_ARCHIVES",
            "GIRUST_MAX_CONCURRENT_HEAVY",
            "GIRUST_MIN_FREE_DISK_MB",
            "GIRUST_API_CALL_TIMEOUT_SECS",
            "GIRUST_DB_POOL_SIZE",
        ] {
            assert!(
                example.contains(var),
                "{var} is missing from server.toml.example"
            );
        }
    }

    #[test]
    fn a_partial_toml_table_overrides_only_what_it_names() {
        let l: Limits =
            toml::from_str("session_days = 7\nlogin_failures_per_window = 5\n").unwrap();
        assert_eq!(l.session_days, 7);
        assert_eq!(l.login_failures_per_window, 5);
        assert_eq!(
            l.account_lockout_failures, 10,
            "unnamed settings keep their defaults"
        );
        l.validate().unwrap();
    }

    #[test]
    fn a_misspelt_setting_is_an_error_not_silently_ignored() {
        let err = toml::from_str::<Limits>("session_dayz = 7")
            .unwrap_err()
            .to_string();
        assert!(err.contains("session_dayz"), "{err}");
    }

    #[test]
    fn environment_overrides_the_file_value() {
        let mut l: Limits = toml::from_str("session_days = 7\nmax_push_bytes = 100").unwrap();
        l.apply_env_from(env(&[
            ("GIRUST_SESSION_DAYS", "2"),
            ("GIRUST_DB_POOL_SIZE", "3"),
        ]))
        .unwrap();
        assert_eq!(l.session_days, 2, "environment wins over the file");
        assert_eq!(
            l.max_push_bytes, 100,
            "untouched settings keep the file value"
        );
        assert_eq!(l.db_pool_size, Some(3));
    }

    #[test]
    fn every_documented_variable_is_wired_to_its_field() {
        let mut l = Limits::default();
        l.apply_env_from(env(&[
            ("GIRUST_MAX_PUSH_BYTES", "1"),
            ("GIRUST_GIT_TIMEOUT_SECS", "2"),
            ("GIRUST_MAX_LFS_OBJECT_BYTES", "3"),
            ("GIRUST_SESSION_DAYS", "4"),
            ("GIRUST_LOGIN_ATTEMPTS_PER_MINUTE", "5"),
            ("GIRUST_LOGIN_FAILURES_PER_WINDOW", "6"),
            ("GIRUST_LOGIN_FAILURE_WINDOW_MINUTES", "7"),
            ("GIRUST_ACCOUNT_LOCKOUT_FAILURES", "8"),
            ("GIRUST_ACCOUNT_LOCKOUT_MINUTES", "9"),
            ("GIRUST_SSH_CONNECTIONS_PER_MINUTE", "11"),
            ("GIRUST_SSH_MAX_CONNECTIONS_PER_CLIENT", "12"),
            ("GIRUST_SSH_AUTH_FAILURES_PER_WINDOW", "13"),
            ("GIRUST_SSH_AUTH_TIMEOUT_SECS", "14"),
            ("GIRUST_TOKEN_UNLOCK_MINUTES", "15"),
            ("GIRUST_AUDIT_RETENTION_DAYS", "16"),
            ("GIRUST_SIGNUPS_PER_HOUR_PER_CLIENT", "17"),
            ("GIRUST_SIGNUPS_PER_DAY", "18"),
            ("GIRUST_WEBHOOKS_ALLOW_PRIVATE", "1"),
            ("GIRUST_HEADER_READ_TIMEOUT_SECS", "19"),
            ("GIRUST_MAX_CONNECTIONS", "20"),
            ("GIRUST_ANONYMOUS_REQUESTS_PER_MINUTE", "21"),
            ("GIRUST_REQUESTS_PER_MINUTE", "22"),
            ("GIRUST_MAX_CONCURRENT_GIT", "23"),
            ("GIRUST_MAX_CONCURRENT_ARCHIVES", "24"),
            ("GIRUST_MAX_CONCURRENT_HEAVY", "25"),
            ("GIRUST_MIN_FREE_DISK_MB", "26"),
            ("GIRUST_API_CALL_TIMEOUT_SECS", "27"),
            ("GIRUST_DB_POOL_SIZE", "10"),
        ]))
        .unwrap();
        assert_eq!(
            l,
            Limits {
                max_push_bytes: 1,
                git_timeout_secs: 2,
                lfs_max_object_bytes: 3,
                session_days: 4,
                login_attempts_per_minute: 5,
                login_failures_per_window: 6,
                login_failure_window_minutes: 7,
                account_lockout_failures: 8,
                account_lockout_minutes: 9,
                ssh_connections_per_minute: 11,
                ssh_max_connections_per_client: 12,
                ssh_auth_failures_per_window: 13,
                ssh_auth_timeout_secs: 14,
                token_unlock_minutes: 15,
                audit_retention_days: 16,
                signups_per_hour_per_client: 17,
                signups_per_day: 18,
                webhooks_allow_private: 1,
                header_read_timeout_secs: 19,
                max_connections: 20,
                anonymous_requests_per_minute: 21,
                requests_per_minute: 22,
                max_concurrent_git: 23,
                max_concurrent_archives: 24,
                max_concurrent_heavy: 25,
                min_free_disk_mb: 26,
                api_call_timeout_secs: 27,
                db_pool_size: Some(10),
            }
        );
    }

    #[test]
    fn a_garbage_environment_value_names_the_variable() {
        let mut l = Limits::default();
        let err = l
            .apply_env_from(env(&[("GIRUST_SESSION_DAYS", "a month")]))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("GIRUST_SESSION_DAYS") && err.contains("a month"),
            "{err}"
        );
        // negative numbers do not parse into the unsigned fields either
        let err = Limits::default()
            .apply_env_from(env(&[("GIRUST_LOGIN_ATTEMPTS_PER_MINUTE", "-1")]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("GIRUST_LOGIN_ATTEMPTS_PER_MINUTE"), "{err}");
    }

    #[test]
    fn validation_rejects_values_that_would_disable_a_safeguard() {
        let bad = |f: fn(&mut Limits)| {
            let mut l = Limits::default();
            f(&mut l);
            l.validate().unwrap_err().to_string()
        };
        assert!(bad(|l| l.login_attempts_per_minute = 0).contains("login_attempts_per_minute"));
        assert!(bad(|l| l.login_failures_per_window = 0).contains("login_failures_per_window"));
        assert!(bad(|l| l.account_lockout_failures = 0).contains("account_lockout_failures"));
        assert!(bad(|l| l.account_lockout_minutes = 0).contains("account_lockout_minutes"));
        assert!(bad(|l| l.session_days = 0).contains("session_days"));
        assert!(bad(|l| l.session_days = -5).contains("session_days"));
        assert!(bad(|l| l.session_days = 100_000).contains("session_days"));
        assert!(bad(|l| l.git_timeout_secs = 0).contains("git_timeout_secs"));
        assert!(bad(|l| l.ssh_connections_per_minute = 0).contains("ssh_connections_per_minute"));
        assert!(
            bad(|l| l.ssh_max_connections_per_client = 0)
                .contains("ssh_max_connections_per_client")
        );
        assert!(
            bad(|l| l.ssh_auth_failures_per_window = 0).contains("ssh_auth_failures_per_window")
        );
        assert!(bad(|l| l.ssh_auth_timeout_secs = 0).contains("ssh_auth_timeout_secs"));
        assert!(bad(|l| l.token_unlock_minutes = 0).contains("token_unlock_minutes"));
        assert!(bad(|l| l.audit_retention_days = -1).contains("audit_retention_days"));
        assert!(bad(|l| l.audit_retention_days = 36_501).contains("audit_retention_days"));
        assert!(bad(|l| l.token_unlock_minutes = 7 * 24 * 60 + 1).contains("token_unlock_minutes"));
        assert!(bad(|l| l.db_pool_size = Some(0)).contains("db_pool_size"));
        assert!(bad(|l| l.db_pool_size = Some(1000)).contains("db_pool_size"));
    }

    #[test]
    fn zero_means_unlimited_only_for_the_size_limits() {
        let l = Limits {
            max_push_bytes: 0,
            lfs_max_object_bytes: 0,
            ..Limits::default()
        };
        l.validate().unwrap();
    }
}
