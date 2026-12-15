use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8080
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}

/// Configuration for the server, loadable from TOML file.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Public base URL for external access (e.g., "https://git.example.com").
    /// Used for generating LFS action URLs. If not set, URLs are derived from request headers.
    #[serde(default)]
    pub public_base_url: Option<String>,
    /// Port for the SSH git server. SSH is disabled when this is not set.
    #[serde(default)]
    pub ssh_port: Option<u16>,
    /// Address the SSH server binds to (defaults to `host`).
    #[serde(default)]
    pub ssh_host: Option<String>,
    /// Reverse proxies (IP addresses or CIDR ranges) whose `X-Forwarded-For` header is trusted
    /// for per-client rate limiting. Leave empty unless the server runs behind a proxy.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Directory that receives every outgoing email as a file. Without it, features that need
    /// email (verification, password reset) answer 503. There is no SMTP delivery yet.
    #[serde(default)]
    pub mail_outbox_dir: Option<PathBuf>,
    /// Serve the web app from this directory instead of the copy embedded in the binary.
    #[serde(default)]
    pub web_dir: Option<PathBuf>,
    /// Relying-party id for passkeys when it should be a parent domain of `public_base_url`
    /// (default: the host of `public_base_url`).
    #[serde(default)]
    pub webauthn_rp_id: Option<String>,
    /// Send email through an SMTP server (`[smtp]` table). Mutually exclusive with
    /// `mail_outbox_dir`.
    #[serde(default)]
    pub smtp: Option<super::SmtpConfig>,
    /// Who may create an account: `"closed"` (administrators only, the default) or `"open"`
    /// (anyone, with a username, email and password). Overridden by `GIRUST_SIGNUP`.
    #[serde(default)]
    pub signup: super::SignupMode,
    /// What to do about email addresses: `"off"` (default), `"optional"` (send a confirmation link,
    /// nudge) or `"required"` (new accounts cannot sign in until confirmed; administrators are
    /// exempt). Anything but `"off"` needs `[smtp]` or `mail_outbox_dir`. Overridden by
    /// `GIRUST_EMAIL_VERIFICATION`.
    #[serde(default)]
    pub email_verification: super::EmailVerification,
    /// Serve HTTPS from this process (`[tls]` table). Without it the server speaks plain HTTP,
    /// meant to sit behind a reverse proxy that does TLS.
    #[serde(default)]
    pub tls: Option<super::TlsConfig>,
    /// Ask search engines not to index anything (`X-Robots-Tag` and `/robots.txt`).
    #[serde(default)]
    pub noindex: bool,
    /// Tunable limits (`[limits]` table). See [`super::Limits`].
    #[serde(default)]
    pub limits: super::Limits,
}

/// CLI overrides that can be applied on top of a config file.
#[derive(Debug, Default)]
pub struct ServerConfigOverrides {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub data_dir: Option<PathBuf>,
    pub public_base_url: Option<String>,
    pub ssh_port: Option<u16>,
    pub ssh_host: Option<String>,
    pub trusted_proxies: Vec<String>,
    pub mail_outbox_dir: Option<PathBuf>,
    pub web_dir: Option<PathBuf>,
    pub signup: Option<super::SignupMode>,
    pub email_verification: Option<super::EmailVerification>,
    pub noindex: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub http_redirect_port: Option<u16>,
}

impl ServerConfig {
    /// Combines `[tls]` from the file with the flags, reads the reload interval from the
    /// environment and checks that the pieces fit together.
    fn apply_tls(
        &mut self,
        cert: Option<PathBuf>,
        key: Option<PathBuf>,
        redirect: Option<u16>,
    ) -> anyhow::Result<()> {
        if cert.is_some() != key.is_some() && self.tls.is_none() {
            anyhow::bail!(
                "--tls-cert and --tls-key go together (give both, or set [tls] in the file)"
            );
        }
        if let (Some(cert_file), Some(key_file)) = (cert, key) {
            let t = self.tls.take();
            self.tls = Some(super::TlsConfig {
                cert_file,
                key_file,
                http_redirect_port: t.as_ref().and_then(|t| t.http_redirect_port),
                reload_check_secs: t.map_or(300, |t| t.reload_check_secs),
            });
        }
        let Some(tls) = self.tls.as_mut() else {
            if redirect.is_some() {
                anyhow::bail!("--http-redirect-port needs TLS (--tls-cert and --tls-key)");
            }
            return Ok(());
        };
        if redirect.is_some() {
            tls.http_redirect_port = redirect;
        }
        if let Ok(v) = std::env::var(super::tls::RELOAD_ENV) {
            tls.reload_check_secs = v.trim().parse().map_err(|_| {
                anyhow::anyhow!(
                    "{} must be a whole number of seconds (got {v:?})",
                    super::tls::RELOAD_ENV
                )
            })?;
        }
        if tls.reload_check_secs == 0 || tls.reload_check_secs > 86_400 {
            anyhow::bail!("tls.reload_check_secs must be between 1 and 86400");
        }
        let https = self
            .public_base_url
            .as_deref()
            .is_some_and(|u| u.starts_with("https://"));
        if !https {
            anyhow::bail!(
                "TLS is on, so public_base_url must be the https address people use (for example \"https://git.example.org\"): it decides cookies, links in emails and HSTS"
            );
        }
        if tls.http_redirect_port == Some(self.port) {
            anyhow::bail!(
                "http_redirect_port must differ from the main port {}",
                self.port
            );
        }
        Ok(())
    }

    /// Default config file search paths.
    const SEARCH_PATHS: &'static [&'static str] = &["./server.toml", "/etc/girust/server.toml"];

    pub fn socket_addr(&self) -> Result<SocketAddr, std::net::AddrParseError> {
        format!("{}:{}", self.host, self.port).parse()
    }

    /// Address of the SSH server, or `None` if SSH is disabled.
    pub fn ssh_socket_addr(&self) -> Result<Option<SocketAddr>, std::net::AddrParseError> {
        let Some(port) = self.ssh_port else {
            return Ok(None);
        };
        let host = self.ssh_host.as_deref().unwrap_or(&self.host);
        format!("{host}:{port}").parse().map(Some)
    }

    /// Parses `trusted_proxies`. Plain addresses are accepted as single-host ranges.
    pub fn trusted_proxy_nets(&self) -> anyhow::Result<Vec<ipnet::IpNet>> {
        self.trusted_proxies
            .iter()
            .map(|entry| {
                entry
                    .parse::<ipnet::IpNet>()
                    .or_else(|_| entry.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "invalid trusted proxy '{entry}' (expected an IP address or CIDR range)"
                        )
                    })
            })
            .collect()
    }

    /// Where the SSH host key is stored.
    #[must_use]
    pub fn ssh_host_key_path(&self) -> PathBuf {
        self.data_dir.join("ssh").join("ssh_host_ed25519_key")
    }

    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("girust.db")
    }

    /// Load config from a specific file path.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let content = fs::read_to_string(path)?;
        let config: ServerConfig = toml::from_str(&content)?;
        Ok(config)
    }

    /// Search for config file in default locations and load if found.
    pub fn load_from_search_paths() -> Option<Self> {
        for path_str in Self::SEARCH_PATHS {
            let path = Path::new(path_str);
            if path.exists()
                && let Ok(config) = Self::load(path)
            {
                return Some(config);
            }
        }
        None
    }

    /// Load config with CLI overrides.
    ///
    /// Priority: CLI args > config file > defaults
    pub fn load_with_overrides(
        config_path: Option<&Path>,
        overrides: ServerConfigOverrides,
    ) -> anyhow::Result<Self> {
        let mut config = if let Some(path) = config_path {
            Self::load(path)?
        } else {
            Self::load_from_search_paths().unwrap_or_default()
        };

        if let Some(host) = overrides.host {
            config.host = host;
        }
        if let Some(port) = overrides.port {
            config.port = port;
        }
        if let Some(data_dir) = overrides.data_dir {
            config.data_dir = data_dir;
        }
        if overrides.public_base_url.is_some() {
            config.public_base_url = overrides.public_base_url;
        }
        if overrides.ssh_port.is_some() {
            config.ssh_port = overrides.ssh_port;
        }
        if overrides.ssh_host.is_some() {
            config.ssh_host = overrides.ssh_host;
        }
        if let Some(dir) = overrides.web_dir {
            config.web_dir = Some(dir);
        }
        if let Some(dir) = overrides.mail_outbox_dir {
            config.mail_outbox_dir = Some(dir);
        }
        if !overrides.trusted_proxies.is_empty() {
            config.trusted_proxies = overrides.trusted_proxies;
        }
        // flag > environment > file
        if let Some(mode) = overrides.signup {
            config.signup = mode;
        } else if let Ok(v) = std::env::var(super::signup::SIGNUP_ENV) {
            config.signup = v
                .parse()
                .map_err(|e: String| anyhow::anyhow!("{}: {e}", super::signup::SIGNUP_ENV))?;
        }

        if let Some(mode) = overrides.email_verification {
            config.email_verification = mode;
        } else if let Ok(v) = std::env::var(super::signup::EMAIL_VERIFICATION_ENV) {
            config.email_verification = v.parse().map_err(|e: String| {
                anyhow::anyhow!("{}: {e}", super::signup::EMAIL_VERIFICATION_ENV)
            })?;
        }
        if overrides.noindex {
            config.noindex = true;
        }
        config.apply_tls(
            overrides.tls_cert,
            overrides.tls_key,
            overrides.http_redirect_port,
        )?;

        // file values, then GIRUST_* environment variables on top, then validation
        config.limits = config.limits.resolve()?;
        if let Some(smtp) = config.smtp.take() {
            let env = std::env::var(super::smtp::PASSWORD_ENV).ok();
            config.smtp = Some(
                smtp.resolve(env.as_deref())
                    .map_err(|e| anyhow::anyhow!(e))?,
            );
        }
        if config.smtp.is_some() && config.mail_outbox_dir.is_some() {
            anyhow::bail!("choose one way to send email: [smtp] or mail_outbox_dir, not both");
        }
        if config.email_verification.sends_mail()
            && config.smtp.is_none()
            && config.mail_outbox_dir.is_none()
        {
            anyhow::bail!(
                "email_verification = \"{}\" needs a way to send email: set [smtp] (or mail_outbox_dir for testing)",
                config.email_verification.as_str()
            );
        }

        Ok(config)
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            data_dir: default_data_dir(),
            public_base_url: None,
            ssh_port: None,
            ssh_host: None,
            trusted_proxies: Vec::new(),
            mail_outbox_dir: None,
            smtp: None,
            web_dir: None,
            webauthn_rp_id: None,
            signup: super::SignupMode::Closed,
            email_verification: super::EmailVerification::Off,
            noindex: false,
            tls: None,
            limits: super::Limits::default(),
        }
    }
}
