//! SMTP delivery settings (`[smtp]` in server.toml).

use std::fmt;
use std::path::PathBuf;

use serde::Deserialize;

pub const PASSWORD_ENV: &str = "GIRUST_SMTP_PASSWORD";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// Connect in the clear, then upgrade with STARTTLS, and refuse to go on if the server
    /// cannot (port 587). The default.
    #[default]
    Starttls,
    /// TLS from the first byte (port 465).
    Tls,
    /// No encryption at all. Only for a mail server on the same machine.
    None,
}

#[derive(Clone, Deserialize)]
pub struct SmtpConfig {
    pub host: String,
    /// Default by `tls`: 587 (starttls), 465 (tls), 25 (none).
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub tls: SmtpTls,
    #[serde(default)]
    pub username: Option<String>,
    /// Better supplied as `GIRUST_SMTP_PASSWORD`, so the file need not hold it.
    #[serde(default)]
    pub password: Option<String>,
    /// The sender, e.g. `girust <noreply@example.org>`.
    pub from: String,
    /// An extra CA certificate (PEM) to trust, for a mail server with a private certificate.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    30
}

// the password must never end up in a log line through `{:?}` of the whole config
impl fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("from", &self.from)
            .field("ca_file", &self.ca_file)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

fn is_loopback(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']);
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl SmtpConfig {
    pub fn port(&self) -> u16 {
        self.port.unwrap_or(match self.tls {
            SmtpTls::Starttls => 587,
            SmtpTls::Tls => 465,
            SmtpTls::None => 25,
        })
    }

    /// Applies `GIRUST_SMTP_PASSWORD` (if set) over the file value and checks the result.
    pub fn resolve(mut self, env_password: Option<&str>) -> Result<Self, String> {
        if let Some(p) = env_password.filter(|p| !p.is_empty()) {
            self.password = Some(p.to_string());
        }
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.host.trim().is_empty() || self.host.chars().any(char::is_whitespace) {
            return Err("smtp.host must be a host name or address".into());
        }
        if self.port == Some(0) {
            return Err("smtp.port must not be 0".into());
        }
        if self.from.parse::<lettre::message::Mailbox>().is_err() {
            return Err(format!(
                "smtp.from '{}' is not a valid sender (expected 'name <user@host>' or 'user@host')",
                self.from
            ));
        }
        if !(1..=300).contains(&self.timeout_secs) {
            return Err("smtp.timeout_secs must be between 1 and 300".into());
        }
        match (&self.username, &self.password) {
            (Some(_), None) => {
                return Err(format!(
                    "smtp.username is set but there is no password (set smtp.password or {PASSWORD_ENV})"
                ));
            }
            (None, Some(_)) => return Err("smtp.password is set but smtp.username is not".into()),
            _ => {}
        }
        if self.tls == SmtpTls::None && self.username.is_some() && !is_loopback(&self.host) {
            return Err(
                "smtp.tls = \"none\" with a username would send the password in the clear to a \
                 remote host; use \"starttls\" or \"tls\""
                    .into(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> SmtpConfig {
        toml::from_str(
            r#"host = "smtp.example.org"
               from = "girust <noreply@example.org>""#,
        )
        .unwrap()
    }

    #[test]
    fn defaults_and_ports() {
        let c = base();
        assert_eq!(
            (c.tls, c.port(), c.timeout_secs),
            (SmtpTls::Starttls, 587, 30)
        );
        c.validate().unwrap();
        for (tls, port) in [("tls", 465), ("none", 25), ("starttls", 587)] {
            let c: SmtpConfig = toml::from_str(&format!(
                "host = \"localhost\"\nfrom = \"a@b.org\"\ntls = \"{tls}\""
            ))
            .unwrap();
            assert_eq!(c.port(), port);
        }
        let c: SmtpConfig =
            toml::from_str("host = \"h\"\nfrom = \"a@b.org\"\nport = 2525").unwrap();
        assert_eq!(c.port(), 2525);
        assert!(
            toml::from_str::<SmtpConfig>("host = \"h\"\nfrom = \"a@b.org\"\ntls = \"maybe\"")
                .is_err()
        );
    }

    #[test]
    fn validation_names_the_problem() {
        let bad = |f: &dyn Fn(&mut SmtpConfig)| {
            let mut c = base();
            f(&mut c);
            c.validate().unwrap_err()
        };
        assert!(bad(&|c| c.host = " ".into()).contains("smtp.host"));
        assert!(bad(&|c| c.host = "a b".into()).contains("smtp.host"));
        assert!(bad(&|c| c.port = Some(0)).contains("smtp.port"));
        assert!(bad(&|c| c.from = "not an address".into()).contains("smtp.from"));
        assert!(bad(&|c| c.timeout_secs = 0).contains("timeout_secs"));
        assert!(bad(&|c| c.username = Some("u".into())).contains("no password"));
        assert!(bad(&|c| c.password = Some("p".into())).contains("smtp.username"));
        // credentials in the clear to a remote host are refused; to this machine they are fine
        let clear = |host: &str| {
            let mut c = base();
            c.tls = SmtpTls::None;
            c.host = host.into();
            c.username = Some("u".into());
            c.password = Some("p".into());
            c.validate()
        };
        assert!(
            clear("mail.example.org")
                .unwrap_err()
                .contains("in the clear")
        );
        for ok in ["localhost", "127.0.0.1", "::1", "[::1]"] {
            clear(ok).unwrap();
        }
    }

    #[test]
    fn the_environment_password_wins_and_the_debug_output_hides_it() {
        let mut c = base();
        c.username = Some("u".into());
        c.password = Some("from-file".into());
        let c = c.resolve(Some("from-env")).unwrap();
        assert_eq!(c.password.as_deref(), Some("from-env"));
        let dbg = format!("{c:?}");
        assert!(
            !dbg.contains("from-env") && !dbg.contains("from-file"),
            "{dbg}"
        );
        assert!(dbg.contains("<redacted>"));
        // an empty variable counts as unset
        let mut c2 = base();
        c2.username = Some("u".into());
        c2.password = Some("p".into());
        assert_eq!(c2.resolve(Some("")).unwrap().password.as_deref(), Some("p"));
    }
}
