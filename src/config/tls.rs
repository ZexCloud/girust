//! HTTPS served by girust itself (`[tls]` in server.toml).

use std::path::PathBuf;

use serde::Deserialize;

pub const RELOAD_ENV: &str = "GIRUST_TLS_RELOAD_SECS";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM file with the certificate and the intermediates (e.g. Let's Encrypt's `fullchain.pem`).
    pub cert_file: PathBuf,
    /// PEM file with the private key.
    pub key_file: PathBuf,
    /// Also listen on this plain-HTTP port and send every request to the https address
    /// (`public_base_url`). Usually 80.
    #[serde(default)]
    pub http_redirect_port: Option<u16>,
    /// How often, in seconds, to look for a renewed certificate (a SIGHUP reloads at once).
    #[serde(default = "default_reload")]
    pub reload_check_secs: u64,
}

fn default_reload() -> u64 {
    300
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_table_needs_both_files_and_knows_its_defaults() {
        let t: TlsConfig = toml::from_str("cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"").unwrap();
        assert_eq!((t.http_redirect_port, t.reload_check_secs), (None, 300));
        assert!(toml::from_str::<TlsConfig>("cert_file = \"/c.pem\"").is_err());
        assert!(
            toml::from_str::<TlsConfig>("cert_file = \"a\"\nkey_file = \"b\"\ncert = \"typo\"")
                .is_err()
        );
    }
}
