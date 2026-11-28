//! The server's SSH host key: generated once (ed25519), then reused so clients can pin it.

use std::path::Path;

use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey};

pub fn load_or_create_host_key(path: &Path) -> anyhow::Result<PrivateKey> {
    if path.exists() {
        return PrivateKey::read_openssh_file(path)
            .map_err(|e| anyhow::anyhow!("cannot read SSH host key {}: {e}", path.display()));
    }

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let key = PrivateKey::random(&mut rand10::rng(), Algorithm::Ed25519)
        .map_err(|e| anyhow::anyhow!("cannot generate SSH host key: {e}"))?;
    // written with owner-only permissions on unix
    key.write_openssh_file(path, LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("cannot write SSH host key {}: {e}", path.display()))?;
    tracing::info!("generated a new SSH host key at {}", path.display());
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::HashAlg;

    #[test]
    fn generates_once_then_reuses_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssh").join("host_ed25519");

        let first = load_or_create_host_key(&path).unwrap();
        assert!(path.exists());
        let second = load_or_create_host_key(&path).unwrap();
        assert_eq!(
            first.public_key().fingerprint(HashAlg::Sha256).to_string(),
            second.public_key().fingerprint(HashAlg::Sha256).to_string(),
            "the host key must stay stable across restarts"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "host key must be readable by the owner only");
        }
    }

    #[test]
    fn a_corrupt_key_file_is_an_error_not_silently_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host");
        std::fs::write(&path, "garbage").unwrap();
        assert!(load_or_create_host_key(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "garbage");
    }
}
