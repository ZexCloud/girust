//! Encryption of small secrets at rest (currently the two-factor TOTP secrets).
//!
//! A *sealed* secret is `v1:` + base64(nonce || AES-256-GCM ciphertext). The caller passes a
//! `context` (for example `totp:<user id>`) that is authenticated but not stored, so a sealed
//! value cannot be copied into another row and still open.
//!
//! **What this protects against:** a leaked or stolen *database* (a dump, a backup of the
//! database file alone, a SQL injection that reads tables). **What it does not:** someone who
//! also has the key. By default the key is a file in the data directory, so a copy of the whole
//! data directory contains both; set `GIRUST_SECRET_KEY` (64 hex characters) to keep the key
//! elsewhere. **If the key is lost, sealed secrets cannot be recovered** and affected users need
//! an administrator to reset their two-factor setup.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use rand::RngCore;

const PREFIX: &str = "v1:";
const NONCE_LEN: usize = 12;
pub const KEY_ENV: &str = "GIRUST_SECRET_KEY";
pub const KEY_FILE: &str = "secret.key";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("the value is not a sealed secret")]
    NotSealed,
    #[error("the sealed secret could not be opened (wrong key, wrong context, or damaged)")]
    Open,
}

pub struct SecretBox {
    cipher: Aes256Gcm,
}

impl SecretBox {
    pub fn from_key(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(key).expect("32-byte key"),
        }
    }

    /// A throwaway key that exists only in memory. For tests and tools that never persist what
    /// they seal; the server binary always loads a real key.
    pub fn ephemeral() -> Self {
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self::from_key(&key)
    }

    /// Finds the key: `env_value` (64 hex characters) if given, else `<data_dir>/secret.key`,
    /// which is created (owner-only) when it does not exist yet. A file that exists but is not
    /// a valid key is an error, never silently replaced: that would make everything already
    /// sealed unreadable.
    pub fn resolve(data_dir: &Path, env_value: Option<&str>) -> io::Result<(Self, KeySource)> {
        if let Some(v) = env_value.map(str::trim).filter(|v| !v.is_empty()) {
            let key = parse_key(v).map_err(|m| {
                io::Error::new(io::ErrorKind::InvalidData, format!("{KEY_ENV}: {m}"))
            })?;
            return Ok((Self::from_key(&key), KeySource::Env));
        }
        let path = data_dir.join(KEY_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => {
                let key = parse_key(text.trim()).map_err(|m| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{}: {m}", path.display()),
                    )
                })?;
                Ok((Self::from_key(&key), KeySource::File(path)))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut key = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                write_new_key_file(&path, &key)?;
                Ok((Self::from_key(&key), KeySource::CreatedFile(path)))
            }
            Err(e) => Err(e),
        }
    }

    pub fn is_sealed(value: &str) -> bool {
        value.starts_with(PREFIX)
    }

    pub fn seal(&self, plaintext: &str, context: &str) -> String {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(
                &Nonce::try_from(&nonce[..]).expect("12 bytes"),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: context.as_bytes(),
                },
            )
            .expect("AES-GCM encryption of a short value cannot fail");
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct);
        format!(
            "{PREFIX}{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(blob)
        )
    }

    pub fn open(&self, sealed: &str, context: &str) -> Result<String, SecretError> {
        let body = sealed.strip_prefix(PREFIX).ok_or(SecretError::NotSealed)?;
        let blob = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(body)
            .map_err(|_| SecretError::Open)?;
        if blob.len() < NONCE_LEN + 16 {
            return Err(SecretError::Open);
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let pt = self
            .cipher
            .decrypt(
                &Nonce::try_from(nonce).map_err(|_| SecretError::Open)?,
                Payload {
                    msg: ct,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| SecretError::Open)?;
        String::from_utf8(pt).map_err(|_| SecretError::Open)
    }
}

/// Where the key came from, for the start-up log line (never the key itself).
#[derive(Debug, PartialEq, Eq)]
pub enum KeySource {
    Env,
    File(PathBuf),
    CreatedFile(PathBuf),
}

fn parse_key(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(text).map_err(|_| "expected 64 hexadecimal characters".to_string())?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| format!("expected 32 bytes (64 hex characters), got {}", bytes.len()))
}

fn write_new_key_file(path: &Path, key: &[u8; 32]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(hex::encode(key).as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_roundtrip_with_a_fresh_nonce_each_time() {
        let b = SecretBox::ephemeral();
        let a1 = b.seal("JBSWY3DPEHPK3PXP", "totp:u1");
        let a2 = b.seal("JBSWY3DPEHPK3PXP", "totp:u1");
        assert_ne!(a1, a2, "same input must not give the same ciphertext");
        assert!(a1.starts_with("v1:") && !a1.contains("JBSWY3DPEHPK3PXP"));
        assert_eq!(b.open(&a1, "totp:u1").unwrap(), "JBSWY3DPEHPK3PXP");
        assert_eq!(b.open(&a2, "totp:u1").unwrap(), "JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn a_sealed_value_only_opens_with_its_key_and_context_and_untampered() {
        let b = SecretBox::ephemeral();
        let sealed = b.seal("secret", "totp:u1");
        // another row's context
        assert!(matches!(b.open(&sealed, "totp:u2"), Err(SecretError::Open)));
        // another key
        assert!(matches!(
            SecretBox::ephemeral().open(&sealed, "totp:u1"),
            Err(SecretError::Open)
        ));
        // flipped bit, truncation, junk, and a plaintext value
        let body = sealed.strip_prefix("v1:").unwrap();
        let mut raw = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(body)
            .unwrap();
        *raw.last_mut().unwrap() ^= 1;
        let tampered = format!(
            "v1:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(&raw)
        );
        assert!(b.open(&tampered, "totp:u1").is_err());
        assert!(b.open("v1:AAAA", "totp:u1").is_err());
        assert!(b.open("v1:!!!", "totp:u1").is_err());
        assert!(matches!(
            b.open("JBSWY3DPEHPK3PXP", "totp:u1"),
            Err(SecretError::NotSealed)
        ));
        assert!(!SecretBox::is_sealed("JBSWY3DPEHPK3PXP") && SecretBox::is_sealed(&sealed));
    }

    #[test]
    fn the_key_file_is_created_private_reused_and_never_silently_replaced() {
        let d = tempfile::tempdir().unwrap();
        let (b1, src) = SecretBox::resolve(d.path(), None).unwrap();
        assert!(matches!(src, KeySource::CreatedFile(_)));
        let sealed = b1.seal("x", "c");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(d.path().join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // a second start finds the same key
        let (b2, src) = SecretBox::resolve(d.path(), None).unwrap();
        assert!(matches!(src, KeySource::File(_)));
        assert_eq!(b2.open(&sealed, "c").unwrap(), "x");
        // a damaged file stops start-up instead of being overwritten with a new key
        fs::write(d.path().join(KEY_FILE), "not a key").unwrap();
        assert!(SecretBox::resolve(d.path(), None).is_err());
        assert_eq!(
            fs::read_to_string(d.path().join(KEY_FILE)).unwrap(),
            "not a key"
        );
    }

    #[test]
    fn the_environment_key_wins_and_is_validated() {
        let d = tempfile::tempdir().unwrap();
        let key = "11".repeat(32);
        let (b, src) = SecretBox::resolve(d.path(), Some(&key)).unwrap();
        assert_eq!(src, KeySource::Env);
        assert!(
            !d.path().join(KEY_FILE).exists(),
            "no file is written when the env key is used"
        );
        let (same, _) = SecretBox::resolve(d.path(), Some(&format!(" {key}\n"))).unwrap();
        assert_eq!(same.open(&b.seal("v", "c"), "c").unwrap(), "v");
        for bad in ["abc", &"zz".repeat(32), &"11".repeat(31), &"11".repeat(33)] {
            assert!(SecretBox::resolve(d.path(), Some(bad)).is_err(), "{bad}");
        }
        // an empty variable counts as unset
        assert!(matches!(
            SecretBox::resolve(d.path(), Some("  ")).unwrap().1,
            KeySource::CreatedFile(_)
        ));
    }
}
