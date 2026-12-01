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
/// The key that was current before a rotation. Secrets sealed with it can still be opened (and
/// are sealed again with the current key when used) until it is removed.
pub const PREVIOUS_KEY_ENV: &str = "GIRUST_SECRET_KEY_PREVIOUS";
pub const KEY_FILE: &str = "secret.key";
pub const PREVIOUS_KEY_FILE: &str = "secret.key.previous";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("the value is not a sealed secret")]
    NotSealed,
    #[error("the sealed secret could not be opened (wrong key, wrong context, or damaged)")]
    Open,
}

pub struct SecretBox {
    cipher: Aes256Gcm,
    /// Only used to open; nothing is ever sealed with it.
    previous: Option<Aes256Gcm>,
}

impl SecretBox {
    pub fn from_key(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(key).expect("32-byte key"),
            previous: None,
        }
    }

    /// Also accepts secrets sealed with `key`, which was the current key before a rotation.
    #[must_use]
    pub fn with_previous(mut self, key: &[u8; 32]) -> Self {
        self.previous = Some(Aes256Gcm::new_from_slice(key).expect("32-byte key"));
        self
    }

    pub fn has_previous(&self) -> bool {
        self.previous.is_some()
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
    pub fn resolve(
        data_dir: &Path,
        env_value: Option<&str>,
        env_previous: Option<&str>,
    ) -> io::Result<(Self, KeySource)> {
        let (mut sb, source) = Self::resolve_current(data_dir, env_value)?;
        // a previous key, if one is configured: from the environment, else `secret.key.previous`.
        // One that is present but malformed is an error, never ignored.
        if let Some(v) = env_previous.map(str::trim).filter(|v| !v.is_empty()) {
            let key = parse_key(v).map_err(|m| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{PREVIOUS_KEY_ENV}: {m}"),
                )
            })?;
            sb = sb.with_previous(&key);
        } else {
            let path = data_dir.join(PREVIOUS_KEY_FILE);
            match fs::read_to_string(&path) {
                Ok(text) => {
                    let key = parse_key(text.trim()).map_err(|m| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{}: {m}", path.display()),
                        )
                    })?;
                    sb = sb.with_previous(&key);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok((sb, source))
    }

    fn resolve_current(data_dir: &Path, env_value: Option<&str>) -> io::Result<(Self, KeySource)> {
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
        self.open_tracked(sealed, context).map(|(plain, _)| plain)
    }

    /// Opens a sealed value and says whether it needed the *previous* key (so the caller can seal
    /// it again with the current one).
    pub fn open_tracked(&self, sealed: &str, context: &str) -> Result<(String, bool), SecretError> {
        let body = sealed.strip_prefix(PREFIX).ok_or(SecretError::NotSealed)?;
        let blob = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(body)
            .map_err(|_| SecretError::Open)?;
        if blob.len() < NONCE_LEN + 16 {
            return Err(SecretError::Open);
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let nonce = Nonce::try_from(nonce).map_err(|_| SecretError::Open)?;
        let try_open = |cipher: &Aes256Gcm| {
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ct,
                        aad: context.as_bytes(),
                    },
                )
                .ok()
                .and_then(|pt| String::from_utf8(pt).ok())
        };
        if let Some(pt) = try_open(&self.cipher) {
            return Ok((pt, false));
        }
        self.previous
            .as_ref()
            .and_then(try_open)
            .map(|pt| (pt, true))
            .ok_or(SecretError::Open)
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

/// Installs a fresh key as `secret.key` and keeps the old one as `secret.key.previous`.
///
/// The previous key is written (owner-only, via a temporary file and a rename) *before* the new
/// key replaces the old one, so at every moment a key that can open the existing secrets is on
/// disk. Refuses if a previous key is already there (an earlier rotation was not finished) or if
/// there is no key file to rotate.
pub fn rotate_key_files(data_dir: &Path) -> io::Result<()> {
    let current = data_dir.join(KEY_FILE);
    let previous = data_dir.join(PREVIOUS_KEY_FILE);
    if previous.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} exists: an earlier rotation was not finished (run `girust admin reseal-secrets`)",
                previous.display()
            ),
        ));
    }
    let old_text = fs::read_to_string(&current)?;
    parse_key(old_text.trim()).map_err(|m| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {m}", current.display()),
        )
    })?;

    let mut new_key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut new_key);

    write_then_rename(&previous, old_text.trim().as_bytes())?;
    write_then_rename(&current, hex::encode(new_key).as_bytes())
}

/// Writes `contents` and a newline to a temporary file next to `path` (owner-only), then renames
/// it into place, so `path` is never seen half-written.
fn write_then_rename(path: &Path, contents: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(contents)?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    fs::rename(&tmp, path)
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
        let (b1, src) = SecretBox::resolve(d.path(), None, None).unwrap();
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
        let (b2, src) = SecretBox::resolve(d.path(), None, None).unwrap();
        assert!(matches!(src, KeySource::File(_)));
        assert_eq!(b2.open(&sealed, "c").unwrap(), "x");
        // a damaged file stops start-up instead of being overwritten with a new key
        fs::write(d.path().join(KEY_FILE), "not a key").unwrap();
        assert!(SecretBox::resolve(d.path(), None, None).is_err());
        assert_eq!(
            fs::read_to_string(d.path().join(KEY_FILE)).unwrap(),
            "not a key"
        );
    }

    #[test]
    fn the_environment_key_wins_and_is_validated() {
        let d = tempfile::tempdir().unwrap();
        let key = "11".repeat(32);
        let (b, src) = SecretBox::resolve(d.path(), Some(&key), None).unwrap();
        assert_eq!(src, KeySource::Env);
        assert!(
            !d.path().join(KEY_FILE).exists(),
            "no file is written when the env key is used"
        );
        let (same, _) = SecretBox::resolve(d.path(), Some(&format!(" {key}\n")), None).unwrap();
        assert_eq!(same.open(&b.seal("v", "c"), "c").unwrap(), "v");
        for bad in ["abc", &"zz".repeat(32), &"11".repeat(31), &"11".repeat(33)] {
            assert!(
                SecretBox::resolve(d.path(), Some(bad), None).is_err(),
                "{bad}"
            );
        }
        // an empty variable counts as unset
        assert!(matches!(
            SecretBox::resolve(d.path(), Some("  "), None).unwrap().1,
            KeySource::CreatedFile(_)
        ));
    }

    fn key_of(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn a_previous_key_opens_old_values_says_so_and_is_never_used_to_seal() {
        let old = SecretBox::from_key(&[1u8; 32]);
        let sealed_old = old.seal("secret", "ctx");
        let rotated = SecretBox::from_key(&[2u8; 32]).with_previous(&[1u8; 32]);
        assert!(rotated.has_previous());

        // opens under the previous key and reports it
        assert_eq!(
            rotated.open_tracked(&sealed_old, "ctx").unwrap(),
            ("secret".to_string(), true)
        );
        assert_eq!(rotated.open(&sealed_old, "ctx").unwrap(), "secret");
        // what it seals itself uses the current key: the old key alone cannot open it
        let sealed_new = rotated.seal("secret", "ctx");
        assert_eq!(
            rotated.open_tracked(&sealed_new, "ctx").unwrap(),
            ("secret".to_string(), false)
        );
        assert!(
            old.open(&sealed_new, "ctx").is_err(),
            "nothing is sealed with the previous key"
        );
        // the previous key does not weaken the other checks
        assert!(rotated.open(&sealed_old, "other-context").is_err());
        assert!(
            SecretBox::from_key(&[3u8; 32])
                .with_previous(&[4u8; 32])
                .open(&sealed_old, "ctx")
                .is_err()
        );
        // without it the old value is unreadable, which is what removing the previous key means
        assert!(
            SecretBox::from_key(&[2u8; 32])
                .open(&sealed_old, "ctx")
                .is_err()
        );
    }

    #[test]
    fn the_previous_key_comes_from_the_environment_or_a_file_and_a_bad_one_is_an_error() {
        let d = tempfile::tempdir().unwrap();
        let (cur, _) =
            SecretBox::resolve(d.path(), Some(&key_of('2')), Some(&key_of('1'))).unwrap();
        let old = SecretBox::from_key(&[0x11; 32]);
        assert!(cur.has_previous());
        assert_eq!(cur.open(&old.seal("x", "c"), "c").unwrap(), "x");

        // from the file when the environment names none
        fs::write(
            d.path().join(PREVIOUS_KEY_FILE),
            format!("{}\n", key_of('1')),
        )
        .unwrap();
        let (cur, _) = SecretBox::resolve(d.path(), Some(&key_of('2')), None).unwrap();
        assert_eq!(cur.open(&old.seal("y", "c"), "c").unwrap(), "y");
        // the environment wins over the file
        let (cur, _) =
            SecretBox::resolve(d.path(), Some(&key_of('2')), Some(&key_of('3'))).unwrap();
        assert!(cur.open(&old.seal("y", "c"), "c").is_err());

        // a malformed previous key is refused, from either source
        assert!(SecretBox::resolve(d.path(), Some(&key_of('2')), Some("nope")).is_err());
        fs::write(d.path().join(PREVIOUS_KEY_FILE), "not a key").unwrap();
        assert!(SecretBox::resolve(d.path(), Some(&key_of('2')), None).is_err());
    }

    #[test]
    fn rotating_the_key_files_never_leaves_anything_unreadable_and_refuses_unsafe_states() {
        let d = tempfile::tempdir().unwrap();
        // nothing to rotate yet
        assert!(rotate_key_files(d.path()).is_err());

        let (first, _) = SecretBox::resolve(d.path(), None, None).unwrap();
        let sealed = first.seal("secret", "ctx");
        let old_text = fs::read_to_string(d.path().join(KEY_FILE)).unwrap();

        rotate_key_files(d.path()).unwrap();
        let new_text = fs::read_to_string(d.path().join(KEY_FILE)).unwrap();
        assert_ne!(new_text, old_text, "a new key was installed");
        assert_eq!(
            fs::read_to_string(d.path().join(PREVIOUS_KEY_FILE)).unwrap(),
            old_text.trim().to_string() + "\n"
        );
        #[cfg(unix)]
        for f in [KEY_FILE, PREVIOUS_KEY_FILE] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(d.path().join(f)).unwrap().permissions().mode() & 0o777,
                0o600,
                "{f}"
            );
        }
        assert!(
            fs::read_dir(d.path()).unwrap().all(|e| !e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp")),
            "no temporary files are left behind"
        );

        // the old value still opens (through the previous key); the new key alone cannot
        let (second, _) = SecretBox::resolve(d.path(), None, None).unwrap();
        assert_eq!(
            second.open_tracked(&sealed, "ctx").unwrap(),
            ("secret".to_string(), true)
        );
        assert!(SecretBox::resolve(d.path(), Some(new_text.trim()), Some("")).is_ok());

        // a second rotation before the first is finished would lose the original key
        let err = rotate_key_files(d.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            fs::read_to_string(d.path().join(KEY_FILE)).unwrap(),
            new_text,
            "untouched"
        );
    }
}
