//! Password hashing for human accounts (argon2id).
//!
//! Parameters follow the OWASP minimum for argon2id (19 MiB, 2 passes, 1 lane). Hashes are PHC
//! strings with the parameters embedded, so they can be raised later and old hashes are
//! upgraded transparently on the next successful login (see [`needs_rehash`]).
//!
//! Hashing is CPU and memory hungry, so the async wrappers run it on the blocking pool behind a
//! small semaphore: a burst of logins queues instead of exhausting RAM or starving the runtime.

use std::sync::LazyLock;

use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng},
};
use tokio::sync::Semaphore;

use crate::error::{Error, Result};

const M_COST_KIB: u32 = 19 * 1024;
const T_COST: u32 = 2;
const P_COST: u32 = 1;

pub const MIN_PASSWORD_CHARS: usize = 8;
pub const MAX_PASSWORD_CHARS: usize = 256;

/// At most this many password hashes/verifications run at once.
const MAX_CONCURRENT_HASHES: usize = 2;

static HASH_PERMITS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(MAX_CONCURRENT_HASHES));

/// A valid hash of a random password nobody knows. Verifying against it takes as long as a real
/// verification, which hides whether a login name exists.
static DUMMY_HASH: LazyLock<String> = LazyLock::new(|| {
    hash_password("dummy-password-for-timing-equalisation").expect("argon2 parameters are valid")
});

fn argon2() -> Argon2<'static> {
    let params = Params::new(M_COST_KIB, T_COST, P_COST, None).expect("valid argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Checks length only. Composition rules ("one digit, one symbol") are deliberately absent:
/// they make passwords worse, not better.
pub fn validate_password_policy(password: &str) -> std::result::Result<(), String> {
    let chars = password.chars().count();
    if chars < MIN_PASSWORD_CHARS {
        return Err(format!(
            "Password must be at least {MIN_PASSWORD_CHARS} characters long"
        ));
    }
    if chars > MAX_PASSWORD_CHARS {
        return Err(format!(
            "Password cannot be longer than {MAX_PASSWORD_CHARS} characters"
        ));
    }
    Ok(())
}

/// Hashes a password into a PHC string (random salt). Blocking; prefer [`hash_password_async`].
pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| Error::Config(format!("failed to hash password: {e}")))
}

/// Verifies a password against a PHC string. Blocking; prefer [`verify_password_async`].
/// A malformed stored hash is an error, a wrong password is `Ok(false)`.
pub fn verify_password(password: &str, phc: &str) -> Result<bool> {
    let parsed =
        PasswordHash::new(phc).map_err(|e| Error::Config(format!("invalid password hash: {e}")))?;
    match Argon2::default().verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(Error::Config(format!("failed to verify password: {e}"))),
    }
}

/// True if the stored hash uses weaker parameters than the current ones (or is not argon2id).
#[must_use]
pub fn needs_rehash(phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return true;
    };
    if parsed.algorithm != argon2::Algorithm::Argon2id.ident() {
        return true;
    }
    match Params::try_from(&parsed) {
        Ok(p) => p.m_cost() < M_COST_KIB || p.t_cost() < T_COST || p.p_cost() < P_COST,
        Err(_) => true,
    }
}

async fn run_limited<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let _permit = HASH_PERMITS
        .acquire()
        .await
        .map_err(|_| Error::Config("password hashing is shut down".into()))?;
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Error::Config(format!("password task failed: {e}")))?
}

pub async fn hash_password_async(password: String) -> Result<String> {
    run_limited(move || hash_password(&password)).await
}

pub async fn verify_password_async(password: String, phc: String) -> Result<bool> {
    run_limited(move || verify_password(&password, &phc)).await
}

/// Spends the same time as a real verification and always reports failure.
pub async fn dummy_verify(password: String) {
    let _ = run_limited(move || verify_password(&password, &DUMMY_HASH)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_roundtrip() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &hash).unwrap());
        assert!(!verify_password("correct horse batterz", &hash).unwrap());
        assert!(!verify_password("", &hash).unwrap());
    }

    #[test]
    fn salts_differ_between_hashes() {
        let a = hash_password("same password").unwrap();
        let b = hash_password("same password").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_hash_is_an_error_not_a_match() {
        assert!(verify_password("x", "plaintext").is_err());
    }

    #[test]
    fn policy_is_length_only() {
        assert!(validate_password_policy("short").is_err());
        assert!(validate_password_policy("12345678").is_ok());
        assert!(validate_password_policy("pass phrase with spaces and ünïcode").is_ok());
        assert!(validate_password_policy(&"a".repeat(MAX_PASSWORD_CHARS)).is_ok());
        assert!(validate_password_policy(&"a".repeat(MAX_PASSWORD_CHARS + 1)).is_err());
        // multi-byte characters count as one character each
        assert!(validate_password_policy("ééééééé").is_err());
        assert!(validate_password_policy("éééééééé").is_ok());
    }

    #[test]
    fn rehash_detection() {
        let fresh = hash_password("pw pw pw pw").unwrap();
        assert!(!needs_rehash(&fresh));

        // weaker parameters than current => upgrade on next login
        let weak_params = Params::new(8 * 1024, 1, 1, None).unwrap();
        let weak = Argon2::new(Algorithm::Argon2id, Version::V0x13, weak_params)
            .hash_password(b"pw pw pw pw", &SaltString::generate(&mut OsRng))
            .unwrap()
            .to_string();
        assert!(needs_rehash(&weak));
        assert!(
            verify_password("pw pw pw pw", &weak).unwrap(),
            "weak hashes must still verify"
        );

        assert!(needs_rehash("not a hash"));
    }

    #[tokio::test]
    async fn async_wrappers_work_and_dummy_verify_returns() {
        let hash = hash_password_async("async password".into()).await.unwrap();
        assert!(
            verify_password_async("async password".into(), hash.clone())
                .await
                .unwrap()
        );
        assert!(
            !verify_password_async("other password".into(), hash)
                .await
                .unwrap()
        );
        dummy_verify("whatever".into()).await;
    }
}
