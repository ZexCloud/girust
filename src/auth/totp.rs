//! Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30 s steps) and recovery codes.
//!
//! SHA-1 is what authenticator apps universally support; HMAC-SHA1 is not affected by the
//! collision attacks on plain SHA-1.

use data_encoding::{BASE32_NOPAD, Encoding, Specification};
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use sha1::Sha1;

pub const STEP_SECONDS: i64 = 30;
pub const DIGITS: u32 = 6;
/// Steps either side of the current one that are accepted (clock drift: +-30 s).
pub const WINDOW: i64 = 1;
const SECRET_BYTES: usize = 20;
pub const RECOVERY_CODE_COUNT: usize = 10;
const RECOVERY_ALPHABET: &str = "abcdefghjkmnpqrstuvwxyz023456789";

/// A fresh random secret, base32 encoded (the form authenticator apps take).
pub fn generate_secret() -> String {
    let mut b = [0u8; SECRET_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut b);
    BASE32_NOPAD.encode(&b)
}

/// HOTP (RFC 4226) with a configurable number of digits.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac =
        <Hmac<Sha1> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    bin % 10u32.pow(digits)
}

pub fn step_at(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(STEP_SECONDS)
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// Checks `code` against the steps around `now_step`. Returns the step it matched, if it is
/// newer than `last_used_step`: a code that has already been used (or an older one) is refused,
/// so an observed code cannot be replayed.
pub fn verify(secret_b32: &str, code: &str, now_step: i64, last_used_step: i64) -> Option<i64> {
    let code = code.trim();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secret = BASE32_NOPAD.decode(secret_b32.as_bytes()).ok()?;
    let mut matched = None;
    // every candidate is compared, so the time taken does not depend on which one matched
    for step in (now_step - WINDOW)..=(now_step + WINDOW) {
        if step < 0 {
            continue;
        }
        let expect = format!(
            "{:0width$}",
            hotp(&secret, step as u64, DIGITS),
            width = DIGITS as usize
        );
        if constant_time_eq(&expect, code) && step > last_used_step {
            matched = Some(step);
        }
    }
    matched
}

/// `otpauth://` URI that authenticator apps read from a QR code.
pub fn otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={secret_b32}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}",
        percent(issuer),
        percent(account),
        percent(issuer)
    )
}

fn percent(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn recovery_alphabet() -> Encoding {
    let mut spec = Specification::new();
    // 32 distinct symbols (5 bits each) without i, l, o and 1, which are easy to misread
    spec.symbols.push_str(RECOVERY_ALPHABET);
    spec.encoding().expect("valid alphabet")
}

/// Recovery codes: `xxxx-xxxx-xxxx-xxxx`, 80 bits each (so a plain SHA-256 is enough to store).
pub fn generate_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODE_COUNT)
        .map(|_| {
            let mut b = [0u8; 10];
            rand::rngs::OsRng.fill_bytes(&mut b);
            let raw = recovery_alphabet().encode(&b); // 16 chars
            format!(
                "{}-{}-{}-{}",
                &raw[0..4],
                &raw[4..8],
                &raw[8..12],
                &raw[12..16]
            )
        })
        .collect()
}

/// What is stored for a recovery code: the SHA-256 of the code without dashes, lower-cased, so
/// a user can type it with or without them.
pub fn hash_recovery_code(code: &str) -> String {
    use sha2::{Digest, Sha256};
    let norm: String = code
        .chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .flat_map(char::to_lowercase)
        .collect();
    hex::encode(Sha256::digest(norm.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 appendix B, SHA-1, secret "12345678901234567890", 8 digits
    #[test]
    fn matches_the_rfc_6238_test_vectors() {
        let secret = b"12345678901234567890";
        for (t, expected) in [
            (59i64, 94_287_082u32),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ] {
            assert_eq!(hotp(secret, step_at(t) as u64, 8), expected, "T={t}");
        }
    }

    // RFC 4226 appendix D, counters 0..2
    #[test]
    fn matches_the_rfc_4226_vectors() {
        let secret = b"12345678901234567890";
        assert_eq!(hotp(secret, 0, 6), 755_224);
        assert_eq!(hotp(secret, 1, 6), 287_082);
        assert_eq!(hotp(secret, 2, 6), 359_152);
    }

    #[test]
    fn verify_accepts_the_window_refuses_outside_and_refuses_replay() {
        let secret = BASE32_NOPAD.encode(b"12345678901234567890");
        let at = |step: i64| format!("{:06}", hotp(b"12345678901234567890", step as u64, 6));
        let now = 1000;
        assert_eq!(verify(&secret, &at(now), now, 0), Some(now));
        assert_eq!(verify(&secret, &at(now - 1), now, 0), Some(now - 1));
        assert_eq!(verify(&secret, &at(now + 1), now, 0), Some(now + 1));
        assert_eq!(verify(&secret, &at(now - 2), now, 0), None);
        assert_eq!(verify(&secret, &at(now + 2), now, 0), None);
        // replay: the same step again, or an older one, is refused once a step has been used
        assert_eq!(verify(&secret, &at(now), now, now), None);
        assert_eq!(verify(&secret, &at(now - 1), now, now), None);
        assert_eq!(verify(&secret, &at(now + 1), now, now), Some(now + 1));
        // malformed input
        for bad in ["", "12345", "1234567", "12345a", "      "] {
            assert_eq!(verify(&secret, bad, now, 0), None, "{bad:?}");
        }
        assert_eq!(verify("!!not base32!!", &at(now), now, 0), None);
    }

    #[test]
    fn secrets_and_uris_have_the_expected_shape() {
        let s = generate_secret();
        assert_eq!(s.len(), 32);
        assert_eq!(BASE32_NOPAD.decode(s.as_bytes()).unwrap().len(), 20);
        assert_ne!(s, generate_secret());
        let uri = otpauth_uri("girust", "al ice@x.org", &s);
        assert!(
            uri.starts_with("otpauth://totp/girust:al%20ice%40x.org?secret="),
            "{uri}"
        );
        assert!(uri.contains("&issuer=girust&algorithm=SHA1&digits=6&period=30"));
    }

    #[test]
    fn the_recovery_alphabet_is_32_distinct_symbols() {
        let set: std::collections::HashSet<_> = RECOVERY_ALPHABET.chars().collect();
        assert_eq!((RECOVERY_ALPHABET.len(), set.len()), (32, 32));
    }

    #[test]
    fn recovery_codes_are_distinct_well_formed_and_hash_independent_of_formatting() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        let set: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(set.len(), codes.len());
        for c in &codes {
            assert_eq!(c.len(), 19, "{c}");
            assert_eq!(c.matches('-').count(), 3);
        }
        let c = &codes[0];
        assert_eq!(
            hash_recovery_code(c),
            hash_recovery_code(&c.replace('-', "").to_uppercase())
        );
        assert_ne!(hash_recovery_code(c), hash_recovery_code(&codes[1]));
    }
}
