//! Parsing and vetting of SSH public keys supplied by users.
//!
//! Accepts exactly one OpenSSH public key line (`<type> <base64> [comment]`). Private keys,
//! `authorized_keys` option prefixes, multi-line input, DSA and RSA keys under 2048 bits are
//! refused. The fingerprint is OpenSSH-style `SHA256:<base64>`, identical to `ssh-keygen -lf`.

use ssh_key::{Algorithm, HashAlg, PublicKey};

pub const MIN_RSA_BITS: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKey {
    /// e.g. `ssh-ed25519`
    pub key_type: String,
    /// `<type> <base64>` with the comment removed
    pub public_key: String,
    /// `SHA256:<base64>`
    pub fingerprint: String,
    pub comment: String,
}

pub fn parse_public_key(input: &str) -> Result<ParsedKey, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Key cannot be empty".into());
    }
    if input.contains("PRIVATE KEY") {
        return Err(
            "That looks like a PRIVATE key. Paste the public key (the .pub file) instead".into(),
        );
    }
    if input.lines().count() > 1 {
        return Err("Provide exactly one public key".into());
    }
    if input.len() > 16 * 1024 {
        return Err("Key is too long".into());
    }

    let key = PublicKey::from_openssh(input).map_err(|_| {
        "Not a valid OpenSSH public key (expected '<type> <base64> [comment]')".to_string()
    })?;

    match key.algorithm() {
        Algorithm::Ed25519
        | Algorithm::Ecdsa { .. }
        | Algorithm::SkEd25519
        | Algorithm::SkEcdsaSha2NistP256 => {}
        Algorithm::Rsa { .. } => {
            let bits = key
                .key_data()
                .rsa()
                .and_then(|rsa| rsa.n.as_positive_bytes())
                .map(rsa_bit_length)
                .ok_or_else(|| "Could not read the RSA key size".to_string())?;
            if bits < MIN_RSA_BITS {
                return Err(format!(
                    "RSA keys must be at least {MIN_RSA_BITS} bits (this one is {bits})"
                ));
            }
        }
        other => {
            return Err(format!(
                "Unsupported key type '{}'. Use ed25519, ECDSA or RSA (2048+ bits)",
                other.as_str()
            ));
        }
    }

    // "<type> <base64>" without the comment
    let openssh = key
        .to_openssh()
        .map_err(|_| "Could not encode the key".to_string())?;
    let public_key = openssh
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");

    Ok(ParsedKey {
        key_type: key.algorithm().as_str().to_string(),
        public_key,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        comment: key.comment().to_string(),
    })
}

/// Bit length of a big-endian positive integer (leading zero bits excluded).
fn rsa_bit_length(bytes: &[u8]) -> usize {
    let trimmed: &[u8] = match bytes.iter().position(|b| *b != 0) {
        Some(i) => &bytes[i..],
        None => return 0,
    };
    trimmed.len() * 8 - trimmed[0].leading_zeros() as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated with ssh-keygen; the fingerprints below come from `ssh-keygen -lf -E sha256`,
    // an independent implementation, so these tests check our output against OpenSSH itself.
    const ED: &str = include_str!("../../tests/fixtures/ssh/ed.pub");
    const EC: &str = include_str!("../../tests/fixtures/ssh/ec.pub");
    const RSA: &str = include_str!("../../tests/fixtures/ssh/rsa.pub");
    const WEAK: &str = include_str!("../../tests/fixtures/ssh/weak.pub");
    const ED_FP: &str = include_str!("../../tests/fixtures/ssh/ed.fingerprint");
    const EC_FP: &str = include_str!("../../tests/fixtures/ssh/ec.fingerprint");
    const RSA_FP: &str = include_str!("../../tests/fixtures/ssh/rsa.fingerprint");

    #[test]
    fn fingerprints_match_openssh() {
        for (key, fp, ty) in [
            (ED, ED_FP, "ssh-ed25519"),
            (EC, EC_FP, "ecdsa-sha2-nistp256"),
            (RSA, RSA_FP, "ssh-rsa"),
        ] {
            let parsed = parse_public_key(key).unwrap();
            assert_eq!(parsed.fingerprint, fp.trim());
            assert_eq!(parsed.key_type, ty);
        }
    }

    #[test]
    fn comment_is_stripped_from_the_stored_key_but_reported() {
        let parsed = parse_public_key(ED).unwrap();
        assert_eq!(parsed.comment, "ed@test");
        assert_eq!(parsed.public_key.split(' ').count(), 2);
        assert!(!parsed.public_key.contains("ed@test"));
        // the stored form parses again to the same fingerprint
        assert_eq!(
            parse_public_key(&parsed.public_key).unwrap().fingerprint,
            parsed.fingerprint
        );
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        let padded = format!("\n  {}  \n\n", ED.trim());
        assert_eq!(parse_public_key(&padded).unwrap().fingerprint, ED_FP.trim());
    }

    #[test]
    fn weak_rsa_is_refused() {
        let err = parse_public_key(WEAK).unwrap_err();
        assert!(err.contains("2048") && err.contains("1024"), "{err}");
    }

    #[test]
    fn private_keys_and_junk_are_refused() {
        let private =
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----";
        assert!(parse_public_key(private).unwrap_err().contains("PRIVATE"));
        assert!(parse_public_key("").is_err());
        assert!(parse_public_key("hello world").is_err());
        assert!(parse_public_key("ssh-ed25519 notbase64!!").is_err());
        // authorized_keys option prefixes are not accepted
        let with_options = format!("command=\"ls\" {}", ED.trim());
        assert!(parse_public_key(&with_options).is_err());
        // two keys at once
        let two = format!("{}\n{}", ED.trim(), EC.trim());
        assert!(parse_public_key(&two).unwrap_err().contains("exactly one"));
    }

    #[test]
    fn rsa_bit_length_ignores_leading_zeroes() {
        assert_eq!(rsa_bit_length(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(rsa_bit_length(&[0x01]), 1);
        assert_eq!(rsa_bit_length(&[0xff; 256]), 2048);
        assert_eq!(rsa_bit_length(&[0, 0]), 0);
    }
}
