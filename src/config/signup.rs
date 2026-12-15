//! Who may create an account.

use std::str::FromStr;

use serde::Deserialize;

pub const SIGNUP_ENV: &str = "GIRUST_SIGNUP";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignupMode {
    /// Only an administrator creates accounts. The default.
    #[default]
    Closed,
    /// Anyone can register with a username, email and password.
    Open,
}

impl SignupMode {
    #[must_use]
    pub fn is_open(self) -> bool {
        self == Self::Open
    }
}

impl FromStr for SignupMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "closed" => Ok(Self::Closed),
            "open" => Ok(Self::Open),
            other => Err(format!(
                "signup must be \"closed\" or \"open\" (got {other:?})"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_modes_and_refuses_anything_else() {
        assert_eq!("closed".parse(), Ok(SignupMode::Closed));
        assert_eq!(" Open ".parse(), Ok(SignupMode::Open));
        assert!("yes".parse::<SignupMode>().is_err());
        assert!("".parse::<SignupMode>().is_err());
        assert_eq!(SignupMode::default(), SignupMode::Closed);
    }

    #[test]
    fn toml_uses_lowercase_names_and_rejects_typos() {
        #[derive(Deserialize)]
        struct T {
            signup: SignupMode,
        }
        assert_eq!(
            toml::from_str::<T>("signup = \"open\"").unwrap().signup,
            SignupMode::Open
        );
        assert!(toml::from_str::<T>("signup = \"Open\"").is_err());
        assert!(toml::from_str::<T>("signup = true").is_err());
    }
}
