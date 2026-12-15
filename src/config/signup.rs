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

pub const EMAIL_VERIFICATION_ENV: &str = "GIRUST_EMAIL_VERIFICATION";

/// What the server does about the email address of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailVerification {
    /// Never asks anyone to confirm an address. The default (it needs no mail setup).
    #[default]
    Off,
    /// Sends a confirmation link at sign-up and when the address changes; the account works
    /// either way, and the app nudges the person to confirm.
    Optional,
    /// A new account cannot sign in until its address is confirmed (administrators are exempt,
    /// so switching this on cannot lock you out). Needs mail delivery.
    Required,
}

impl EmailVerification {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Optional => "optional",
            Self::Required => "required",
        }
    }

    /// Does the server send confirmation mails at all?
    #[must_use]
    pub fn sends_mail(self) -> bool {
        self != Self::Off
    }
}

impl FromStr for EmailVerification {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Ok(Self::Off),
            "optional" => Ok(Self::Optional),
            "required" => Ok(Self::Required),
            other => Err(format!(
                "email_verification must be \"off\", \"optional\" or \"required\" (got {other:?})"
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
    fn email_verification_parses_three_modes_and_refuses_anything_else() {
        assert_eq!("off".parse(), Ok(EmailVerification::Off));
        assert_eq!("Optional".parse(), Ok(EmailVerification::Optional));
        assert_eq!(" required ".parse(), Ok(EmailVerification::Required));
        assert!("on".parse::<EmailVerification>().is_err());
        assert!("".parse::<EmailVerification>().is_err());
        assert_eq!(EmailVerification::default(), EmailVerification::Off);
        assert!(!EmailVerification::Off.sends_mail() && EmailVerification::Required.sends_mail());
        for m in [
            EmailVerification::Off,
            EmailVerification::Optional,
            EmailVerification::Required,
        ] {
            assert_eq!(m.as_str().parse(), Ok(m));
        }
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
