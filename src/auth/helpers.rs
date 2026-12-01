use std::sync::Arc;

use jiff::Timestamp;

use super::{TokenGenerator, parse_token};
use crate::server::AppState;
use crate::types::{Principal, Token};

#[derive(Debug)]
pub enum TokenValidationError {
    InvalidScheme,
    InvalidToken,
    TokenExpired,
    AdminTokenNotAllowed,
    /// The owner protects their API tokens with two-factor and this one is not unlocked.
    SecondFactorRequired,
    InternalError,
}

pub struct ValidatedToken {
    pub token: Token,
    pub principal: Option<Principal>,
}

/// Extracts a token string from a Basic auth header.
/// Expects format: Basic base64(x-token:actual_token)
pub fn extract_basic_auth_token(header: &str) -> Option<String> {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;

    let encoded = header.strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(encoded).ok()?;
    let credentials = String::from_utf8(decoded).ok()?;

    let (username, password) = credentials.split_once(':')?;

    if username != "x-token" {
        return None;
    }

    Some(password.to_string())
}

/// Validates a raw token string against the store.
/// Returns the validated token and associated user (if any).
/// Set `allow_admin` to false to reject admin tokens.
pub async fn validate_token(
    state: &Arc<AppState>,
    raw_token: &str,
    allow_admin: bool,
) -> Result<ValidatedToken, TokenValidationError> {
    validate_token_with(state, raw_token, allow_admin, true).await
}

/// Like [`validate_token`] but without the two-factor token policy. Only for the endpoint that
/// *unlocks* a token: a locked token has to be able to present itself there.
pub async fn validate_token_ungated(
    state: &Arc<AppState>,
    raw_token: &str,
) -> Result<ValidatedToken, TokenValidationError> {
    validate_token_with(state, raw_token, false, false).await
}

async fn validate_token_with(
    state: &Arc<AppState>,
    raw_token: &str,
    allow_admin: bool,
    apply_two_factor_policy: bool,
) -> Result<ValidatedToken, TokenValidationError> {
    let (lookup, _secret) =
        parse_token(raw_token).map_err(|_| TokenValidationError::InvalidToken)?;

    let token = state
        .store
        .get_token_by_lookup(&lookup)
        .await
        .map_err(|_| TokenValidationError::InternalError)?
        .ok_or(TokenValidationError::InvalidToken)?;

    let generator = TokenGenerator::new();
    if !generator
        .verify(raw_token, &token.token_hash)
        .map_err(|_| TokenValidationError::InternalError)?
    {
        return Err(TokenValidationError::InvalidToken);
    }

    if let Some(expires_at) = &token.expires_at
        && expires_at < &Timestamp::now()
    {
        return Err(TokenValidationError::TokenExpired);
    }

    if !allow_admin && token.is_admin {
        return Err(TokenValidationError::AdminTokenNotAllowed);
    }

    let principal = match &token.principal_id {
        Some(principal_id) => state
            .store
            .get_principal(principal_id)
            .await
            .map_err(|_| TokenValidationError::InternalError)?,
        None => None,
    };

    // Two-factor protection of API tokens: a user who switched it on has every token that is not a
    // login session refused until it was unlocked with a code, for a limited time. This is the one
    // place all of REST, git (and so LFS) and the content API validate tokens, so all are covered.
    if apply_two_factor_policy && let Some(principal_id) = &token.principal_id {
        let gate = state
            .store
            .token_gate_state(&token.id, principal_id)
            .await
            .map_err(|_| TokenValidationError::InternalError)?;
        if let Some(g) = gate
            && g.required
            && !g.is_login_session
            && g.unlocked_until
                .is_none_or(|until| until <= Timestamp::now())
        {
            return Err(TokenValidationError::SecondFactorRequired);
        }
    }

    if let Err(e) = state.store.update_token_last_used(&token.id).await {
        tracing::warn!("Failed to update token last_used_at: {e}");
    }

    Ok(ValidatedToken { token, principal })
}

/// Extracts token from Authorization header (Bearer or Basic).
/// Returns None if no auth header is present.
/// Returns Some(token_string) if auth header is present and valid format.
/// Returns Err if the auth scheme is unsupported.
pub fn extract_token_from_header(
    auth_header: Option<&str>,
) -> Result<Option<String>, TokenValidationError> {
    match auth_header {
        Some(header) if header.starts_with("Bearer ") => {
            Ok(Some(header.strip_prefix("Bearer ").unwrap().to_string()))
        }
        Some(header) if header.starts_with("Basic ") => extract_basic_auth_token(header)
            .ok_or(TokenValidationError::InvalidToken)
            .map(Some),
        Some(_) => Err(TokenValidationError::InvalidScheme),
        None => Ok(None),
    }
}
