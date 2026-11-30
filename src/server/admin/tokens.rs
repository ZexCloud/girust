use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};

use crate::auth::RequireAdmin;
use crate::server::AppState;
use crate::server::dto::{
    NamespaceGrantResponse, PaginationParams, RepoGrantResponse, TokenResponse, TokenScopeResponse,
};
use crate::server::response::{
    ApiError, ApiResponse, DEFAULT_PAGE_SIZE, PaginatedResponse, paginate,
};
use crate::types::Token;

pub async fn list_tokens(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Query(params): Query<PaginationParams>,
) -> impl IntoResponse {
    let cursor = params.cursor.as_deref().unwrap_or("");

    let tokens = state
        .store
        .list_tokens(cursor, DEFAULT_PAGE_SIZE + 1)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to list tokens"))?;

    let (tokens, next_cursor, has_more) =
        paginate(tokens, DEFAULT_PAGE_SIZE as usize, |t| t.id.clone());

    let mut responses: Vec<TokenResponse> = Vec::with_capacity(tokens.len());
    for t in tokens {
        responses.push(token_to_response(&state, t).await?);
    }

    Ok::<_, ApiError>(Json(PaginatedResponse::new(
        responses,
        next_cursor,
        has_more,
    )))
}

pub async fn get_token(
    _admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let token = state
        .store
        .get_token_by_id(&id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to get token"))?
        .ok_or_else(|| ApiError::not_found("Token not found"))?;

    let response = token_to_response(&state, token).await?;

    Ok::<_, ApiError>(Json(ApiResponse::success(response)))
}

pub async fn delete_token(
    admin: RequireAdmin,
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let token = state
        .store
        .get_token_by_id(&id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to get token"))?
        .ok_or_else(|| ApiError::not_found("Token not found"))?;

    if token.id == admin.token.id {
        return Err(ApiError::bad_request("Cannot delete current token"));
    }

    state
        .store
        .delete_token(&token.id)
        .await
        .map_err(|e| ApiError::from_store(e, "Failed to delete token"))?;

    Ok::<_, ApiError>(StatusCode::NO_CONTENT)
}

pub async fn token_to_response(
    state: &Arc<AppState>,
    token: Token,
) -> Result<TokenResponse, ApiError> {
    let mut response = TokenResponse {
        id: token.id,
        is_admin: token.is_admin,
        principal_id: token.principal_id.clone(),
        created_at: token.created_at,
        expires_at: token.expires_at,
        last_used_at: token.last_used_at,
        namespace_grants: Vec::new(),
        repo_grants: Vec::new(),
        scope: match (token.scope_repo_id, token.scope) {
            (Some(repo_id), Some(scope)) => Some(TokenScopeResponse {
                repo_id,
                allow: scope.to_strings(),
            }),
            _ => None,
        },
    };

    if !token.is_admin {
        if let Some(principal_id) = &token.principal_id {
            let ns_grants = state
                .store
                .list_principal_namespace_grants(principal_id)
                .await
                .map_err(|e| ApiError::from_store(e, "Failed to list namespace grants"))?;

            response.namespace_grants = ns_grants
                .into_iter()
                .map(|g| NamespaceGrantResponse {
                    namespace_id: g.namespace_id,
                    allow: g.allow_bits.to_strings(),
                    deny: g.deny_bits.to_strings(),
                })
                .collect();

            let repo_grants = state
                .store
                .list_principal_repo_grants(principal_id)
                .await
                .map_err(|e| ApiError::from_store(e, "Failed to list repo grants"))?;

            response.repo_grants = repo_grants
                .into_iter()
                .map(|g| RepoGrantResponse {
                    repo_id: g.repo_id,
                    allow: g.allow_bits.to_strings(),
                    deny: g.deny_bits.to_strings(),
                })
                .collect();
        }
    }

    Ok(response)
}
