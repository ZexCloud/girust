pub(crate) mod auth;
pub mod dto;
pub mod git_ops;
pub(crate) mod handlers;
pub mod languages;

use std::sync::Arc;

use axum::{
    Router,
    routing::{delete, get, patch, post, put},
};

use crate::server::AppState;

pub fn content_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/repos/{id}/refs", get(handlers::list_refs))
        .route("/repos/{id}/refs", post(handlers::create_ref_handler))
        .route(
            "/repos/{id}/refs/{type}/{*name}",
            patch(handlers::update_ref_handler),
        )
        .route(
            "/repos/{id}/refs/{type}/{*name}",
            delete(handlers::delete_ref_handler),
        )
        .route(
            "/repos/{id}/default-branch",
            put(handlers::set_default_branch_handler),
        )
        .route("/repos/{id}/commits", get(handlers::list_commits))
        .route("/repos/{id}/commits", post(handlers::create_multi_commit))
        .route(
            "/repos/{id}/commits/{sha}",
            get(handlers::get_commit_handler),
        )
        .route(
            "/repos/{id}/commits/{sha}/diff",
            get(handlers::get_commit_diff),
        )
        .route("/repos/{id}/compare/{spec}", get(handlers::compare_refs))
        .route("/repos/{id}/tree/{ref}", get(handlers::get_tree_root))
        .route(
            "/repos/{id}/tree/{ref}/{*path}",
            get(handlers::get_tree_handler),
        )
        .route(
            "/repos/{id}/blob/{ref}/{*path}",
            get(handlers::get_blob_enhanced)
                .put(handlers::put_blob)
                .delete(handlers::delete_blob),
        )
        .route(
            "/repos/{id}/upload/{ref}/{*path}",
            post(handlers::upload_blob),
        )
        .route("/repos/{id}/blame/{ref}/{*path}", get(handlers::get_blame))
        .route("/repos/{id}/archive/{ref}", get(handlers::get_archive))
        .route("/repos/{id}/readme", get(handlers::get_readme))
        .route("/repos/{id}/languages", get(handlers::get_languages))
        .route("/repos/{id}/search", get(handlers::search_paths_handler))
}
