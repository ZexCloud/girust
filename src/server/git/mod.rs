pub mod auth;
pub(crate) mod handlers;
pub mod process;

use std::sync::Arc;

use axum::{
    Router,
    routing::{get, post},
};

use super::lfs::lfs_router;
use crate::server::AppState;

pub fn git_router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/{namespace}/{repo}/info/refs", get(handlers::info_refs))
        .route(
            "/{namespace}/{repo}/git-upload-pack",
            post(handlers::git_upload_pack),
        )
        .route(
            "/{namespace}/{repo}/git-receive-pack",
            post(handlers::git_receive_pack),
        )
        .nest("/{namespace}/{repo}/info/lfs", lfs_router())
}
