//! # Girust
//!
//! A Git hosting server, usable both as a standalone binary and as a library.
//!
//! ## Library Usage
//!
//! ```toml
//! [dependencies]
//! girust = { version = "0.1", default-features = false }
//! ```
//!
//! ```rust,ignore
//! use std::sync::Arc;
//! use std::path::PathBuf;
//! use girust::server::{AppState, create_router};
//! use girust::store::SqliteStore;
//!
//! let store = SqliteStore::new(&PathBuf::from("./data/girust.db")).unwrap();
//! store.initialize().unwrap();
//!
//! let state = Arc::new(AppState::new(
//!     Arc::new(store),
//!     PathBuf::from("./data"),
//!     None,
//! ));
//! let router = create_router(state);
//! // Serve with axum...
//! ```
//!
//! ## Feature Flags
//!
//! - `cli` (default): Includes CLI module. Disable with `default-features = false`.

pub mod auth;
#[cfg(feature = "cli")]
pub mod cli;
pub mod config;
pub mod error;
pub mod hook;
pub mod lfs;
pub mod mail;
pub mod markdown;
pub mod server;
pub mod ssh;
pub mod store;
pub mod time;
pub mod types;
