use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// A storage backend failure that has no more specific kind. Backend-neutral on purpose:
    /// the SQLite backend converts `rusqlite::Error` into the specific variants below where it
    /// can, and boxes the rest here.
    #[error("database error: {0}")]
    Database(Box<dyn std::error::Error + Send + Sync>),

    /// The operation referenced a record that does not exist (a foreign-key violation).
    #[error("referenced record does not exist")]
    ForeignKey,

    /// The database is temporarily unable to take the operation (lock contention).
    #[error("database busy")]
    Busy,

    #[error("not found")]
    NotFound,

    #[error("already exists")]
    AlreadyExists,

    #[error("token lookup collision")]
    TokenLookupCollision,

    #[error("cannot grant permissions to primary namespace owner")]
    PrimaryNamespaceGrant,

    #[error("limit exceeded: {0}")]
    LimitExceeded(String),

    #[error("migration error: {0}")]
    Migration(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid configuration: {0}")]
    Config(String),

    #[error("unauthorized")]
    Unauthorized,

    #[error("forbidden")]
    Forbidden,

    #[error("invalid token format")]
    InvalidTokenFormat,

    #[error("token expired")]
    TokenExpired,

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("invalid permission: {0}")]
    InvalidPermission(String),
}

impl Error {
    /// Wraps any backend error as a generic database failure.
    pub fn database(e: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::Database(Box::new(e))
    }
}

pub type Result<T> = std::result::Result<T, Error>;
