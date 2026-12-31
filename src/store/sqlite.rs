use std::path::Path;
use std::time::Duration;

use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;

use super::BlockingStore;
use super::pool::{Pool, PooledConn};
use crate::error::{Error, Result};
use crate::types::*;

pub struct SqliteStore {
    pool: Pool,
}

/// How long a connection waits for another connection's write lock before giving up.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Default pool size: one connection per core, but at least 2 and at most 8.
/// Override with `GIRUST_DB_POOL_SIZE`.
fn default_pool_size() -> usize {
    if let Some(n) = std::env::var("GIRUST_DB_POOL_SIZE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|n| (1..=64).contains(n))
    {
        return n;
    }
    std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(2, 8)
}

/// Makes the database file (and its WAL files, if they exist) private to the owner (Unix).
fn restrict_db_files(db: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if !db.exists() {
            // created private from the start, so there is no moment when it is readable by others
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(db)
                .map_err(Error::from)?;
        }
        let name = db
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        // the copies taken before a migration hold the same data
        let backups: Vec<String> = std::fs::read_dir(db.parent().unwrap_or(Path::new(".")))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|f| f.starts_with(&format!("{name}.pre-migration-")))
            .collect();
        let suffixes = ["", "-wal", "-shm"].map(String::from).into_iter().chain(
            backups
                .iter()
                .map(|b| b.trim_start_matches(name.as_str()).to_string()),
        );
        for suffix in suffixes {
            let p = db.with_file_name(format!("{name}{suffix}"));
            if let Ok(m) = std::fs::metadata(&p)
                && m.permissions().mode() & 0o077 != 0
            {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
                    .map_err(Error::from)?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db;
    Ok(())
}

impl SqliteStore {
    pub fn new<P: AsRef<Path>>(db_path: P) -> Result<Self> {
        Self::with_pool_size(db_path, default_pool_size())
    }

    /// Opens the database with `pool_size` connections (WAL mode, foreign keys on, busy timeout).
    ///
    /// The database holds password hashes, so its files are made readable by their owner only: a
    /// new file is created that way, and one that was created with a looser mode (an operator's
    /// umask) is tightened.
    pub fn with_pool_size<P: AsRef<Path>>(db_path: P, pool_size: usize) -> Result<Self> {
        restrict_db_files(db_path.as_ref())?;
        let pool_size = pool_size.max(1);
        let mut connections = Vec::with_capacity(pool_size);
        for i in 0..pool_size {
            let conn = Connection::open(db_path.as_ref())?;
            // per-connection settings: every pooled connection needs them
            conn.pragma_update(None, "foreign_keys", "ON")?;
            conn.busy_timeout(BUSY_TIMEOUT)?;
            if i == 0 {
                // the journal mode is stored in the database file; setting it once is enough
                conn.pragma_update(None, "journal_mode", "WAL")?;
            }
            connections.push(conn);
        }
        Ok(Self {
            pool: Pool::new(connections),
        })
    }

    /// Number of pooled connections.
    #[must_use]
    pub fn pool_size(&self) -> usize {
        self.pool.size()
    }

    fn conn(&self) -> PooledConn<'_> {
        self.pool.get()
    }
}

/// Starts a write transaction that takes the write lock immediately.
///
/// With several connections a deferred transaction (read first, then write) can fail with
/// SQLITE_BUSY when another writer commits in between and the lock cannot be upgraded.
/// `IMMEDIATE` queues behind the other writer (honouring the busy timeout) instead.
fn begin_write(conn: &mut Connection) -> rusqlite::Result<rusqlite::Transaction<'_>> {
    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
}

fn parse_datetime(s: &str) -> Timestamp {
    crate::time::from_db(s).unwrap_or_else(|e| {
        tracing::error!("Invalid datetime in database: '{}' - {}", s, e);
        Timestamp::now()
    })
}

fn format_datetime(dt: &Timestamp) -> String {
    crate::time::to_db(dt)
}

const TOKEN_COLUMNS: &str = "id, token_hash, token_lookup, is_admin, principal_id, created_at, expires_at, last_used_at, scope_repo_id, scope_bits";

fn row_to_token(row: &rusqlite::Row<'_>) -> rusqlite::Result<Token> {
    Ok(Token {
        id: row.get(0)?,
        token_hash: row.get(1)?,
        token_lookup: row.get(2)?,
        is_admin: row.get(3)?,
        principal_id: row.get(4)?,
        created_at: parse_datetime(&row.get::<_, String>(5)?),
        expires_at: row.get::<_, Option<String>>(6)?.map(|s| parse_datetime(&s)),
        last_used_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
        scope_repo_id: row.get(8)?,
        scope: row.get::<_, Option<i64>>(9)?.map(Permission::from),
    })
}

const USER_COLUMNS: &str = "id, principal_id, username, email, display_name, password_hash, is_active, is_admin, failed_login_count, locked_until, last_login_at, created_at, updated_at, email_verified";

fn row_to_user(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        principal_id: row.get(1)?,
        username: row.get(2)?,
        email: row.get(3)?,
        display_name: row.get(4)?,
        password_hash: row.get(5)?,
        is_active: row.get(6)?,
        is_admin: row.get(7)?,
        failed_login_count: row.get(8)?,
        locked_until: row.get::<_, Option<String>>(9)?.map(|s| parse_datetime(&s)),
        last_login_at: row
            .get::<_, Option<String>>(10)?
            .map(|s| parse_datetime(&s)),
        created_at: parse_datetime(&row.get::<_, String>(11)?),
        updated_at: parse_datetime(&row.get::<_, String>(12)?),
        email_verified: row.get(13)?,
    })
}

fn row_to_passkey(row: &rusqlite::Row<'_>) -> rusqlite::Result<PasskeyRecord> {
    Ok(PasskeyRecord {
        id: row.get(0)?,
        user_id: row.get(1)?,
        credential_id: row.get(2)?,
        name: row.get(3)?,
        passkey_json: row.get(4)?,
        created_at: parse_datetime(&row.get::<_, String>(5)?),
        last_used_at: row.get::<_, Option<String>>(6)?.map(|s| parse_datetime(&s)),
    })
}

const SSH_KEY_COLUMNS: &str = "id, user_id, title, key_type, public_key, fingerprint_sha256, created_at, last_used_at, expires_at, scope_repo_id, scope_bits";

fn row_to_ssh_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<SshKey> {
    Ok(SshKey {
        id: row.get(0)?,
        user_id: row.get(1)?,
        title: row.get(2)?,
        key_type: row.get(3)?,
        public_key: row.get(4)?,
        fingerprint_sha256: row.get(5)?,
        created_at: parse_datetime(&row.get::<_, String>(6)?),
        last_used_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
        expires_at: row.get::<_, Option<String>>(8)?.map(|s| parse_datetime(&s)),
        scope_repo_id: row.get(9)?,
        scope: row.get::<_, Option<i64>>(10)?.map(Permission::from),
    })
}

/// Classifies SQLite failures into backend-neutral error kinds, so nothing outside this file
/// needs to know about `rusqlite`:
/// * UNIQUE / PRIMARY KEY violations -> `AlreadyExists`
/// * FOREIGN KEY violations -> `ForeignKey`
/// * lock contention that outlasted the busy timeout -> `Busy`
/// * everything else (including NOT NULL / CHECK violations, which are bugs) -> `Database`
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode;
        use rusqlite::ffi;
        if let rusqlite::Error::SqliteFailure(err, _) = &e {
            match err.code {
                ErrorCode::ConstraintViolation => match err.extended_code {
                    ffi::SQLITE_CONSTRAINT_UNIQUE | ffi::SQLITE_CONSTRAINT_PRIMARYKEY => {
                        return Error::AlreadyExists;
                    }
                    ffi::SQLITE_CONSTRAINT_FOREIGNKEY => return Error::ForeignKey,
                    _ => {}
                },
                ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => return Error::Busy,
                _ => {}
            }
        }
        Error::database(e)
    }
}

/// Kept for readability at the call sites that insert rows with unique constraints.
fn unique_to_exists(e: rusqlite::Error) -> Error {
    Error::from(e)
}

impl BlockingStore for SqliteStore {
    fn initialize(&self) -> Result<()> {
        self.initialize_with_extensions(&[])
    }

    fn initialize_with_extensions(&self, extensions: &[&str]) -> Result<()> {
        let mut conn = self.conn();
        super::migrations::run(&mut conn)?;
        for extension in extensions {
            conn.execute_batch(extension)?;
        }
        Ok(())
    }

    // Namespace operations

    fn create_namespace(&self, ns: &Namespace) -> Result<()> {
        self.conn().execute(
            "INSERT INTO namespaces (id, name, created_at, repo_limit, storage_limit_bytes, external_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ns.id,
                ns.name,
                format_datetime(&ns.created_at),
                ns.repo_limit,
                ns.storage_limit_bytes,
                ns.external_id,
            ],
        )?;
        Ok(())
    }

    fn get_namespace(&self, id: &str) -> Result<Option<Namespace>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, name, created_at, repo_limit, storage_limit_bytes, external_id
             FROM namespaces WHERE id = ?1",
            params![id],
            |row| {
                Ok(Namespace {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    created_at: parse_datetime(&row.get::<_, String>(2)?),
                    repo_limit: row.get(3)?,
                    storage_limit_bytes: row.get(4)?,
                    external_id: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn get_namespace_by_name(&self, name: &str) -> Result<Option<Namespace>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, name, created_at, repo_limit, storage_limit_bytes, external_id
             FROM namespaces WHERE name = ?1",
            params![name],
            |row| {
                Ok(Namespace {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    created_at: parse_datetime(&row.get::<_, String>(2)?),
                    repo_limit: row.get(3)?,
                    storage_limit_bytes: row.get(4)?,
                    external_id: row.get(5)?,
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_namespaces(&self, cursor: &str, limit: i32) -> Result<Vec<Namespace>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, name, created_at, repo_limit, storage_limit_bytes, external_id
             FROM namespaces WHERE id > ?1 ORDER BY id LIMIT ?2",
        )?;

        let rows = stmt.query_map(params![cursor, limit], |row| {
            Ok(Namespace {
                id: row.get(0)?,
                name: row.get(1)?,
                created_at: parse_datetime(&row.get::<_, String>(2)?),
                repo_limit: row.get(3)?,
                storage_limit_bytes: row.get(4)?,
                external_id: row.get(5)?,
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn update_namespace(&self, ns: &Namespace) -> Result<()> {
        let rows = self.conn().execute(
            "UPDATE namespaces SET name = ?1, repo_limit = ?2, storage_limit_bytes = ?3 WHERE id = ?4",
            params![ns.name, ns.repo_limit, ns.storage_limit_bytes, ns.id],
        )?;

        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn delete_namespace(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn()
            .execute("DELETE FROM namespaces WHERE id = ?1", params![id])?;
        Ok(rows > 0)
    }

    // Principal operations

    fn create_principal(&self, principal: &Principal) -> Result<()> {
        self.conn().execute(
            "INSERT INTO principals (id, primary_namespace_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                principal.id,
                principal.primary_namespace_id,
                format_datetime(&principal.created_at),
                format_datetime(&principal.updated_at),
            ],
        )?;
        Ok(())
    }

    fn get_principal(&self, id: &str) -> Result<Option<Principal>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, primary_namespace_id, created_at, updated_at FROM principals WHERE id = ?1",
            params![id],
            |row| {
                Ok(Principal {
                    id: row.get(0)?,
                    primary_namespace_id: row.get(1)?,
                    created_at: parse_datetime(&row.get::<_, String>(2)?),
                    updated_at: parse_datetime(&row.get::<_, String>(3)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn get_principal_by_primary_namespace_id(
        &self,
        namespace_id: &str,
    ) -> Result<Option<Principal>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, primary_namespace_id, created_at, updated_at
             FROM principals WHERE primary_namespace_id = ?1",
            params![namespace_id],
            |row| {
                Ok(Principal {
                    id: row.get(0)?,
                    primary_namespace_id: row.get(1)?,
                    created_at: parse_datetime(&row.get::<_, String>(2)?),
                    updated_at: parse_datetime(&row.get::<_, String>(3)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_principals(&self, cursor: &str, limit: i32) -> Result<Vec<Principal>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, primary_namespace_id, created_at, updated_at
             FROM principals WHERE id > ?1 ORDER BY id LIMIT ?2",
        )?;

        let rows = stmt.query_map(params![cursor, limit], |row| {
            Ok(Principal {
                id: row.get(0)?,
                primary_namespace_id: row.get(1)?,
                created_at: parse_datetime(&row.get::<_, String>(2)?),
                updated_at: parse_datetime(&row.get::<_, String>(3)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn update_principal(&self, principal: &Principal) -> Result<()> {
        let rows = self.conn().execute(
            "UPDATE principals SET primary_namespace_id = ?1, updated_at = ?2 WHERE id = ?3",
            params![
                principal.primary_namespace_id,
                format_datetime(&principal.updated_at),
                principal.id
            ],
        )?;

        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn delete_principal(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn()
            .execute("DELETE FROM principals WHERE id = ?1", params![id])?;
        Ok(rows > 0)
    }

    // Token operations

    fn create_token(&self, token: &Token) -> Result<()> {
        let result = self.conn().execute(
            "INSERT INTO tokens (id, token_hash, token_lookup, is_admin, principal_id, created_at, expires_at, scope_repo_id, scope_bits)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                token.id,
                token.token_hash,
                token.token_lookup,
                token.is_admin,
                token.principal_id,
                format_datetime(&token.created_at),
                token.expires_at.as_ref().map(format_datetime),
                token.scope_repo_id,
                token.scope.map(i64::from),
            ],
        );

        match result {
            Ok(_) => Ok(()),
            // only a UNIQUE clash (the 8-character lookup id) is a collision worth retrying;
            // e.g. a foreign-key failure must not be reported as one
            Err(e) => Err(match Error::from(e) {
                Error::AlreadyExists => Error::TokenLookupCollision,
                other => other,
            }),
        }
    }

    fn get_token_by_id(&self, id: &str) -> Result<Option<Token>> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {TOKEN_COLUMNS} FROM tokens WHERE id = ?1"),
            params![id],
            row_to_token,
        )
        .optional()
        .map_err(Error::from)
    }

    fn get_token_by_lookup(&self, lookup: &str) -> Result<Option<Token>> {
        let conn = self.conn();
        conn.query_row(
            &format!("SELECT {TOKEN_COLUMNS} FROM tokens WHERE token_lookup = ?1"),
            params![lookup],
            row_to_token,
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_tokens(&self, cursor: &str, limit: i32) -> Result<Vec<Token>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {TOKEN_COLUMNS} FROM tokens WHERE id > ?1 ORDER BY id LIMIT ?2"
        ))?;

        let rows = stmt.query_map(params![cursor, limit], row_to_token)?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn list_principal_tokens(&self, principal_id: &str) -> Result<Vec<Token>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {TOKEN_COLUMNS} FROM tokens WHERE principal_id = ?1 ORDER BY created_at DESC"
        ))?;

        let rows = stmt.query_map(params![principal_id], row_to_token)?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn delete_token(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn()
            .execute("DELETE FROM tokens WHERE id = ?1", params![id])?;
        Ok(rows > 0)
    }

    fn update_token_last_used(&self, id: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE tokens SET last_used_at = ?1 WHERE id = ?2",
            params![format_datetime(&Timestamp::now()), id],
        )?;
        Ok(())
    }

    // Repo operations

    fn create_repo(&self, repo: &Repo) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;

        let limit: Option<i64> = tx
            .query_row(
                "SELECT repo_limit FROM namespaces WHERE id = ?1",
                params![repo.namespace_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        if let Some(limit) = limit {
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM repos WHERE namespace_id = ?1",
                params![repo.namespace_id],
                |row| row.get(0),
            )?;
            if count >= limit {
                return Err(Error::LimitExceeded(format!(
                    "this namespace is limited to {limit} repositories"
                )));
            }
        }

        tx.execute(
            "INSERT INTO repos (id, namespace_id, name, description, public, folder_id, size_bytes, last_push_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                repo.id,
                repo.namespace_id,
                repo.name,
                repo.description,
                repo.public,
                repo.folder_id,
                repo.size_bytes,
                repo.last_push_at.as_ref().map(format_datetime),
                format_datetime(&repo.created_at),
                format_datetime(&repo.updated_at),
            ],
        )?;
        for (name, color, description) in crate::store::DEFAULT_LABELS {
            tx.execute(
                "INSERT INTO labels (id, repo_id, name, color, description, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    uuid::Uuid::new_v4().to_string(),
                    repo.id,
                    name,
                    color,
                    description,
                    format_datetime(&repo.created_at),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn namespace_storage_used(&self, namespace_id: &str) -> Result<i64> {
        // git data (as recorded after each push) plus the LFS objects of the namespace's repos
        self.conn()
            .query_row(
                "SELECT
                   COALESCE((SELECT SUM(size_bytes) FROM repos WHERE namespace_id = ?1), 0)
                 + COALESCE((SELECT SUM(l.size) FROM lfs_objects l
                             JOIN repos r ON r.id = l.repo_id
                             WHERE r.namespace_id = ?1), 0)",
                params![namespace_id],
                |row| row.get(0),
            )
            .map_err(Error::from)
    }

    fn get_repo(&self, namespace_id: &str, name: &str) -> Result<Option<Repo>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, namespace_id, name, description, public, folder_id, size_bytes, last_push_at, created_at, updated_at, EXISTS(SELECT 1 FROM repo_takedowns t WHERE t.repo_id = repos.id)
             FROM repos WHERE namespace_id = ?1 AND name = ?2",
            params![namespace_id, name],
            |row| {
                Ok(Repo {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    public: row.get(4)?,
                    taken_down: row.get(10)?,
                    folder_id: row.get(5)?,
                    size_bytes: row.get(6)?,
                    last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                    created_at: parse_datetime(&row.get::<_, String>(8)?),
                    updated_at: parse_datetime(&row.get::<_, String>(9)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn get_repo_by_id(&self, id: &str) -> Result<Option<Repo>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, namespace_id, name, description, public, folder_id, size_bytes, last_push_at, created_at, updated_at, EXISTS(SELECT 1 FROM repo_takedowns t WHERE t.repo_id = repos.id)
             FROM repos WHERE id = ?1",
            params![id],
            |row| {
                Ok(Repo {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    public: row.get(4)?,
                    taken_down: row.get(10)?,
                    folder_id: row.get(5)?,
                    size_bytes: row.get(6)?,
                    last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                    created_at: parse_datetime(&row.get::<_, String>(8)?),
                    updated_at: parse_datetime(&row.get::<_, String>(9)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_public_repos(
        &self,
        query: &str,
        cursor: &str,
        limit: i32,
    ) -> Result<Vec<(Repo, String, String)>> {
        let conn = self.conn();
        // keyset pagination on (activity, id); the cursor is "<activity>\t<id>"
        let (c_key, c_id) = cursor.split_once('\t').unwrap_or(("", ""));
        let like = if query.is_empty() {
            "%".to_string()
        } else {
            let esc = query
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{esc}%")
        };
        let mut stmt = conn.prepare(
            "SELECT r.id, r.namespace_id, r.name, r.description, r.public, r.folder_id, r.size_bytes,
                    r.last_push_at, r.created_at, r.updated_at, n.name,
                    COALESCE(r.last_push_at, r.created_at) AS activity
             FROM repos r JOIN namespaces n ON n.id = r.namespace_id
             WHERE r.public = 1
               AND NOT EXISTS (SELECT 1 FROM repo_takedowns t WHERE t.repo_id = r.id)
               AND (?1 = '%' OR r.name LIKE ?1 ESCAPE '\\' OR n.name LIKE ?1 ESCAPE '\\'
                    OR COALESCE(r.description, '') LIKE ?1 ESCAPE '\\')
               AND (?2 = '' OR COALESCE(r.last_push_at, r.created_at) < ?2
                    OR (COALESCE(r.last_push_at, r.created_at) = ?2 AND r.id > ?3))
             ORDER BY activity DESC, r.id ASC LIMIT ?4",
        )?;
        let rows = stmt.query_map(params![like, c_key, c_id, limit], |row| {
            Ok((
                Repo {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    public: row.get(4)?,
                    taken_down: false,
                    folder_id: row.get(5)?,
                    size_bytes: row.get(6)?,
                    last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                    created_at: parse_datetime(&row.get::<_, String>(8)?),
                    updated_at: parse_datetime(&row.get::<_, String>(9)?),
                },
                row.get::<_, String>(10)?,
                row.get::<_, String>(11)?,
            ))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn list_repos(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Repo>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, namespace_id, name, description, public, folder_id, size_bytes, last_push_at, created_at, updated_at, EXISTS(SELECT 1 FROM repo_takedowns t WHERE t.repo_id = repos.id)
             FROM repos WHERE namespace_id = ?1 AND name > ?2 ORDER BY name LIMIT ?3",
        )?;

        let rows = stmt.query_map(params![namespace_id, cursor, limit], |row| {
            Ok(Repo {
                id: row.get(0)?,
                namespace_id: row.get(1)?,
                name: row.get(2)?,
                description: row.get(3)?,
                public: row.get(4)?,
                taken_down: row.get(10)?,
                folder_id: row.get(5)?,
                size_bytes: row.get(6)?,
                last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                created_at: parse_datetime(&row.get::<_, String>(8)?),
                updated_at: parse_datetime(&row.get::<_, String>(9)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn update_repo(&self, repo: &Repo) -> Result<()> {
        let rows = self.conn().execute(
            "UPDATE repos SET name = ?1, description = ?2, public = ?3, updated_at = ?4 WHERE id = ?5",
            params![
                repo.name,
                repo.description,
                repo.public,
                format_datetime(&Timestamp::now()),
                repo.id
            ],
        )?;

        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn delete_repo(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn()
            .execute("DELETE FROM repos WHERE id = ?1", params![id])?;
        Ok(rows > 0)
    }

    fn update_repo_last_push(&self, id: &str) -> Result<()> {
        let rows = self.conn().execute(
            "UPDATE repos SET last_push_at = ?1, updated_at = ?1 WHERE id = ?2",
            params![format_datetime(&Timestamp::now()), id],
        )?;

        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn update_repo_size(&self, id: &str, size_bytes: i64) -> Result<()> {
        let rows = self.conn().execute(
            "UPDATE repos SET size_bytes = ?1, updated_at = ?2 WHERE id = ?3",
            params![size_bytes, format_datetime(&Timestamp::now()), id],
        )?;

        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn create_tag(&self, tag: &Tag) -> Result<()> {
        self.conn().execute(
            "INSERT INTO tags (id, namespace_id, name, color, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                tag.id,
                tag.namespace_id,
                tag.name,
                tag.color,
                format_datetime(&tag.created_at),
            ],
        )?;
        Ok(())
    }

    fn get_tag_by_id(&self, id: &str) -> Result<Option<Tag>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, namespace_id, name, color, created_at FROM tags WHERE id = ?1",
            params![id],
            |row| {
                Ok(Tag {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    name: row.get(2)?,
                    color: row.get(3)?,
                    created_at: parse_datetime(&row.get::<_, String>(4)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn get_tag_by_name(&self, namespace_id: &str, name: &str) -> Result<Option<Tag>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, namespace_id, name, color, created_at
             FROM tags WHERE namespace_id = ?1 AND name = ?2",
            params![namespace_id, name],
            |row| {
                Ok(Tag {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    name: row.get(2)?,
                    color: row.get(3)?,
                    created_at: parse_datetime(&row.get::<_, String>(4)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_tags(&self, namespace_id: &str, cursor: &str, limit: i32) -> Result<Vec<Tag>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, namespace_id, name, color, created_at
             FROM tags WHERE namespace_id = ?1 AND name > ?2 ORDER BY name LIMIT ?3",
        )?;

        let rows = stmt.query_map(params![namespace_id, cursor, limit], |row| {
            Ok(Tag {
                id: row.get(0)?,
                namespace_id: row.get(1)?,
                name: row.get(2)?,
                color: row.get(3)?,
                created_at: parse_datetime(&row.get::<_, String>(4)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn update_tag(&self, tag: &Tag) -> Result<()> {
        let rows = self.conn().execute(
            "UPDATE tags SET name = ?1, color = ?2 WHERE id = ?3",
            params![tag.name, tag.color, tag.id],
        )?;

        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn delete_tag(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn()
            .execute("DELETE FROM tags WHERE id = ?1", params![id])?;
        Ok(rows > 0)
    }

    fn count_tag_repos(&self, id: &str) -> Result<i32> {
        let conn = self.conn();
        let count: i32 = conn.query_row(
            "SELECT COUNT(*) FROM repo_tags WHERE tag_id = ?1",
            params![id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    fn add_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<()> {
        self.conn().execute(
            "INSERT OR IGNORE INTO repo_tags (repo_id, tag_id) VALUES (?1, ?2)",
            params![repo_id, tag_id],
        )?;
        Ok(())
    }

    fn remove_repo_tag(&self, repo_id: &str, tag_id: &str) -> Result<bool> {
        let rows = self.conn().execute(
            "DELETE FROM repo_tags WHERE repo_id = ?1 AND tag_id = ?2",
            params![repo_id, tag_id],
        )?;
        Ok(rows > 0)
    }

    fn list_repo_tags(&self, repo_id: &str) -> Result<Vec<Tag>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT t.id, t.namespace_id, t.name, t.color, t.created_at
             FROM tags t
             JOIN repo_tags rt ON t.id = rt.tag_id
             WHERE rt.repo_id = ?1
             ORDER BY t.name",
        )?;

        let rows = stmt.query_map(params![repo_id], |row| {
            Ok(Tag {
                id: row.get(0)?,
                namespace_id: row.get(1)?,
                name: row.get(2)?,
                color: row.get(3)?,
                created_at: parse_datetime(&row.get::<_, String>(4)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn list_tag_repos(&self, tag_id: &str) -> Result<Vec<Repo>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT r.id, r.namespace_id, r.name, r.description, r.public, r.folder_id, r.size_bytes, r.last_push_at, r.created_at, r.updated_at, EXISTS(SELECT 1 FROM repo_takedowns t WHERE t.repo_id = r.id)
             FROM repos r
             JOIN repo_tags rt ON r.id = rt.repo_id
             WHERE rt.tag_id = ?1
             ORDER BY r.name",
        )?;

        let rows = stmt.query_map(params![tag_id], |row| {
            Ok(Repo {
                id: row.get(0)?,
                namespace_id: row.get(1)?,
                name: row.get(2)?,
                description: row.get(3)?,
                public: row.get(4)?,
                taken_down: row.get(10)?,
                folder_id: row.get(5)?,
                size_bytes: row.get(6)?,
                last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                created_at: parse_datetime(&row.get::<_, String>(8)?),
                updated_at: parse_datetime(&row.get::<_, String>(9)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn set_repo_tags(&self, repo_id: &str, tag_ids: &[String]) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;

        tx.execute("DELETE FROM repo_tags WHERE repo_id = ?1", params![repo_id])?;

        for tag_id in tag_ids {
            tx.execute(
                "INSERT INTO repo_tags (repo_id, tag_id) VALUES (?1, ?2)",
                params![repo_id, tag_id],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    fn get_folder_by_id(&self, id: i64) -> Result<Option<Folder>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, namespace_id, path, created_at, updated_at FROM folders WHERE id = ?1",
            params![id],
            |row| {
                Ok(Folder {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    path: row.get(2)?,
                    created_at: parse_datetime(&row.get::<_, String>(3)?),
                    updated_at: parse_datetime(&row.get::<_, String>(4)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn get_folder_by_path(&self, namespace_id: &str, path: &str) -> Result<Option<Folder>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, namespace_id, path, created_at, updated_at
             FROM folders WHERE namespace_id = ?1 AND path = ?2",
            params![namespace_id, path],
            |row| {
                Ok(Folder {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    path: row.get(2)?,
                    created_at: parse_datetime(&row.get::<_, String>(3)?),
                    updated_at: parse_datetime(&row.get::<_, String>(4)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn ensure_folder_path(&self, namespace_id: &str, path: &str) -> Result<i64> {
        use super::path::normalize_path;

        let normalized = normalize_path(path)?;

        if let Some(folder) = self.get_folder_by_path(namespace_id, &normalized)? {
            return Ok(folder.id);
        }

        let segments: Vec<&str> = normalized.trim_start_matches('/').split('/').collect();

        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;

        let mut current_path = String::new();
        let mut last_id: i64 = 0;

        for segment in segments {
            current_path = format!("{}/{}", current_path, segment);

            let existing: Option<i64> = tx
                .query_row(
                    "SELECT id FROM folders WHERE namespace_id = ?1 AND path = ?2",
                    params![namespace_id, current_path],
                    |row| row.get(0),
                )
                .optional()?;

            match existing {
                Some(id) => {
                    last_id = id;
                }
                None => {
                    tx.execute(
                        "INSERT INTO folders (namespace_id, path, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?3)",
                        params![
                            namespace_id,
                            current_path,
                            format_datetime(&Timestamp::now())
                        ],
                    )?;
                    last_id = tx.last_insert_rowid();
                }
            }
        }

        tx.commit()?;
        Ok(last_id)
    }

    fn list_all_folders(&self, namespace_id: &str) -> Result<Vec<Folder>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, namespace_id, path, created_at, updated_at
             FROM folders WHERE namespace_id = ?1 ORDER BY path",
        )?;

        let rows = stmt.query_map(params![namespace_id], |row| {
            Ok(Folder {
                id: row.get(0)?,
                namespace_id: row.get(1)?,
                path: row.get(2)?,
                created_at: parse_datetime(&row.get::<_, String>(3)?),
                updated_at: parse_datetime(&row.get::<_, String>(4)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn move_folder(&self, id: i64, new_path: &str) -> Result<()> {
        use super::path::normalize_path;

        let normalized_new = normalize_path(new_path)?;

        let folder = self.get_folder_by_id(id)?.ok_or(Error::NotFound)?;

        if normalized_new.starts_with(&format!("{}/", folder.path)) {
            return Err(Error::BadRequest(
                "Cannot move folder into itself or its descendants".to_string(),
            ));
        }

        if let Some(existing) = self.get_folder_by_path(&folder.namespace_id, &normalized_new)?
            && existing.id != id
        {
            return Err(Error::Conflict(format!(
                "Folder already exists at path '{}'",
                normalized_new
            )));
        }

        let old_path = &folder.path;
        let old_prefix = format!("{}/", old_path);
        let new_prefix = format!("{}/", normalized_new);

        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let now = format_datetime(&Timestamp::now());

        tx.execute(
            "UPDATE folders SET path = ?1, updated_at = ?2 WHERE id = ?3",
            params![normalized_new, now, id],
        )?;

        tx.execute(
            "UPDATE folders SET path = ?1 || substr(path, ?2), updated_at = ?3
             WHERE namespace_id = ?4 AND path LIKE ?5",
            params![
                new_prefix.trim_end_matches('/'),
                old_prefix.len() as i32,
                now,
                folder.namespace_id,
                format!("{}%", old_prefix)
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    fn delete_folder(&self, id: i64) -> Result<bool> {
        let folder = match self.get_folder_by_id(id)? {
            Some(f) => f,
            None => return Ok(false),
        };

        let path_prefix = format!("{}/", folder.path);

        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;

        tx.execute(
            "UPDATE repos SET folder_id = NULL, updated_at = ?1
             WHERE folder_id IN (
                 SELECT id FROM folders
                 WHERE namespace_id = ?2 AND (path = ?3 OR path LIKE ?4)
             )",
            params![
                format_datetime(&Timestamp::now()),
                folder.namespace_id,
                folder.path,
                format!("{}%", path_prefix)
            ],
        )?;

        tx.execute(
            "DELETE FROM folders WHERE namespace_id = ?1 AND path LIKE ?2",
            params![folder.namespace_id, format!("{}%", path_prefix)],
        )?;

        let rows = tx.execute("DELETE FROM folders WHERE id = ?1", params![id])?;

        tx.commit()?;
        Ok(rows > 0)
    }

    fn set_repo_folder(&self, repo_id: &str, folder_id: Option<i64>) -> Result<()> {
        let rows = self.conn().execute(
            "UPDATE repos SET folder_id = ?1, updated_at = ?2 WHERE id = ?3",
            params![folder_id, format_datetime(&Timestamp::now()), repo_id],
        )?;

        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn set_repo_folder_by_path(
        &self,
        repo_id: &str,
        namespace_id: &str,
        path: Option<&str>,
    ) -> Result<Option<i64>> {
        match path {
            Some(p) => {
                let folder_id = self.ensure_folder_path(namespace_id, p)?;
                self.set_repo_folder(repo_id, Some(folder_id))?;
                Ok(Some(folder_id))
            }
            None => {
                self.set_repo_folder(repo_id, None)?;
                Ok(None)
            }
        }
    }

    fn list_folder_repos(
        &self,
        namespace_id: &str,
        path: &str,
        recursive: bool,
    ) -> Result<Vec<Repo>> {
        use super::path::normalize_path;

        let normalized = normalize_path(path)?;
        let conn = self.conn();

        if recursive {
            // Match exact path or any path that starts with path/
            let path_prefix = format!("{}/", normalized);
            let mut stmt = conn.prepare(
                "SELECT r.id, r.namespace_id, r.name, r.description, r.public, r.folder_id,
                        r.size_bytes, r.last_push_at, r.created_at, r.updated_at, EXISTS(SELECT 1 FROM repo_takedowns t WHERE t.repo_id = r.id)
                 FROM repos r
                 JOIN folders f ON r.folder_id = f.id
                 WHERE f.namespace_id = ?1 AND (f.path = ?2 OR f.path LIKE ?3)
                 ORDER BY r.name",
            )?;

            let rows = stmt.query_map(
                params![namespace_id, normalized, format!("{}%", path_prefix)],
                |row| {
                    Ok(Repo {
                        id: row.get(0)?,
                        namespace_id: row.get(1)?,
                        name: row.get(2)?,
                        description: row.get(3)?,
                        public: row.get(4)?,
                        taken_down: row.get(10)?,
                        folder_id: row.get(5)?,
                        size_bytes: row.get(6)?,
                        last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                        created_at: parse_datetime(&row.get::<_, String>(8)?),
                        updated_at: parse_datetime(&row.get::<_, String>(9)?),
                    })
                },
            )?;

            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(Error::from)
        } else {
            // Match exact path only
            let mut stmt = conn.prepare(
                "SELECT r.id, r.namespace_id, r.name, r.description, r.public, r.folder_id,
                        r.size_bytes, r.last_push_at, r.created_at, r.updated_at, EXISTS(SELECT 1 FROM repo_takedowns t WHERE t.repo_id = r.id)
                 FROM repos r
                 JOIN folders f ON r.folder_id = f.id
                 WHERE f.namespace_id = ?1 AND f.path = ?2
                 ORDER BY r.name",
            )?;

            let rows = stmt.query_map(params![namespace_id, normalized], |row| {
                Ok(Repo {
                    id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    public: row.get(4)?,
                    taken_down: row.get(10)?,
                    folder_id: row.get(5)?,
                    size_bytes: row.get(6)?,
                    last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                    created_at: parse_datetime(&row.get::<_, String>(8)?),
                    updated_at: parse_datetime(&row.get::<_, String>(9)?),
                })
            })?;

            rows.collect::<std::result::Result<Vec<_>, _>>()
                .map_err(Error::from)
        }
    }

    // Namespace grant operations

    fn upsert_namespace_grant(&self, grant: &NamespaceGrant) -> Result<()> {
        // Check if the namespace belongs to another principal as their primary
        if let Some(owner) = self.get_principal_by_primary_namespace_id(&grant.namespace_id)?
            && owner.id != grant.principal_id
        {
            return Err(Error::PrimaryNamespaceGrant);
        }

        self.conn().execute(
            "INSERT INTO principal_namespace_grants (principal_id, namespace_id, allow_bits, deny_bits, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (principal_id, namespace_id) DO UPDATE SET
                allow_bits = excluded.allow_bits,
                deny_bits = excluded.deny_bits,
                updated_at = excluded.updated_at",
            params![
                grant.principal_id,
                grant.namespace_id,
                i64::from(grant.allow_bits),
                i64::from(grant.deny_bits),
                format_datetime(&grant.created_at),
                format_datetime(&grant.updated_at),
            ],
        )?;
        Ok(())
    }

    fn delete_namespace_grant(&self, principal_id: &str, namespace_id: &str) -> Result<bool> {
        let rows = self.conn().execute(
            "DELETE FROM principal_namespace_grants WHERE principal_id = ?1 AND namespace_id = ?2",
            params![principal_id, namespace_id],
        )?;
        Ok(rows > 0)
    }

    fn get_namespace_grant(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Option<NamespaceGrant>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT principal_id, namespace_id, allow_bits, deny_bits, created_at, updated_at
             FROM principal_namespace_grants WHERE principal_id = ?1 AND namespace_id = ?2",
            params![principal_id, namespace_id],
            |row| {
                Ok(NamespaceGrant {
                    principal_id: row.get(0)?,
                    namespace_id: row.get(1)?,
                    allow_bits: Permission::from(row.get::<_, i64>(2)?),
                    deny_bits: Permission::from(row.get::<_, i64>(3)?),
                    created_at: parse_datetime(&row.get::<_, String>(4)?),
                    updated_at: parse_datetime(&row.get::<_, String>(5)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_principal_namespace_grants(&self, principal_id: &str) -> Result<Vec<NamespaceGrant>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT principal_id, namespace_id, allow_bits, deny_bits, created_at, updated_at
             FROM principal_namespace_grants WHERE principal_id = ?1 ORDER BY namespace_id",
        )?;

        let rows = stmt.query_map(params![principal_id], |row| {
            Ok(NamespaceGrant {
                principal_id: row.get(0)?,
                namespace_id: row.get(1)?,
                allow_bits: Permission::from(row.get::<_, i64>(2)?),
                deny_bits: Permission::from(row.get::<_, i64>(3)?),
                created_at: parse_datetime(&row.get::<_, String>(4)?),
                updated_at: parse_datetime(&row.get::<_, String>(5)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn list_namespace_grants_for_namespace(
        &self,
        namespace_id: &str,
    ) -> Result<Vec<NamespaceGrant>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT principal_id, namespace_id, allow_bits, deny_bits, created_at, updated_at
             FROM principal_namespace_grants WHERE namespace_id = ?1 ORDER BY principal_id",
        )?;

        let rows = stmt.query_map(params![namespace_id], |row| {
            Ok(NamespaceGrant {
                principal_id: row.get(0)?,
                namespace_id: row.get(1)?,
                allow_bits: Permission::from(row.get::<_, i64>(2)?),
                deny_bits: Permission::from(row.get::<_, i64>(3)?),
                created_at: parse_datetime(&row.get::<_, String>(4)?),
                updated_at: parse_datetime(&row.get::<_, String>(5)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn count_namespace_principals(&self, namespace_id: &str) -> Result<i32> {
        let conn = self.conn();
        let count: i32 = conn.query_row(
            "SELECT COUNT(*) FROM principal_namespace_grants WHERE namespace_id = ?1",
            params![namespace_id],
            |row| row.get(0),
        )?;
        Ok(count)
    }

    // Repo grant operations

    fn upsert_repo_grant(&self, grant: &RepoGrant) -> Result<()> {
        self.conn().execute(
            "INSERT INTO principal_repo_grants (principal_id, repo_id, allow_bits, deny_bits, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (principal_id, repo_id) DO UPDATE SET
                allow_bits = excluded.allow_bits,
                deny_bits = excluded.deny_bits,
                updated_at = excluded.updated_at",
            params![
                grant.principal_id,
                grant.repo_id,
                i64::from(grant.allow_bits),
                i64::from(grant.deny_bits),
                format_datetime(&grant.created_at),
                format_datetime(&grant.updated_at),
            ],
        )?;
        Ok(())
    }

    fn delete_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<bool> {
        let rows = self.conn().execute(
            "DELETE FROM principal_repo_grants WHERE principal_id = ?1 AND repo_id = ?2",
            params![principal_id, repo_id],
        )?;
        Ok(rows > 0)
    }

    fn get_repo_grant(&self, principal_id: &str, repo_id: &str) -> Result<Option<RepoGrant>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT principal_id, repo_id, allow_bits, deny_bits, created_at, updated_at
             FROM principal_repo_grants WHERE principal_id = ?1 AND repo_id = ?2",
            params![principal_id, repo_id],
            |row| {
                Ok(RepoGrant {
                    principal_id: row.get(0)?,
                    repo_id: row.get(1)?,
                    allow_bits: Permission::from(row.get::<_, i64>(2)?),
                    deny_bits: Permission::from(row.get::<_, i64>(3)?),
                    created_at: parse_datetime(&row.get::<_, String>(4)?),
                    updated_at: parse_datetime(&row.get::<_, String>(5)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_principal_repo_grants(&self, principal_id: &str) -> Result<Vec<RepoGrant>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT principal_id, repo_id, allow_bits, deny_bits, created_at, updated_at
             FROM principal_repo_grants WHERE principal_id = ?1 ORDER BY repo_id",
        )?;

        let rows = stmt.query_map(params![principal_id], |row| {
            Ok(RepoGrant {
                principal_id: row.get(0)?,
                repo_id: row.get(1)?,
                allow_bits: Permission::from(row.get::<_, i64>(2)?),
                deny_bits: Permission::from(row.get::<_, i64>(3)?),
                created_at: parse_datetime(&row.get::<_, String>(4)?),
                updated_at: parse_datetime(&row.get::<_, String>(5)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn list_repo_grants_for_repo(&self, repo_id: &str) -> Result<Vec<RepoGrant>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT principal_id, repo_id, allow_bits, deny_bits, created_at, updated_at
             FROM principal_repo_grants WHERE repo_id = ?1 ORDER BY created_at, principal_id",
        )?;
        let rows = stmt.query_map(params![repo_id], |row| {
            Ok(RepoGrant {
                principal_id: row.get(0)?,
                repo_id: row.get(1)?,
                allow_bits: Permission::from(row.get::<_, i64>(2)?),
                deny_bits: Permission::from(row.get::<_, i64>(3)?),
                created_at: parse_datetime(&row.get::<_, String>(4)?),
                updated_at: parse_datetime(&row.get::<_, String>(5)?),
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn list_principal_repos_with_grants(
        &self,
        principal_id: &str,
        namespace_id: &str,
    ) -> Result<Vec<Repo>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT r.id, r.namespace_id, r.name, r.description, r.public, r.folder_id, r.size_bytes, r.last_push_at, r.created_at, r.updated_at, EXISTS(SELECT 1 FROM repo_takedowns t WHERE t.repo_id = r.id)
             FROM repos r
             JOIN principal_repo_grants g ON r.id = g.repo_id
             WHERE g.principal_id = ?1 AND r.namespace_id = ?2
             ORDER BY r.name",
        )?;

        let rows = stmt.query_map(params![principal_id, namespace_id], |row| {
            Ok(Repo {
                id: row.get(0)?,
                namespace_id: row.get(1)?,
                name: row.get(2)?,
                description: row.get(3)?,
                public: row.get(4)?,
                taken_down: row.get(10)?,
                folder_id: row.get(5)?,
                size_bytes: row.get(6)?,
                last_push_at: row.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                created_at: parse_datetime(&row.get::<_, String>(8)?),
                updated_at: parse_datetime(&row.get::<_, String>(9)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn has_repo_grants_in_namespace(&self, principal_id: &str, namespace_id: &str) -> Result<bool> {
        let conn = self.conn();
        let count: i32 = conn.query_row(
            "SELECT COUNT(*) FROM principal_repo_grants g
             JOIN repos r ON r.id = g.repo_id
             WHERE g.principal_id = ?1 AND r.namespace_id = ?2",
            params![principal_id, namespace_id],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    // LFS object operations

    fn create_lfs_object(&self, obj: &LfsObject) -> Result<()> {
        self.conn().execute(
            "INSERT INTO lfs_objects (repo_id, oid, size, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                obj.repo_id,
                obj.oid,
                obj.size,
                format_datetime(&obj.created_at),
            ],
        )?;
        Ok(())
    }

    fn get_lfs_object(&self, repo_id: &str, oid: &str) -> Result<Option<LfsObject>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT repo_id, oid, size, created_at FROM lfs_objects WHERE repo_id = ?1 AND oid = ?2",
            params![repo_id, oid],
            |row| {
                Ok(LfsObject {
                    repo_id: row.get(0)?,
                    oid: row.get(1)?,
                    size: row.get(2)?,
                    created_at: parse_datetime(&row.get::<_, String>(3)?),
                })
            },
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_lfs_objects(&self, repo_id: &str) -> Result<Vec<LfsObject>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT repo_id, oid, size, created_at FROM lfs_objects WHERE repo_id = ?1 ORDER BY created_at",
        )?;

        let rows = stmt.query_map(params![repo_id], |row| {
            Ok(LfsObject {
                repo_id: row.get(0)?,
                oid: row.get(1)?,
                size: row.get(2)?,
                created_at: parse_datetime(&row.get::<_, String>(3)?),
            })
        })?;

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn delete_lfs_object(&self, repo_id: &str, oid: &str) -> Result<bool> {
        let rows = self.conn().execute(
            "DELETE FROM lfs_objects WHERE repo_id = ?1 AND oid = ?2",
            params![repo_id, oid],
        )?;
        Ok(rows > 0)
    }

    fn get_repo_lfs_size(&self, repo_id: &str) -> Result<i64> {
        let conn = self.conn();
        let size: Option<i64> = conn
            .query_row(
                "SELECT SUM(size) FROM lfs_objects WHERE repo_id = ?1",
                params![repo_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        Ok(size.unwrap_or(0))
    }

    // User (account) operations

    fn create_user_account(
        &self,
        ns: &Namespace,
        principal: &Principal,
        user: &User,
    ) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        tx.execute(
            "INSERT INTO namespaces (id, name, created_at, repo_limit, storage_limit_bytes, external_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ns.id,
                ns.name,
                format_datetime(&ns.created_at),
                ns.repo_limit,
                ns.storage_limit_bytes,
                ns.external_id,
            ],
        )
        .map_err(unique_to_exists)?;
        tx.execute(
            "INSERT INTO principals (id, primary_namespace_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                principal.id,
                principal.primary_namespace_id,
                format_datetime(&principal.created_at),
                format_datetime(&principal.updated_at),
            ],
        )?;
        tx.execute(
            "INSERT INTO users (id, principal_id, email, display_name, password_hash, is_active, is_admin,
                                failed_login_count, locked_until, last_login_at, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                user.id,
                user.principal_id,
                user.email,
                user.display_name,
                user.password_hash,
                user.is_active,
                user.is_admin,
                user.failed_login_count,
                user.locked_until.as_ref().map(format_datetime),
                user.last_login_at.as_ref().map(format_datetime),
                format_datetime(&user.created_at),
                format_datetime(&user.updated_at),
            ],
        )
        .map_err(unique_to_exists)?;
        tx.commit()?;
        Ok(())
    }

    fn get_user(&self, id: &str) -> Result<Option<User>> {
        self.conn()
            .query_row(
                &format!("SELECT {USER_COLUMNS} FROM user_accounts WHERE id = ?1"),
                params![id],
                row_to_user,
            )
            .optional()
            .map_err(Error::from)
    }

    fn get_user_by_principal_id(&self, principal_id: &str) -> Result<Option<User>> {
        self.conn()
            .query_row(
                &format!("SELECT {USER_COLUMNS} FROM user_accounts WHERE principal_id = ?1"),
                params![principal_id],
                row_to_user,
            )
            .optional()
            .map_err(Error::from)
    }

    fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        self.conn()
            .query_row(
                &format!("SELECT {USER_COLUMNS} FROM user_accounts WHERE username = ?1"),
                params![username],
                row_to_user,
            )
            .optional()
            .map_err(Error::from)
    }

    fn get_user_by_email(&self, email: &str) -> Result<Option<User>> {
        // the column has NOCASE collation, so this comparison ignores case
        self.conn()
            .query_row(
                &format!("SELECT {USER_COLUMNS} FROM user_accounts WHERE email = ?1"),
                params![email],
                row_to_user,
            )
            .optional()
            .map_err(Error::from)
    }

    fn list_users(&self, cursor: &str, limit: i32) -> Result<Vec<User>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {USER_COLUMNS} FROM user_accounts WHERE id > ?1 ORDER BY id LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![cursor, limit], row_to_user)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn update_user(&self, user: &User) -> Result<()> {
        let rows = self
            .conn()
            .execute(
                "UPDATE users SET email = ?2, display_name = ?3, password_hash = ?4, is_active = ?5,
                        is_admin = ?6, failed_login_count = ?7, locked_until = ?8, last_login_at = ?9, updated_at = ?10
                 WHERE id = ?1",
                params![
                    user.id,
                    user.email,
                    user.display_name,
                    user.password_hash,
                    user.is_active,
                    user.is_admin,
                    user.failed_login_count,
                    user.locked_until.as_ref().map(format_datetime),
                    user.last_login_at.as_ref().map(format_datetime),
                    format_datetime(&Timestamp::now()),
                ],
            )
            .map_err(unique_to_exists)?;
        if rows == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    // Login sessions

    fn create_login_session(&self, token: &Token, session: &LoginSession) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        tx.execute(
            "INSERT INTO tokens (id, token_hash, token_lookup, is_admin, principal_id, created_at, expires_at, scope_repo_id, scope_bits)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                token.id,
                token.token_hash,
                token.token_lookup,
                token.is_admin,
                token.principal_id,
                format_datetime(&token.created_at),
                token.expires_at.as_ref().map(format_datetime),
                token.scope_repo_id,
                token.scope.map(i64::from),
            ],
        )
        .map_err(|e| match unique_to_exists(e) {
            Error::AlreadyExists => Error::TokenLookupCollision,
            other => other,
        })?;
        tx.execute(
            "INSERT INTO login_sessions (token_id, user_id, ip, user_agent, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                session.token_id,
                session.user_id,
                session.ip,
                session.user_agent,
                format_datetime(&session.created_at),
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn list_user_login_sessions(&self, user_id: &str) -> Result<Vec<LoginSession>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT token_id, user_id, ip, user_agent, created_at FROM login_sessions
             WHERE user_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![user_id], |row| {
            Ok(LoginSession {
                token_id: row.get(0)?,
                user_id: row.get(1)?,
                ip: row.get(2)?,
                user_agent: row.get(3)?,
                created_at: parse_datetime(&row.get::<_, String>(4)?),
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn create_one_time_token(&self, t: &OneTimeToken, max_per_hour: i64) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let now = format_datetime(&t.created_at);
        let hour_ago = format_datetime(&(t.created_at - crate::time::hours(1)));
        // rows are kept for an hour after creation so that they still count towards the limit
        tx.execute(
            "DELETE FROM one_time_tokens
             WHERE user_id = ?1 AND created_at <= ?2 AND (used_at IS NOT NULL OR expires_at <= ?3)",
            params![t.user_id, hour_ago, now],
        )?;
        let recent: i64 = tx.query_row(
            "SELECT COUNT(*) FROM one_time_tokens
             WHERE user_id = ?1 AND purpose = ?2 AND created_at > ?3",
            params![t.user_id, t.purpose, hour_ago],
            |r| r.get(0),
        )?;
        if recent >= max_per_hour {
            return Err(Error::LimitExceeded(
                "too many requests for this account, try again later".into(),
            ));
        }
        tx.execute(
            "UPDATE one_time_tokens SET used_at = ?3
             WHERE user_id = ?1 AND purpose = ?2 AND used_at IS NULL",
            params![t.user_id, t.purpose, now],
        )?;
        tx.execute(
            "INSERT INTO one_time_tokens (id, user_id, purpose, token_hash, email, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                t.id,
                t.user_id,
                t.purpose,
                t.token_hash,
                t.email,
                now,
                format_datetime(&t.expires_at)
            ],
        )
        .map_err(unique_to_exists)?;
        tx.commit()?;
        Ok(())
    }

    fn consume_one_time_token(
        &self,
        token_hash: &str,
        purpose: &str,
        now: &Timestamp,
    ) -> Result<Option<OneTimeToken>> {
        // one UPDATE ... RETURNING: the "unused" test and the marking cannot be separated
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let row = tx
            .query_row(
                "UPDATE one_time_tokens SET used_at = ?3
                 WHERE token_hash = ?1 AND purpose = ?2 AND used_at IS NULL AND expires_at > ?3
                 RETURNING id, user_id, purpose, token_hash, email, created_at, expires_at, used_at",
                params![token_hash, purpose, format_datetime(now)],
                |r| {
                    Ok(OneTimeToken {
                        id: r.get(0)?,
                        user_id: r.get(1)?,
                        purpose: r.get(2)?,
                        token_hash: r.get(3)?,
                        email: r.get(4)?,
                        created_at: parse_datetime(&r.get::<_, String>(5)?),
                        expires_at: parse_datetime(&r.get::<_, String>(6)?),
                        used_at: r.get::<_, Option<String>>(7)?.map(|s| parse_datetime(&s)),
                    })
                },
            )
            .optional()?;
        tx.commit()?;
        Ok(row)
    }

    fn delete_one_time_tokens(&self, user_id: &str, purpose: &str) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM one_time_tokens WHERE user_id = ?1 AND purpose = ?2",
            params![user_id, purpose],
        )?)
    }

    fn purge_expired_one_time_tokens(&self, now: &Timestamp) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM one_time_tokens
             WHERE created_at <= ?2 AND (used_at IS NOT NULL OR expires_at <= ?1)",
            params![
                format_datetime(now),
                format_datetime(&(*now - crate::time::hours(1)))
            ],
        )?)
    }

    fn set_email_verified(&self, user_id: &str, email: &str, at: &Timestamp) -> Result<()> {
        self.conn().execute(
            "INSERT INTO user_email_verified (user_id, email, verified_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET email = excluded.email, verified_at = excluded.verified_at",
            params![user_id, email, format_datetime(at)],
        )?;
        Ok(())
    }

    fn begin_totp_setup(&self, user_id: &str, secret: &str, now: &Timestamp) -> Result<()> {
        let rows = self.conn().execute(
            "INSERT INTO totp_credentials (user_id, secret, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret,
                 created_at = excluded.created_at, last_used_step = 0
             WHERE confirmed_at IS NULL",
            params![user_id, secret, format_datetime(now)],
        )?;
        if rows == 0 {
            return Err(Error::AlreadyExists);
        }
        Ok(())
    }

    fn update_totp_secret(&self, user_id: &str, secret: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE totp_credentials SET secret = ?2 WHERE user_id = ?1",
            params![user_id, secret],
        )?;
        Ok(())
    }

    fn get_totp(&self, user_id: &str) -> Result<Option<TotpCredential>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT secret, confirmed_at IS NOT NULL, last_used_step, gate_tokens
                 FROM totp_credentials WHERE user_id = ?1",
                params![user_id],
                |r| {
                    Ok(TotpCredential {
                        secret: r.get(0)?,
                        confirmed: r.get(1)?,
                        last_used_step: r.get(2)?,
                        gate_tokens: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    fn list_totp_secrets(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT user_id, secret FROM totp_credentials ORDER BY user_id")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn set_totp_token_policy(&self, user_id: &str, on: bool) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE totp_credentials SET gate_tokens = ?2
             WHERE user_id = ?1 AND confirmed_at IS NOT NULL",
            params![user_id, on],
        )? > 0)
    }

    fn token_gate_state(
        &self,
        token_id: &str,
        principal_id: &str,
    ) -> Result<Option<TokenGateState>> {
        // one query on the request path: nothing is returned for users without two-factor
        Ok(self
            .conn()
            .query_row(
                "SELECT t.gate_tokens,
                        EXISTS (SELECT 1 FROM login_sessions s WHERE s.token_id = ?1),
                        (SELECT verified_until FROM token_unlocks WHERE token_id = ?1)
                 FROM totp_credentials t JOIN users u ON u.id = t.user_id
                 WHERE u.principal_id = ?2 AND t.confirmed_at IS NOT NULL",
                params![token_id, principal_id],
                |r| {
                    Ok(TokenGateState {
                        required: r.get(0)?,
                        is_login_session: r.get(1)?,
                        unlocked_until: r.get::<_, Option<String>>(2)?.map(|s| parse_datetime(&s)),
                    })
                },
            )
            .optional()?)
    }

    fn set_token_name(&self, token_id: &str, name: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO token_names (token_id, name) VALUES (?1, ?2)
             ON CONFLICT(token_id) DO UPDATE SET name = excluded.name",
            params![token_id, name],
        )?;
        Ok(())
    }

    fn list_user_api_tokens(&self, principal_id: &str) -> Result<Vec<(Token, String)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT t.id, t.token_hash, t.token_lookup, t.is_admin, t.principal_id, t.created_at,
                    t.expires_at, t.last_used_at, t.scope_repo_id, t.scope_bits,
                    COALESCE(n.name, '')
             FROM tokens t LEFT JOIN token_names n ON n.token_id = t.id
             WHERE t.principal_id = ?1 AND t.is_admin = 0
               AND t.id NOT IN (SELECT token_id FROM login_sessions)
             ORDER BY t.created_at DESC",
        )?;
        let rows = stmt.query_map(params![principal_id], |r| {
            Ok((row_to_token(r)?, r.get::<_, String>(10)?))
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn unlock_token(&self, token_id: &str, until: &Timestamp) -> Result<()> {
        self.conn().execute(
            "INSERT INTO token_unlocks (token_id, verified_until) VALUES (?1, ?2)
             ON CONFLICT(token_id) DO UPDATE SET verified_until = excluded.verified_until",
            params![token_id, format_datetime(until)],
        )?;
        Ok(())
    }

    fn confirm_totp(
        &self,
        user_id: &str,
        step: i64,
        now: &Timestamp,
        recovery_hashes: &[String],
    ) -> Result<bool> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let rows = tx.execute(
            "UPDATE totp_credentials SET confirmed_at = ?2, last_used_step = ?3
             WHERE user_id = ?1 AND confirmed_at IS NULL",
            params![user_id, format_datetime(now), step],
        )?;
        if rows == 0 {
            return Ok(false);
        }
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1",
            params![user_id],
        )?;
        for h in recovery_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
                params![user_id, h],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    fn use_totp_step(&self, user_id: &str, step: i64) -> Result<bool> {
        let rows = self.conn().execute(
            "UPDATE totp_credentials SET last_used_step = ?2
             WHERE user_id = ?1 AND confirmed_at IS NOT NULL AND last_used_step < ?2",
            params![user_id, step],
        )?;
        Ok(rows == 1)
    }

    fn use_recovery_code(&self, user_id: &str, code_hash: &str, now: &Timestamp) -> Result<bool> {
        let rows = self.conn().execute(
            "UPDATE recovery_codes SET used_at = ?3
             WHERE user_id = ?1 AND code_hash = ?2 AND used_at IS NULL",
            params![user_id, code_hash, format_datetime(now)],
        )?;
        Ok(rows == 1)
    }

    fn count_recovery_codes(&self, user_id: &str) -> Result<i64> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1 AND used_at IS NULL",
            params![user_id],
            |r| r.get(0),
        )?)
    }

    fn replace_recovery_codes(&self, user_id: &str, recovery_hashes: &[String]) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1",
            params![user_id],
        )?;
        for h in recovery_hashes {
            tx.execute(
                "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
                params![user_id, h],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn disable_totp(&self, user_id: &str) -> Result<bool> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        tx.execute(
            "DELETE FROM recovery_codes WHERE user_id = ?1",
            params![user_id],
        )?;
        let rows = tx.execute(
            "DELETE FROM totp_credentials WHERE user_id = ?1",
            params![user_id],
        )?;
        tx.commit()?;
        Ok(rows > 0)
    }

    fn create_passkey(&self, p: &PasskeyRecord) -> Result<()> {
        self.conn()
            .execute(
                "INSERT INTO passkeys (id, user_id, credential_id, name, passkey, created_at, last_used_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    p.id,
                    p.user_id,
                    p.credential_id,
                    p.name,
                    p.passkey_json,
                    format_datetime(&p.created_at),
                    p.last_used_at.as_ref().map(format_datetime)
                ],
            )
            .map_err(unique_to_exists)?;
        Ok(())
    }

    fn list_user_passkeys(&self, user_id: &str) -> Result<Vec<PasskeyRecord>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, user_id, credential_id, name, passkey, created_at, last_used_at
             FROM passkeys WHERE user_id = ?1 ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![user_id], row_to_passkey)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn get_passkey_by_credential_id(&self, credential_id: &str) -> Result<Option<PasskeyRecord>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, user_id, credential_id, name, passkey, created_at, last_used_at
                 FROM passkeys WHERE credential_id = ?1",
                params![credential_id],
                row_to_passkey,
            )
            .optional()?)
    }

    fn update_passkey_credential(
        &self,
        id: &str,
        passkey_json: &str,
        used_at: &Timestamp,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE passkeys SET passkey = ?2, last_used_at = ?3 WHERE id = ?1",
            params![id, passkey_json, format_datetime(used_at)],
        )?;
        Ok(())
    }

    fn delete_passkey(&self, user_id: &str, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
        )? > 0)
    }

    fn purge_audit(&self, before: &Timestamp) -> Result<usize> {
        // `at` is RFC 3339 UTC text written by this server, which compares correctly as text
        Ok(self.conn().execute(
            "DELETE FROM audit_log WHERE at < ?1",
            params![format_datetime(before)],
        )?)
    }

    fn record_audit(&self, e: &AuditEntry) -> Result<()> {
        self.conn().execute(
            "INSERT INTO audit_log (at, actor_user_id, actor_name, token_id, method, path, status, ip)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                format_datetime(&e.at),
                e.actor_user_id,
                e.actor_name,
                e.token_id,
                e.method,
                e.path,
                i64::from(e.status),
                e.ip
            ],
        )?;
        Ok(())
    }

    fn list_audit(
        &self,
        before_id: Option<i64>,
        actor_name: Option<&str>,
        limit: i32,
    ) -> Result<Vec<AuditEntry>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, at, actor_user_id, actor_name, token_id, method, path, status, ip
             FROM audit_log
             WHERE id < COALESCE(?1, 9223372036854775807)
               AND (?2 IS NULL OR actor_name = ?2)
             ORDER BY id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![before_id, actor_name, limit], |row| {
            Ok(AuditEntry {
                id: row.get(0)?,
                at: parse_datetime(&row.get::<_, String>(1)?),
                actor_user_id: row.get(2)?,
                actor_name: row.get(3)?,
                token_id: row.get(4)?,
                method: row.get(5)?,
                path: row.get(6)?,
                status: u16::try_from(row.get::<_, i64>(7)?).unwrap_or(0),
                ip: row.get(8)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn delete_user_login_tokens(
        &self,
        user_id: &str,
        except_token_id: Option<&str>,
    ) -> Result<usize> {
        // login_sessions rows go with their token (ON DELETE CASCADE)
        let rows = self.conn().execute(
            "DELETE FROM tokens WHERE id IN (
                 SELECT token_id FROM login_sessions
                 WHERE user_id = ?1 AND token_id != COALESCE(?2, ''))",
            params![user_id, except_token_id],
        )?;
        Ok(rows)
    }

    fn delete_principal_api_tokens(
        &self,
        principal_id: &str,
        except_token_id: Option<&str>,
    ) -> Result<usize> {
        Ok(self.conn().execute(
            "DELETE FROM tokens
             WHERE principal_id = ?1 AND id != COALESCE(?2, '')
               AND id NOT IN (SELECT token_id FROM login_sessions)",
            params![principal_id, except_token_id],
        )?)
    }

    fn delete_user_ssh_keys(&self, user_id: &str) -> Result<usize> {
        Ok(self
            .conn()
            .execute("DELETE FROM ssh_keys WHERE user_id = ?1", params![user_id])?)
    }

    fn purge_expired_tokens(&self) -> Result<usize> {
        // expires_at is RFC3339 UTC text written by the app; lexical comparison is correct for
        // that format. Tokens without an expiry are never purged.
        let now = format_datetime(&Timestamp::now());
        let rows = self.conn().execute(
            "DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at < ?1",
            params![now],
        )?;
        Ok(rows)
    }

    // SSH key operations

    fn create_ssh_key(&self, key: &SshKey) -> Result<()> {
        self.conn()
            .execute(
                "INSERT INTO ssh_keys (id, user_id, title, key_type, public_key, fingerprint_sha256, created_at, last_used_at, expires_at, scope_repo_id, scope_bits)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    key.id,
                    key.user_id,
                    key.title,
                    key.key_type,
                    key.public_key,
                    key.fingerprint_sha256,
                    format_datetime(&key.created_at),
                    key.last_used_at.as_ref().map(format_datetime),
                    key.expires_at.as_ref().map(format_datetime),
                    key.scope_repo_id,
                    key.scope.map(i64::from),
                ],
            )
            .map_err(unique_to_exists)?;
        Ok(())
    }

    fn get_ssh_key(&self, id: &str) -> Result<Option<SshKey>> {
        self.conn()
            .query_row(
                &format!("SELECT {SSH_KEY_COLUMNS} FROM ssh_keys WHERE id = ?1"),
                params![id],
                row_to_ssh_key,
            )
            .optional()
            .map_err(Error::from)
    }

    fn get_ssh_key_by_fingerprint(&self, fingerprint: &str) -> Result<Option<SshKey>> {
        self.conn()
            .query_row(
                &format!("SELECT {SSH_KEY_COLUMNS} FROM ssh_keys WHERE fingerprint_sha256 = ?1"),
                params![fingerprint],
                row_to_ssh_key,
            )
            .optional()
            .map_err(Error::from)
    }

    fn list_user_ssh_keys(&self, user_id: &str) -> Result<Vec<SshKey>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SSH_KEY_COLUMNS} FROM ssh_keys WHERE user_id = ?1 ORDER BY created_at, id"
        ))?;
        let rows = stmt.query_map(params![user_id], row_to_ssh_key)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn list_repo_ssh_keys(&self, repo_id: &str) -> Result<Vec<SshKey>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {SSH_KEY_COLUMNS} FROM ssh_keys WHERE scope_repo_id = ?1 ORDER BY created_at, id"
        ))?;
        let rows = stmt.query_map(params![repo_id], row_to_ssh_key)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn delete_ssh_key(&self, id: &str) -> Result<bool> {
        let rows = self
            .conn()
            .execute("DELETE FROM ssh_keys WHERE id = ?1", params![id])?;
        Ok(rows > 0)
    }

    fn update_ssh_key_last_used(&self, id: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE ssh_keys SET last_used_at = ?1 WHERE id = ?2",
            params![format_datetime(&Timestamp::now()), id],
        )?;
        Ok(())
    }

    fn update_ssh_key_expiry(&self, id: &str, expires_at: Option<Timestamp>) -> Result<bool> {
        let rows = self.conn().execute(
            "UPDATE ssh_keys SET expires_at = ?1 WHERE id = ?2",
            params![expires_at.as_ref().map(format_datetime), id],
        )?;
        Ok(rows > 0)
    }

    fn has_admin_token(&self) -> Result<bool> {
        let conn = self.conn();
        let count: i32 = conn.query_row(
            "SELECT COUNT(*) FROM tokens WHERE is_admin = 1",
            [],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }

    // ---- issues and pull requests ----

    fn create_issue(&self, new: &NewIssue) -> Result<Issue> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let number: i64 = tx.query_row(
            "SELECT COALESCE(MAX(number), 0) + 1 FROM issues WHERE repo_id = ?1",
            params![new.repo_id],
            |r| r.get(0),
        )?;
        let id = uuid::Uuid::new_v4().to_string();
        let now = format_datetime(&Timestamp::now());
        tx.execute(
            "INSERT INTO issues (id, repo_id, number, kind, title, body, state, author_id,
                                 base_ref, head_ref, created_at, updated_at, head_repo_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', ?7, ?8, ?9, ?10, ?10, ?11)",
            params![
                id,
                new.repo_id,
                number,
                new.kind,
                new.title,
                new.body,
                new.author_id,
                new.base_ref,
                new.head_ref,
                now,
                new.head_repo_id
            ],
        )?;
        let issue = tx.query_row(
            &format!("{ISSUE_SELECT} WHERE i.id = ?1"),
            params![id],
            row_to_issue,
        )?;
        tx.commit()?;
        Ok(issue)
    }

    fn get_issue(&self, repo_id: &str, number: i64) -> Result<Option<Issue>> {
        let conn = self.conn();
        let found = conn
            .query_row(
                &format!("{ISSUE_SELECT} WHERE i.repo_id = ?1 AND i.number = ?2"),
                params![repo_id, number],
                row_to_issue,
            )
            .optional()?;
        attach_one(&conn, found).map_err(Error::from)
    }

    fn list_issues(
        &self,
        repo_id: &str,
        filter: &IssueFilter,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Issue>> {
        let conn = self.conn();
        let (clause, args) = issue_filter_sql(repo_id, filter, true);
        let sql = format!(
            "{ISSUE_SELECT} WHERE {clause} ORDER BY i.created_at DESC, i.number DESC LIMIT ?{} OFFSET ?{}",
            args.len() + 1,
            args.len() + 2
        );
        let mut all: Vec<&dyn rusqlite::ToSql> =
            args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
        all.push(&limit);
        all.push(&offset);
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(all.as_slice(), row_to_issue)?;
        let mut issues = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        attach_meta(&conn, &mut issues)?;
        Ok(issues)
    }

    fn count_issues(&self, repo_id: &str, filter: &IssueFilter) -> Result<IssueCounts> {
        let conn = self.conn();
        let (clause, args) = issue_filter_sql(repo_id, filter, false);
        let sql = format!(
            "SELECT COALESCE(SUM(i.state = 'open'), 0), COALESCE(SUM(i.state != 'open'), 0)
             FROM issues i WHERE {clause}"
        );
        let all: Vec<&dyn rusqlite::ToSql> =
            args.iter().map(|a| a as &dyn rusqlite::ToSql).collect();
        conn.query_row(&sql, all.as_slice(), |r| {
            Ok(IssueCounts {
                open: r.get(0)?,
                closed: r.get(1)?,
            })
        })
        .map_err(Error::from)
    }

    fn update_issue_text(&self, issue_id: &str, title: &str, body: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE issues SET title = ?2, body = ?3, updated_at = ?4 WHERE id = ?1",
            params![issue_id, title, body, format_datetime(&Timestamp::now())],
        )?;
        Ok(())
    }

    fn change_issue_state(&self, issue_id: &str, change: &StateChange) -> Result<bool> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let now = format_datetime(&Timestamp::now());
        let open_again = change.to == "open";
        let changed = tx.execute(
            "UPDATE issues SET state = ?3, updated_at = ?4,
                    closed_at = CASE WHEN ?3 = 'open' THEN NULL ELSE ?4 END,
                    base_sha = ?5, head_sha = ?6, merge_sha = ?7,
                    merged_by = CASE WHEN ?3 = 'merged' THEN ?8 ELSE NULL END
             WHERE id = ?1 AND state = ?2",
            params![
                issue_id,
                change.from,
                change.to,
                now,
                change.base_sha,
                change.head_sha,
                change.merge_sha,
                change.actor_id
            ],
        )?;
        if changed == 0 {
            return Ok(false);
        }
        let event = match change.to.as_str() {
            "merged" => "merged",
            _ if open_again => "reopened",
            _ => "closed",
        };
        tx.execute(
            "INSERT INTO issue_comments (id, issue_id, event, author_id, body, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, '', ?5, ?5)",
            params![
                uuid::Uuid::new_v4().to_string(),
                issue_id,
                event,
                change.actor_id,
                now
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    fn add_issue_comment(
        &self,
        issue_id: &str,
        author_id: &str,
        body: &str,
    ) -> Result<IssueComment> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let id = uuid::Uuid::new_v4().to_string();
        let now = format_datetime(&Timestamp::now());
        tx.execute(
            "INSERT INTO issue_comments (id, issue_id, event, author_id, body, created_at, updated_at)
             VALUES (?1, ?2, 'comment', ?3, ?4, ?5, ?5)",
            params![id, issue_id, author_id, body, now],
        )?;
        tx.execute(
            "UPDATE issues SET updated_at = ?2 WHERE id = ?1",
            params![issue_id, now],
        )?;
        let c = tx.query_row(
            &format!("{COMMENT_SELECT} WHERE c.id = ?1"),
            params![id],
            row_to_comment,
        )?;
        tx.commit()?;
        Ok(c)
    }

    fn list_issue_comments(&self, issue_id: &str) -> Result<Vec<IssueComment>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{COMMENT_SELECT} WHERE c.issue_id = ?1 ORDER BY c.created_at, c.rowid"
        ))?;
        let rows = stmt.query_map(params![issue_id], row_to_comment)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn get_issue_comment(&self, id: &str) -> Result<Option<(IssueComment, String)>> {
        self.conn()
            .query_row(
                &format!("{COMMENT_SELECT} JOIN issues i ON i.id = c.issue_id WHERE c.id = ?1")
                    .replace("SELECT c.id,", "SELECT i.repo_id, c.id,"),
                params![id],
                |r| {
                    let repo_id: String = r.get(0)?;
                    Ok((row_to_comment_at(r, 1)?, repo_id))
                },
            )
            .optional()
            .map_err(Error::from)
    }

    fn update_issue_comment(&self, id: &str, body: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE issue_comments SET body = ?2, updated_at = ?3 WHERE id = ?1 AND event = 'comment'",
            params![id, body, format_datetime(&Timestamp::now())],
        )?;
        Ok(())
    }

    fn delete_issue_comment(&self, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM issue_comments WHERE id = ?1 AND event = 'comment'",
            params![id],
        )? > 0)
    }

    fn count_tracker_posts_since(&self, author_id: &str, since: Timestamp) -> Result<i64> {
        let since = format_datetime(&since);
        self.conn()
            .query_row(
                "SELECT (SELECT COUNT(*) FROM issues WHERE author_id = ?1 AND created_at >= ?2)
                      + (SELECT COUNT(*) FROM issue_comments
                         WHERE author_id = ?1 AND event = 'comment' AND created_at >= ?2)
                      + (SELECT COUNT(*) FROM pull_reviews WHERE author_id = ?1 AND created_at >= ?2)",
                params![author_id, since],
                |r| r.get(0),
            )
            .map_err(Error::from)
    }

    fn find_open_pull(
        &self,
        repo_id: &str,
        base: &str,
        head: &str,
        head_repo_id: Option<&str>,
    ) -> Result<Option<Issue>> {
        let conn = self.conn();
        let found = conn
            .query_row(
                &format!(
                    "{ISSUE_SELECT} WHERE i.repo_id = ?1 AND i.kind = 'pull' AND i.state = 'open'
                     AND i.base_ref = ?2 AND i.head_ref = ?3
                     AND COALESCE(i.head_repo_id, '') = COALESCE(?4, '')"
                ),
                params![repo_id, base, head, head_repo_id],
                row_to_issue,
            )
            .optional()?;
        attach_one(&conn, found).map_err(Error::from)
    }

    // ---- labels and assignees ----

    fn list_labels(&self, repo_id: &str) -> Result<Vec<Label>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT l.id, l.repo_id, l.name, l.color, l.description,
                    (SELECT COUNT(*) FROM issue_labels il JOIN issues i ON i.id = il.issue_id
                     WHERE il.label_id = l.id AND i.state = 'open')
             FROM labels l WHERE l.repo_id = ?1 ORDER BY l.name",
        )?;
        let rows = stmt.query_map(params![repo_id], row_to_label)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn get_label_by_name(&self, repo_id: &str, name: &str) -> Result<Option<Label>> {
        self.conn()
            .query_row(
                "SELECT id, repo_id, name, color, description, 0 FROM labels
                 WHERE repo_id = ?1 AND name = ?2",
                params![repo_id, name],
                row_to_label,
            )
            .optional()
            .map_err(Error::from)
    }

    fn create_label(&self, label: &Label) -> Result<()> {
        self.conn().execute(
            "INSERT INTO labels (id, repo_id, name, color, description, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                label.id,
                label.repo_id,
                label.name,
                label.color,
                label.description,
                format_datetime(&Timestamp::now())
            ],
        )?;
        Ok(())
    }

    fn update_label(&self, label: &Label) -> Result<()> {
        let n = self.conn().execute(
            "UPDATE labels SET name = ?3, color = ?4, description = ?5
             WHERE id = ?1 AND repo_id = ?2",
            params![
                label.id,
                label.repo_id,
                label.name,
                label.color,
                label.description
            ],
        )?;
        if n == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }

    fn delete_label(&self, repo_id: &str, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM labels WHERE id = ?1 AND repo_id = ?2",
            params![id, repo_id],
        )? > 0)
    }

    fn has_any_user(&self) -> Result<bool> {
        Ok(self
            .conn()
            .query_row("SELECT EXISTS(SELECT 1 FROM user_accounts)", [], |row| {
                row.get::<_, bool>(0)
            })?)
    }

    fn get_instance_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT value FROM instance_settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn set_instance_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO instance_settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    fn get_label_policy(&self, repo_id: &str) -> Result<String> {
        Ok(self
            .conn()
            .query_row(
                "SELECT label_policy FROM repo_tracker_settings WHERE repo_id = ?1",
                params![repo_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "author".to_string()))
    }

    fn set_label_policy(&self, repo_id: &str, policy: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO repo_tracker_settings (repo_id, label_policy) VALUES (?1, ?2)
             ON CONFLICT(repo_id) DO UPDATE SET label_policy = excluded.label_policy",
            params![repo_id, policy],
        )?;
        Ok(())
    }

    fn set_issue_labels(&self, issue_id: &str, label_ids: &[String]) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        tx.execute(
            "DELETE FROM issue_labels WHERE issue_id = ?1",
            params![issue_id],
        )?;
        for l in label_ids {
            tx.execute(
                "INSERT OR IGNORE INTO issue_labels (issue_id, label_id) VALUES (?1, ?2)",
                params![issue_id, l],
            )?;
        }
        tx.execute(
            "UPDATE issues SET updated_at = ?2 WHERE id = ?1",
            params![issue_id, format_datetime(&Timestamp::now())],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn set_issue_assignees(&self, issue_id: &str, user_ids: &[String]) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        tx.execute(
            "DELETE FROM issue_assignees WHERE issue_id = ?1",
            params![issue_id],
        )?;
        for u in user_ids {
            tx.execute(
                "INSERT OR IGNORE INTO issue_assignees (issue_id, user_id) VALUES (?1, ?2)",
                params![issue_id, u],
            )?;
        }
        tx.execute(
            "UPDATE issues SET updated_at = ?2 WHERE id = ?1",
            params![issue_id, format_datetime(&Timestamp::now())],
        )?;
        tx.commit()?;
        Ok(())
    }

    // ---- forks ----

    fn set_fork_parent(&self, repo_id: &str, parent_id: &str) -> Result<()> {
        self.conn().execute(
            "INSERT INTO repo_forks (repo_id, parent_id) VALUES (?1, ?2)
             ON CONFLICT(repo_id) DO UPDATE SET parent_id = excluded.parent_id",
            params![repo_id, parent_id],
        )?;
        Ok(())
    }

    fn get_fork_parent(&self, repo_id: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT parent_id FROM repo_forks WHERE repo_id = ?1",
                params![repo_id],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    fn list_fork_ids(&self, parent_id: &str) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT f.repo_id FROM repo_forks f JOIN repos r ON r.id = f.repo_id
             WHERE f.parent_id = ?1 ORDER BY r.created_at DESC LIMIT 500",
        )?;
        let rows = stmt.query_map(params![parent_id], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    // ---- notifications ----

    fn notify(&self, items: &[NewNotification]) -> Result<Vec<String>> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let now = format_datetime(&Timestamp::now());
        let mut fresh = Vec::new();
        for n in items {
            // 0: none yet, 1: unread, 2: read
            let before: Option<Option<String>> = tx
                .query_row(
                    "SELECT read_at FROM notifications WHERE user_id = ?1 AND issue_id = ?2",
                    params![n.user_id, n.issue_id],
                    |r| r.get(0),
                )
                .optional()?;
            // the reason that says the most stays: being mentioned beats being a bystander
            tx.execute(
                "INSERT INTO notifications (id, user_id, issue_id, reason, actor_id, summary, created_at, updated_at, read_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, NULL)
                 ON CONFLICT(user_id, issue_id) DO UPDATE SET
                    reason = CASE WHEN notifications.read_at IS NOT NULL THEN excluded.reason
                                  WHEN (CASE excluded.reason WHEN 'mention' THEN 5 WHEN 'assigned' THEN 4 WHEN 'author' THEN 3 WHEN 'owner' THEN 2 ELSE 1 END)
                                     > (CASE notifications.reason WHEN 'mention' THEN 5 WHEN 'assigned' THEN 4 WHEN 'author' THEN 3 WHEN 'owner' THEN 2 ELSE 1 END)
                                  THEN excluded.reason ELSE notifications.reason END,
                    actor_id = excluded.actor_id,
                    summary = excluded.summary,
                    updated_at = excluded.updated_at,
                    read_at = NULL",
                params![
                    uuid::Uuid::new_v4().to_string(),
                    n.user_id,
                    n.issue_id,
                    n.reason,
                    n.actor_id,
                    n.summary,
                    now
                ],
            )?;
            if !matches!(before, Some(None)) {
                fresh.push(n.user_id.clone());
            }
            // a person keeps their newest thousand
            tx.execute(
                "DELETE FROM notifications WHERE user_id = ?1 AND id NOT IN
                 (SELECT id FROM notifications WHERE user_id = ?1 ORDER BY updated_at DESC LIMIT 1000)",
                params![n.user_id],
            )?;
        }
        tx.commit()?;
        Ok(fresh)
    }

    fn list_notifications(
        &self,
        user_id: &str,
        unread_only: bool,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<NotificationView>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT n.id, n.reason, n.summary, COALESCE(a.username, 'ghost'), n.updated_at, n.read_at IS NOT NULL,
                    i.kind, i.number, i.title, i.state, ns.name, r.name, r.id
             FROM notifications n
             JOIN issues i ON i.id = n.issue_id
             JOIN repos r ON r.id = i.repo_id
             JOIN namespaces ns ON ns.id = r.namespace_id
             LEFT JOIN user_accounts a ON a.id = n.actor_id
             WHERE n.user_id = ?1 AND (?2 = 0 OR n.read_at IS NULL)
             ORDER BY n.updated_at DESC, n.id
             LIMIT ?3 OFFSET ?4",
        )?;
        let rows = stmt.query_map(
            params![user_id, unread_only as i64, limit as i64, offset as i64],
            |r| {
                Ok(NotificationView {
                    id: r.get(0)?,
                    reason: r.get(1)?,
                    summary: r.get(2)?,
                    actor: r.get(3)?,
                    updated_at: parse_datetime(&r.get::<_, String>(4)?),
                    read: r.get(5)?,
                    kind: r.get(6)?,
                    number: r.get(7)?,
                    title: r.get(8)?,
                    state: r.get(9)?,
                    owner: r.get(10)?,
                    repo: r.get(11)?,
                    repo_id: r.get(12)?,
                })
            },
        )?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn count_unread_notifications(&self, user_id: &str) -> Result<i64> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM notifications WHERE user_id = ?1 AND read_at IS NULL",
            params![user_id],
            |r| r.get(0),
        )?)
    }

    fn mark_notification_read(&self, user_id: &str, id: &str) -> Result<bool> {
        let now = format_datetime(&Timestamp::now());
        Ok(self.conn().execute(
            "UPDATE notifications SET read_at = COALESCE(read_at, ?3) WHERE user_id = ?1 AND id = ?2",
            params![user_id, id, now],
        )? > 0)
    }

    fn mark_thread_notification_read(&self, user_id: &str, issue_id: &str) -> Result<()> {
        let now = format_datetime(&Timestamp::now());
        self.conn().execute(
            "UPDATE notifications SET read_at = ?3 WHERE user_id = ?1 AND issue_id = ?2 AND read_at IS NULL",
            params![user_id, issue_id, now],
        )?;
        Ok(())
    }

    fn mark_all_notifications_read(&self, user_id: &str) -> Result<usize> {
        let now = format_datetime(&Timestamp::now());
        Ok(self.conn().execute(
            "UPDATE notifications SET read_at = ?2 WHERE user_id = ?1 AND read_at IS NULL",
            params![user_id, now],
        )?)
    }

    fn thread_participants(&self, issue_id: &str) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT author_id FROM issues WHERE id = ?1
             UNION SELECT author_id FROM issue_comments WHERE issue_id = ?1 AND event = 'comment'",
        )?;
        let rows = stmt.query_map(params![issue_id], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn get_notify_email(&self, user_id: &str) -> Result<bool> {
        Ok(self
            .conn()
            .query_row(
                "SELECT notify_email FROM user_settings WHERE user_id = ?1",
                params![user_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0)
            != 0)
    }

    fn set_notify_email(&self, user_id: &str, on: bool) -> Result<()> {
        self.conn().execute(
            "INSERT INTO user_settings (user_id, notify_email) VALUES (?1, ?2)
             ON CONFLICT(user_id) DO UPDATE SET notify_email = excluded.notify_email",
            params![user_id, on as i64],
        )?;
        Ok(())
    }

    // ---- reviews ----

    fn add_review(&self, review: &NewReview) -> Result<Review> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let id = uuid::Uuid::new_v4().to_string();
        let now = Timestamp::now();
        let at = format_datetime(&now);
        tx.execute(
            "INSERT INTO pull_reviews (id, issue_id, author_id, state, body, head_sha, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                review.issue_id,
                review.author_id,
                review.state,
                review.body,
                review.head_sha,
                at
            ],
        )?;
        let mut comments = Vec::new();
        for c in &review.comments {
            let cid = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO review_comments (id, review_id, path, side, line, body, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![cid, id, c.path, c.side, c.line, c.body, at],
            )?;
            comments.push(LineComment {
                id: cid,
                path: c.path.clone(),
                side: c.side.clone(),
                line: c.line,
                body: c.body.clone(),
                created_at: now,
            });
        }
        tx.execute(
            "UPDATE issues SET updated_at = ?2 WHERE id = ?1",
            params![review.issue_id, at],
        )?;
        let author: String = tx
            .query_row(
                "SELECT username FROM user_accounts WHERE id = ?1",
                params![review.author_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "ghost".into());
        tx.commit()?;
        Ok(Review {
            id,
            issue_id: review.issue_id.clone(),
            author_id: review.author_id.clone(),
            author,
            state: review.state.clone(),
            body: review.body.clone(),
            head_sha: review.head_sha.clone(),
            created_at: now,
            comments,
        })
    }

    fn list_reviews(&self, issue_id: &str) -> Result<Vec<Review>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT r.id, r.issue_id, r.author_id, COALESCE(u.username, 'ghost'), r.state, r.body, r.head_sha, r.created_at
             FROM pull_reviews r LEFT JOIN user_accounts u ON u.id = r.author_id
             WHERE r.issue_id = ?1 ORDER BY r.created_at, r.id",
        )?;
        let mut reviews = stmt
            .query_map(params![issue_id], |r| {
                Ok(Review {
                    id: r.get(0)?,
                    issue_id: r.get(1)?,
                    author_id: r.get(2)?,
                    author: r.get(3)?,
                    state: r.get(4)?,
                    body: r.get(5)?,
                    head_sha: r.get(6)?,
                    created_at: parse_datetime(&r.get::<_, String>(7)?),
                    comments: Vec::new(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut cstmt = conn.prepare(
            "SELECT c.review_id, c.id, c.path, c.side, c.line, c.body, c.created_at
             FROM review_comments c JOIN pull_reviews r ON r.id = c.review_id
             WHERE r.issue_id = ?1 ORDER BY c.created_at, c.path, c.line, c.id",
        )?;
        let mut by_review: HashMap<String, Vec<LineComment>> = HashMap::new();
        let rows = cstmt.query_map(params![issue_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                LineComment {
                    id: r.get(1)?,
                    path: r.get(2)?,
                    side: r.get(3)?,
                    line: r.get(4)?,
                    body: r.get(5)?,
                    created_at: parse_datetime(&r.get::<_, String>(6)?),
                },
            ))
        })?;
        for row in rows {
            let (rid, c) = row?;
            by_review.entry(rid).or_default().push(c);
        }
        for r in &mut reviews {
            r.comments = by_review.remove(&r.id).unwrap_or_default();
        }
        Ok(reviews)
    }

    // ---- webhooks ----

    fn list_webhooks(&self, repo_id: &str) -> Result<Vec<Webhook>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{HOOK_SELECT} WHERE repo_id = ?1 ORDER BY created_at, id"
        ))?;
        let rows = stmt.query_map(params![repo_id], row_to_hook)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn webhooks_for_event(&self, repo_id: &str, event: &str) -> Result<Vec<Webhook>> {
        Ok(self
            .list_webhooks(repo_id)?
            .into_iter()
            .filter(|h| h.active && h.events.iter().any(|e| e == event))
            .collect())
    }

    fn get_webhook(&self, repo_id: &str, id: &str) -> Result<Option<Webhook>> {
        self.conn()
            .query_row(
                &format!("{HOOK_SELECT} WHERE repo_id = ?1 AND id = ?2"),
                params![repo_id, id],
                row_to_hook,
            )
            .optional()
            .map_err(Error::from)
    }

    fn create_webhook(&self, hook: &Webhook, max_per_repo: usize) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM webhooks WHERE repo_id = ?1",
            params![hook.repo_id],
            |r| r.get(0),
        )?;
        if n as usize >= max_per_repo {
            return Err(Error::LimitExceeded(format!(
                "at most {max_per_repo} webhooks per repository"
            )));
        }
        tx.execute(
            "INSERT INTO webhooks (id, repo_id, url, secret, events, active, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
            params![
                hook.id,
                hook.repo_id,
                hook.url,
                hook.secret,
                hook.events.join(","),
                hook.active as i64,
                format_datetime(&hook.created_at)
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn update_webhook(&self, hook: &Webhook) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE webhooks SET url = ?3, secret = ?4, events = ?5, active = ?6, updated_at = ?7
             WHERE repo_id = ?1 AND id = ?2",
            params![
                hook.repo_id,
                hook.id,
                hook.url,
                hook.secret,
                hook.events.join(","),
                hook.active as i64,
                format_datetime(&Timestamp::now())
            ],
        )? > 0)
    }

    fn delete_webhook(&self, repo_id: &str, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM webhooks WHERE repo_id = ?1 AND id = ?2",
            params![repo_id, id],
        )? > 0)
    }

    fn record_delivery(&self, d: &WebhookDelivery) -> Result<()> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        tx.execute(
            "INSERT INTO webhook_deliveries (id, hook_id, event, status, error, duration_ms, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                d.id,
                d.hook_id,
                d.event,
                d.status,
                d.error,
                d.duration_ms,
                format_datetime(&d.created_at)
            ],
        )?;
        tx.execute(
            "DELETE FROM webhook_deliveries WHERE hook_id = ?1 AND id NOT IN
             (SELECT id FROM webhook_deliveries WHERE hook_id = ?1 ORDER BY created_at DESC, id LIMIT 50)",
            params![d.hook_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn list_deliveries(&self, hook_id: &str, limit: usize) -> Result<Vec<WebhookDelivery>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, hook_id, event, status, error, duration_ms, created_at
             FROM webhook_deliveries WHERE hook_id = ?1 ORDER BY created_at DESC, id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![hook_id, limit as i64], |r| {
            Ok(WebhookDelivery {
                id: r.get(0)?,
                hook_id: r.get(1)?,
                event: r.get(2)?,
                status: r.get(3)?,
                error: r.get(4)?,
                duration_ms: r.get(5)?,
                created_at: parse_datetime(&r.get::<_, String>(6)?),
            })
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn list_webhook_secrets(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn();
        let mut stmt =
            conn.prepare("SELECT id, secret FROM webhooks WHERE secret != '' ORDER BY id")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Error::from)
    }

    fn update_webhook_secret(&self, id: &str, secret: &str) -> Result<()> {
        self.conn().execute(
            "UPDATE webhooks SET secret = ?2 WHERE id = ?1",
            params![id, secret],
        )?;
        Ok(())
    }

    // Moderation

    fn create_report(&self, report: &Report, max_open: usize) -> Result<Report> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        // the same person reporting the same thing again changes nothing
        let existing: Option<String> = tx
            .query_row(
                "SELECT id FROM reports WHERE reporter_id = ?1 AND kind = ?2 AND status = 'open'
                   AND COALESCE(repo_id, '') = ?3 AND COALESCE(user_id, '') = ?4
                   AND COALESCE(issue_id, '') = ?5",
                params![
                    report.reporter_id,
                    report.kind,
                    report.repo_id.clone().unwrap_or_default(),
                    report.user_id.clone().unwrap_or_default(),
                    report.issue_id.clone().unwrap_or_default()
                ],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            tx.commit()?;
            return self.get_report(&id)?.ok_or(Error::NotFound);
        }
        let open: i64 = tx.query_row(
            "SELECT COUNT(*) FROM reports WHERE reporter_id = ?1 AND status = 'open'",
            params![report.reporter_id],
            |r| r.get(0),
        )?;
        if open as usize >= max_open {
            return Err(Error::LimitExceeded(format!(
                "at most {max_open} open reports per person"
            )));
        }
        tx.execute(
            "INSERT INTO reports (id, reporter_id, kind, repo_id, user_id, issue_id, label, path,
                                  reason, details, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                report.id,
                report.reporter_id,
                report.kind,
                report.repo_id,
                report.user_id,
                report.issue_id,
                report.label,
                report.path,
                report.reason,
                report.details,
                format_datetime(&report.created_at)
            ],
        )?;
        tx.commit()?;
        self.get_report(&report.id)?.ok_or(Error::NotFound)
    }

    fn list_reports(&self, status: &str, limit: usize) -> Result<Vec<Report>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{REPORT_SELECT} WHERE (?1 = 'all' OR r.status = ?1)
             ORDER BY r.created_at DESC, r.id LIMIT ?2"
        ))?;
        let rows = stmt.query_map(params![status, limit as i64], row_to_report)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn get_report(&self, id: &str) -> Result<Option<Report>> {
        let conn = self.conn();
        conn.query_row(
            &format!("{REPORT_SELECT} WHERE r.id = ?1"),
            params![id],
            row_to_report,
        )
        .optional()
        .map_err(Error::from)
    }

    fn count_open_reports(&self) -> Result<i64> {
        Ok(self.conn().query_row(
            "SELECT COUNT(*) FROM reports WHERE status = 'open'",
            [],
            |r| r.get(0),
        )?)
    }

    fn resolve_report(
        &self,
        id: &str,
        status: &str,
        note: &str,
        resolved_by: &str,
        at: &Timestamp,
    ) -> Result<bool> {
        Ok(self.conn().execute(
            "UPDATE reports SET status = ?2, note = ?3, resolved_by = ?4, resolved_at = ?5
             WHERE id = ?1 AND status = 'open'",
            params![id, status, note, resolved_by, format_datetime(at)],
        )? > 0)
    }

    fn set_takedown(
        &self,
        repo_id: &str,
        reason: &str,
        taken_by: Option<&str>,
        at: &Timestamp,
    ) -> Result<()> {
        self.conn().execute(
            "INSERT INTO repo_takedowns (repo_id, reason, taken_by, taken_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(repo_id) DO UPDATE SET reason = excluded.reason",
            params![repo_id, reason, taken_by, format_datetime(at)],
        )?;
        Ok(())
    }

    fn clear_takedown(&self, repo_id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM repo_takedowns WHERE repo_id = ?1",
            params![repo_id],
        )? > 0)
    }

    fn get_takedown(&self, repo_id: &str) -> Result<Option<Takedown>> {
        let conn = self.conn();
        conn.query_row(
            &format!("{TAKEDOWN_SELECT} WHERE t.repo_id = ?1"),
            params![repo_id],
            row_to_takedown,
        )
        .optional()
        .map_err(Error::from)
    }

    fn list_takedowns(&self) -> Result<Vec<Takedown>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!("{TAKEDOWN_SELECT} ORDER BY t.taken_at DESC"))?;
        let rows = stmt.query_map([], row_to_takedown)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn list_branch_protections(&self, repo_id: &str) -> Result<Vec<BranchProtection>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "{PROTECTION_SELECT} WHERE repo_id = ?1 ORDER BY created_at, pattern"
        ))?;
        let rows = stmt.query_map(params![repo_id], row_to_protection)?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Error::from)
    }

    fn save_branch_protection(
        &self,
        rule: &BranchProtection,
        max: usize,
    ) -> Result<BranchProtection> {
        let mut conn = self.conn();
        let tx = begin_write(&mut conn)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT id FROM branch_protections WHERE repo_id = ?1 AND pattern = ?2",
                params![rule.repo_id, rule.pattern],
                |r| r.get(0),
            )
            .optional()?;
        let id = match existing {
            Some(id) => {
                tx.execute(
                    "UPDATE branch_protections SET restrict_pushes = ?2, block_force_push = ?3,
                     block_deletion = ?4, required_approvals = ?5, dismiss_stale = ?6,
                     block_changes_requested = ?7, enforce_admins = ?8 WHERE id = ?1",
                    params![
                        id,
                        rule.restrict_pushes,
                        rule.block_force_push,
                        rule.block_deletion,
                        rule.required_approvals,
                        rule.dismiss_stale,
                        rule.block_changes_requested,
                        rule.enforce_admins
                    ],
                )?;
                id
            }
            None => {
                let n: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM branch_protections WHERE repo_id = ?1",
                    params![rule.repo_id],
                    |r| r.get(0),
                )?;
                if n as usize >= max {
                    return Err(Error::LimitExceeded(format!(
                        "at most {max} protection rules per repository"
                    )));
                }
                tx.execute(
                    "INSERT INTO branch_protections (id, repo_id, pattern, restrict_pushes,
                     block_force_push, block_deletion, required_approvals, dismiss_stale,
                     block_changes_requested, enforce_admins, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        rule.id,
                        rule.repo_id,
                        rule.pattern,
                        rule.restrict_pushes,
                        rule.block_force_push,
                        rule.block_deletion,
                        rule.required_approvals,
                        rule.dismiss_stale,
                        rule.block_changes_requested,
                        rule.enforce_admins,
                        format_datetime(&rule.created_at)
                    ],
                )?;
                rule.id.clone()
            }
        };
        let saved = tx.query_row(
            &format!("{PROTECTION_SELECT} WHERE id = ?1"),
            params![id],
            row_to_protection,
        )?;
        tx.commit()?;
        Ok(saved)
    }

    fn delete_branch_protection(&self, repo_id: &str, id: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM branch_protections WHERE repo_id = ?1 AND id = ?2",
            params![repo_id, id],
        )? > 0)
    }

    fn set_suspension(&self, user_id: &str, reason: &str, at: &Timestamp) -> Result<()> {
        self.conn().execute(
            "INSERT INTO user_suspensions (user_id, reason, suspended_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(user_id) DO UPDATE SET reason = excluded.reason",
            params![user_id, reason, format_datetime(at)],
        )?;
        Ok(())
    }

    fn clear_suspension(&self, user_id: &str) -> Result<()> {
        self.conn().execute(
            "DELETE FROM user_suspensions WHERE user_id = ?1",
            params![user_id],
        )?;
        Ok(())
    }

    fn get_suspension_reason(&self, user_id: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT reason FROM user_suspensions WHERE user_id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?)
    }
}

const REPORT_SELECT: &str =
    "SELECT r.id, r.reporter_id, COALESCE(a.username, ''), r.kind, r.repo_id,
        r.user_id, r.issue_id, r.label, r.path, r.reason, r.details, r.status, r.note,
        b.username, r.created_at, r.resolved_at
    FROM reports r
    LEFT JOIN user_accounts a ON a.id = r.reporter_id
    LEFT JOIN user_accounts b ON b.id = r.resolved_by";

fn row_to_report(r: &rusqlite::Row<'_>) -> rusqlite::Result<Report> {
    Ok(Report {
        id: r.get(0)?,
        reporter_id: r.get(1)?,
        reporter: r.get(2)?,
        kind: r.get(3)?,
        repo_id: r.get(4)?,
        user_id: r.get(5)?,
        issue_id: r.get(6)?,
        label: r.get(7)?,
        path: r.get(8)?,
        reason: r.get(9)?,
        details: r.get(10)?,
        status: r.get(11)?,
        note: r.get(12)?,
        resolved_by: r.get(13)?,
        created_at: parse_datetime(&r.get::<_, String>(14)?),
        resolved_at: r.get::<_, Option<String>>(15)?.map(|s| parse_datetime(&s)),
    })
}

const TAKEDOWN_SELECT: &str = "SELECT t.repo_id, t.reason, u.username, t.taken_at,
        n.name || '/' || r.name
    FROM repo_takedowns t
    JOIN repos r ON r.id = t.repo_id
    JOIN namespaces n ON n.id = r.namespace_id
    LEFT JOIN user_accounts u ON u.id = t.taken_by";

const PROTECTION_SELECT: &str = "SELECT id, repo_id, pattern, restrict_pushes, block_force_push,
     block_deletion, required_approvals, dismiss_stale, block_changes_requested, enforce_admins,
     created_at FROM branch_protections";

fn row_to_protection(r: &rusqlite::Row<'_>) -> rusqlite::Result<BranchProtection> {
    Ok(BranchProtection {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        pattern: r.get(2)?,
        restrict_pushes: r.get(3)?,
        block_force_push: r.get(4)?,
        block_deletion: r.get(5)?,
        required_approvals: r.get(6)?,
        dismiss_stale: r.get(7)?,
        block_changes_requested: r.get(8)?,
        enforce_admins: r.get(9)?,
        created_at: parse_datetime(&r.get::<_, String>(10)?),
    })
}

fn row_to_takedown(r: &rusqlite::Row<'_>) -> rusqlite::Result<Takedown> {
    Ok(Takedown {
        repo_id: r.get(0)?,
        reason: r.get(1)?,
        taken_by: r.get(2)?,
        taken_at: parse_datetime(&r.get::<_, String>(3)?),
        repo: r.get(4)?,
    })
}

fn row_to_label(r: &rusqlite::Row<'_>) -> rusqlite::Result<Label> {
    Ok(Label {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        name: r.get(2)?,
        color: r.get(3)?,
        description: r.get(4)?,
        open: r.get(5)?,
    })
}

/// Fills in the labels and assignees of `issues` with two queries, however many there are.
fn attach_meta(conn: &Connection, issues: &mut [Issue]) -> rusqlite::Result<()> {
    if issues.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = issues.iter().map(|i| i.id.as_str()).collect();
    let marks = vec!["?"; ids.len()].join(",");
    let by_id: HashMap<&str, usize> = ids.iter().enumerate().map(|(n, id)| (*id, n)).collect();
    let args: Vec<&dyn rusqlite::ToSql> = ids.iter().map(|i| i as &dyn rusqlite::ToSql).collect();

    let mut labels: Vec<(usize, LabelRef)> = Vec::new();
    {
        let mut stmt = conn.prepare(&format!(
            "SELECT il.issue_id, l.name, l.color, l.description FROM issue_labels il
             JOIN labels l ON l.id = il.label_id WHERE il.issue_id IN ({marks}) ORDER BY l.name"
        ))?;
        let rows = stmt.query_map(args.as_slice(), |r| {
            Ok((
                r.get::<_, String>(0)?,
                LabelRef {
                    name: r.get(1)?,
                    color: r.get(2)?,
                    description: r.get(3)?,
                },
            ))
        })?;
        for row in rows {
            let (id, l) = row?;
            if let Some(n) = by_id.get(id.as_str()) {
                labels.push((*n, l));
            }
        }
    }
    let mut people: Vec<(usize, String)> = Vec::new();
    {
        let mut stmt = conn.prepare(&format!(
            "SELECT a.issue_id, n.name FROM issue_assignees a
             JOIN users u ON u.id = a.user_id JOIN principals p ON p.id = u.principal_id
             JOIN namespaces n ON n.id = p.primary_namespace_id
             WHERE a.issue_id IN ({marks}) ORDER BY n.name"
        ))?;
        let rows = stmt.query_map(args.as_slice(), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, name) = row?;
            if let Some(n) = by_id.get(id.as_str()) {
                people.push((*n, name));
            }
        }
    }
    for (n, l) in labels {
        issues[n].labels.push(l);
    }
    for (n, name) in people {
        issues[n].assignees.push(name);
    }
    Ok(())
}

fn attach_one(conn: &Connection, issue: Option<Issue>) -> rusqlite::Result<Option<Issue>> {
    match issue {
        Some(i) => {
            let mut v = [i];
            attach_meta(conn, &mut v)?;
            let [i] = v;
            Ok(Some(i))
        }
        None => Ok(None),
    }
}

// ---- issues and pull requests: row mapping and filters ----

/// Who wrote it is looked up through the account's primary namespace; a deleted account is `ghost`.
const ISSUE_SELECT: &str = "SELECT i.id, i.repo_id, i.number, i.kind, i.title, i.body, i.state, i.author_id,
        COALESCE((SELECT n.name FROM users u JOIN principals p ON p.id = u.principal_id
                  JOIN namespaces n ON n.id = p.primary_namespace_id WHERE u.id = i.author_id), 'ghost'),
        i.base_ref, i.head_ref, i.base_sha, i.head_sha, i.merge_sha,
        (SELECT n.name FROM users u JOIN principals p ON p.id = u.principal_id
         JOIN namespaces n ON n.id = p.primary_namespace_id WHERE u.id = i.merged_by),
        i.created_at, i.updated_at, i.closed_at,
        (SELECT COUNT(*) FROM issue_comments c WHERE c.issue_id = i.id AND c.event = 'comment'),
        i.head_repo_id
 FROM issues i";

const COMMENT_SELECT: &str = "SELECT c.id, c.issue_id, c.event, c.author_id,
        COALESCE((SELECT n.name FROM users u JOIN principals p ON p.id = u.principal_id
                  JOIN namespaces n ON n.id = p.primary_namespace_id WHERE u.id = c.author_id), 'ghost'),
        c.body, c.created_at, c.updated_at
 FROM issue_comments c";

const HOOK_SELECT: &str =
    "SELECT id, repo_id, url, secret, events, active, created_at, updated_at FROM webhooks";

fn row_to_hook(r: &rusqlite::Row<'_>) -> rusqlite::Result<Webhook> {
    Ok(Webhook {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        url: r.get(2)?,
        secret: r.get(3)?,
        events: r
            .get::<_, String>(4)?
            .split(',')
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect(),
        active: r.get::<_, i64>(5)? != 0,
        created_at: parse_datetime(&r.get::<_, String>(6)?),
        updated_at: parse_datetime(&r.get::<_, String>(7)?),
    })
}

fn row_to_issue(r: &rusqlite::Row<'_>) -> rusqlite::Result<Issue> {
    Ok(Issue {
        id: r.get(0)?,
        repo_id: r.get(1)?,
        number: r.get(2)?,
        kind: r.get(3)?,
        title: r.get(4)?,
        body: r.get(5)?,
        state: r.get(6)?,
        author_id: r.get(7)?,
        author: r.get(8)?,
        base_ref: r.get(9)?,
        head_ref: r.get(10)?,
        base_sha: r.get(11)?,
        head_sha: r.get(12)?,
        merge_sha: r.get(13)?,
        merged_by: r.get(14)?,
        created_at: parse_datetime(&r.get::<_, String>(15)?),
        updated_at: parse_datetime(&r.get::<_, String>(16)?),
        closed_at: r.get::<_, Option<String>>(17)?.map(|s| parse_datetime(&s)),
        comments: r.get(18)?,
        labels: Vec::new(),
        assignees: Vec::new(),
        head_repo_id: r.get(19)?,
    })
}

fn row_to_comment(r: &rusqlite::Row<'_>) -> rusqlite::Result<IssueComment> {
    row_to_comment_at(r, 0)
}

fn row_to_comment_at(r: &rusqlite::Row<'_>, at: usize) -> rusqlite::Result<IssueComment> {
    Ok(IssueComment {
        id: r.get(at)?,
        issue_id: r.get(at + 1)?,
        event: r.get(at + 2)?,
        author_id: r.get(at + 3)?,
        author: r.get(at + 4)?,
        body: r.get(at + 5)?,
        created_at: parse_datetime(&r.get::<_, String>(at + 6)?),
        updated_at: parse_datetime(&r.get::<_, String>(at + 7)?),
    })
}

/// `WHERE` clause and its arguments for an issue list. `with_state` adds the state filter (the
/// counts need both states).
fn issue_filter_sql(repo_id: &str, f: &IssueFilter, with_state: bool) -> (String, Vec<String>) {
    let mut args = vec![repo_id.to_string(), f.kind.clone()];
    let mut clause = String::from("i.repo_id = ?1 AND i.kind = ?2");
    if with_state {
        match f.state.as_deref() {
            Some("open") => clause.push_str(" AND i.state = 'open'"),
            Some("closed") => clause.push_str(" AND i.state != 'open'"),
            _ => {}
        }
    }
    if let Some(a) = &f.author_id {
        args.push(a.clone());
        clause.push_str(&format!(" AND i.author_id = ?{}", args.len()));
    }
    if let Some(l) = &f.label {
        args.push(l.clone());
        clause.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM issue_labels il JOIN labels l ON l.id = il.label_id
               WHERE il.issue_id = i.id AND l.name = ?{})",
            args.len()
        ));
    }
    if let Some(a) = &f.assignee_id {
        args.push(a.clone());
        clause.push_str(&format!(
            " AND EXISTS (SELECT 1 FROM issue_assignees ia WHERE ia.issue_id = i.id AND ia.user_id = ?{})",
            args.len()
        ));
    }
    let q = f.query.trim();
    if !q.is_empty() {
        let like = format!(
            "%{}%",
            q.replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        args.push(like);
        let n = args.len();
        clause.push_str(&format!(
            " AND (i.title LIKE ?{n} ESCAPE '\\' OR i.body LIKE ?{n} ESCAPE '\\')"
        ));
    }
    (clause, args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_initialize_creates_tables() {
        let temp = TempDir::new().unwrap();
        let store = SqliteStore::new(temp.path().join("test.db")).unwrap();
        store.initialize().unwrap();

        let conn = store.conn();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();

        assert!(tables.contains(&"namespaces".to_string()));
        assert!(tables.contains(&"principals".to_string()));
        assert!(tables.contains(&"tokens".to_string()));
        assert!(tables.contains(&"repos".to_string()));
        assert!(tables.contains(&"tags".to_string()));
        assert!(tables.contains(&"repo_tags".to_string()));
        assert!(tables.contains(&"folders".to_string()));
        assert!(tables.contains(&"principal_namespace_grants".to_string()));
        assert!(tables.contains(&"principal_repo_grants".to_string()));
        assert!(tables.contains(&"lfs_objects".to_string()));
    }

    #[test]
    fn test_namespace_crud() {
        let temp = TempDir::new().unwrap();
        let store = SqliteStore::new(temp.path().join("test.db")).unwrap();
        store.initialize().unwrap();

        let ns = Namespace {
            id: "ns-1".to_string(),
            name: "test-namespace".to_string(),
            created_at: Timestamp::now(),
            repo_limit: Some(10),
            storage_limit_bytes: Some(1024 * 1024),
            external_id: None,
        };

        store.create_namespace(&ns).unwrap();

        let fetched = store.get_namespace("ns-1").unwrap().unwrap();
        assert_eq!(fetched.name, "test-namespace");
        assert_eq!(fetched.repo_limit, Some(10));

        let by_name = store
            .get_namespace_by_name("test-namespace")
            .unwrap()
            .unwrap();
        assert_eq!(by_name.id, "ns-1");

        let deleted = store.delete_namespace("ns-1").unwrap();
        assert!(deleted);

        let gone = store.get_namespace("ns-1").unwrap();
        assert!(gone.is_none());
    }

    #[test]
    fn test_principal_crud() {
        let temp = TempDir::new().unwrap();
        let store = SqliteStore::new(temp.path().join("test.db")).unwrap();
        store.initialize().unwrap();

        let ns = Namespace {
            id: "ns-1".to_string(),
            name: "test-ns".to_string(),
            created_at: Timestamp::now(),
            repo_limit: None,
            storage_limit_bytes: None,
            external_id: None,
        };
        store.create_namespace(&ns).unwrap();

        let principal = Principal {
            id: "principal-1".to_string(),
            primary_namespace_id: "ns-1".to_string(),
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        };
        store.create_principal(&principal).unwrap();

        let fetched = store.get_principal("principal-1").unwrap().unwrap();
        assert_eq!(fetched.primary_namespace_id, "ns-1");

        let by_ns = store
            .get_principal_by_primary_namespace_id("ns-1")
            .unwrap()
            .unwrap();
        assert_eq!(by_ns.id, "principal-1");
    }

    #[test]
    fn test_token_lookup_collision() {
        let temp = TempDir::new().unwrap();
        let store = SqliteStore::new(temp.path().join("test.db")).unwrap();
        store.initialize().unwrap();

        let token1 = Token {
            id: "token-1".to_string(),
            token_hash: "hash1".to_string(),
            token_lookup: "lookup123".to_string(),
            is_admin: true,
            principal_id: None,
            created_at: Timestamp::now(),
            expires_at: None,
            last_used_at: None,
            scope_repo_id: None,
            scope: None,
        };
        store.create_token(&token1).unwrap();

        let token2 = Token {
            id: "token-2".to_string(),
            token_hash: "hash2".to_string(),
            token_lookup: "lookup123".to_string(), // Same lookup
            is_admin: true,
            principal_id: None,
            created_at: Timestamp::now(),
            expires_at: None,
            last_used_at: None,
            scope_repo_id: None,
            scope: None,
        };

        let result = store.create_token(&token2);
        assert!(matches!(result, Err(Error::TokenLookupCollision)));
    }
}

#[cfg(test)]
mod user_tests {
    use super::*;
    use tempfile::TempDir;

    fn store() -> (TempDir, SqliteStore) {
        let dir = TempDir::new().unwrap();
        let store = SqliteStore::new(dir.path().join("t.db")).unwrap();
        store.initialize().unwrap();
        (dir, store)
    }

    fn account(name: &str, email: &str) -> (Namespace, Principal, User) {
        let now = Timestamp::now();
        let ns = Namespace {
            id: format!("ns-{name}"),
            name: name.to_string(),
            created_at: now,
            repo_limit: None,
            storage_limit_bytes: None,
            external_id: None,
        };
        let principal = Principal {
            id: format!("p-{name}"),
            primary_namespace_id: ns.id.clone(),
            created_at: now,
            updated_at: now,
        };
        let user = User {
            id: format!("u-{name}"),
            principal_id: principal.id.clone(),
            username: String::new(), // ignored on insert; comes from the namespace name
            email: email.to_string(),
            display_name: "Display Name".to_string(),
            password_hash: Some("hash".to_string()),
            is_active: true,
            is_admin: false,
            email_verified: false,
            failed_login_count: 0,
            locked_until: None,
            last_login_at: None,
            created_at: now,
            updated_at: now,
        };
        (ns, principal, user)
    }

    fn token(id: &str, principal_id: &str, expires: Option<Timestamp>) -> Token {
        Token {
            id: id.to_string(),
            token_hash: "sha256$x".to_string(),
            token_lookup: id.to_string(),
            is_admin: false,
            principal_id: Some(principal_id.to_string()),
            created_at: Timestamp::now(),
            expires_at: expires,
            last_used_at: None,
            scope_repo_id: None,
            scope: None,
        }
    }

    #[test]
    fn account_roundtrip_and_username_comes_from_namespace() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "Alice@Example.org");
        s.create_user_account(&ns, &p, &u).unwrap();

        let by_name = s.get_user_by_username("alice").unwrap().unwrap();
        assert_eq!(by_name.id, "u-alice");
        assert_eq!(by_name.username, "alice");
        assert_eq!(by_name.display_name, "Display Name");
        assert_eq!(s.get_user("u-alice").unwrap().unwrap().username, "alice");
        assert_eq!(
            s.get_user_by_principal_id("p-alice").unwrap().unwrap().id,
            "u-alice"
        );
        // email lookups ignore case
        assert_eq!(
            s.get_user_by_email("alice@example.ORG")
                .unwrap()
                .unwrap()
                .id,
            "u-alice"
        );
        assert!(s.get_user_by_username("nobody").unwrap().is_none());
        assert_eq!(s.list_users("", 10).unwrap().len(), 1);
    }

    #[test]
    fn duplicate_email_or_username_is_refused_and_leaves_nothing_behind() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();

        // same email (different case), new username
        let (ns2, p2, u2) = account("bob", "A@EXAMPLE.ORG");
        assert!(matches!(
            s.create_user_account(&ns2, &p2, &u2),
            Err(Error::AlreadyExists)
        ));
        assert!(
            s.get_namespace_by_name("bob").unwrap().is_none(),
            "failed account creation must roll back the namespace"
        );
        assert!(s.get_principal("p-bob").unwrap().is_none());

        // same username, new email
        let (ns3, mut p3, mut u3) = account("alice", "other@example.org");
        let (ns3_id, p3_id) = ("ns-other".to_string(), "p-other".to_string());
        let mut ns3 = ns3;
        ns3.id = ns3_id.clone();
        p3.id = p3_id.clone();
        p3.primary_namespace_id = ns3_id;
        u3.id = "u-other".into();
        u3.principal_id = p3_id;
        assert!(matches!(
            s.create_user_account(&ns3, &p3, &u3),
            Err(Error::AlreadyExists)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_database_files_are_private_to_their_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("girust.db");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        {
            let s = SqliteStore::new(&db).unwrap();
            s.initialize().unwrap();
            assert_eq!(mode(&db), 0o600, "a new database is created private");
        }
        // one that an operator's umask left open is tightened at the next start
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bak = dir.path().join("girust.db.pre-migration-3.bak");
        std::fs::write(&bak, b"old copy").unwrap();
        std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o644)).unwrap();
        let wal = dir.path().join("girust.db-wal");
        std::fs::write(&wal, b"").unwrap();
        std::fs::set_permissions(&wal, std::fs::Permissions::from_mode(0o666)).unwrap();
        let _s = SqliteStore::new(&db).unwrap();
        assert_eq!(mode(&db), 0o600);
        assert_eq!(mode(&wal), 0o600);
        assert_eq!(
            mode(&bak),
            0o600,
            "so are the copies made before a migration"
        );
    }

    #[test]
    fn update_user_persists_login_bookkeeping() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();

        let mut user = s.get_user("u-alice").unwrap().unwrap();
        user.failed_login_count = 3;
        user.locked_until = Some(Timestamp::now() + crate::time::minutes(15));
        user.last_login_at = Some(Timestamp::now());
        user.is_active = false;
        s.update_user(&user).unwrap();

        let back = s.get_user("u-alice").unwrap().unwrap();
        assert_eq!(back.failed_login_count, 3);
        assert!(back.locked_until.is_some() && back.last_login_at.is_some());
        assert!(!back.is_active);

        user.id = "missing".into();
        assert!(matches!(s.update_user(&user), Err(Error::NotFound)));
    }

    #[test]
    fn login_tokens_can_be_revoked_without_touching_api_tokens() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();

        let session = |tid: &str| LoginSession {
            token_id: tid.to_string(),
            user_id: "u-alice".to_string(),
            ip: Some("127.0.0.1".into()),
            user_agent: None,
            created_at: Timestamp::now(),
        };
        s.create_login_session(&token("login1", "p-alice", None), &session("login1"))
            .unwrap();
        s.create_login_session(&token("login2", "p-alice", None), &session("login2"))
            .unwrap();
        s.create_token(&token("api1", "p-alice", None)).unwrap();
        assert_eq!(s.list_user_login_sessions("u-alice").unwrap().len(), 2);

        // keep login2, drop everything else that came from a login
        assert_eq!(
            s.delete_user_login_tokens("u-alice", Some("login2"))
                .unwrap(),
            1
        );
        assert!(s.get_token_by_id("login1").unwrap().is_none());
        assert!(s.get_token_by_id("login2").unwrap().is_some());
        assert!(
            s.get_token_by_id("api1").unwrap().is_some(),
            "API tokens must survive"
        );

        assert_eq!(s.delete_user_login_tokens("u-alice", None).unwrap(), 1);
        assert!(s.list_user_login_sessions("u-alice").unwrap().is_empty());
        assert!(s.get_token_by_id("api1").unwrap().is_some());
    }

    #[test]
    fn expired_tokens_are_purged_and_unexpiring_ones_kept() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        s.create_token(&token(
            "old",
            "p-alice",
            Some(Timestamp::now() - crate::time::hours(1)),
        ))
        .unwrap();
        s.create_token(&token(
            "new",
            "p-alice",
            Some(Timestamp::now() + crate::time::hours(1)),
        ))
        .unwrap();
        s.create_token(&token("forever", "p-alice", None)).unwrap();

        assert_eq!(s.purge_expired_tokens().unwrap(), 1);
        assert!(s.get_token_by_id("old").unwrap().is_none());
        assert!(s.get_token_by_id("new").unwrap().is_some());
        assert!(s.get_token_by_id("forever").unwrap().is_some());
    }

    #[test]
    fn ssh_keys_are_unique_per_fingerprint_and_cascade_with_the_account() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        let (ns2, p2, u2) = account("bob", "b@example.org");
        s.create_user_account(&ns2, &p2, &u2).unwrap();

        let key = |id: &str, user: &str, fp: &str| SshKey {
            id: id.to_string(),
            user_id: user.to_string(),
            title: "laptop".into(),
            key_type: "ssh-ed25519".into(),
            public_key: "ssh-ed25519 AAAA".into(),
            fingerprint_sha256: fp.to_string(),
            created_at: Timestamp::now(),
            last_used_at: None,
            expires_at: None,
            scope_repo_id: None,
            scope: None,
        };
        s.create_ssh_key(&key("k1", "u-alice", "SHA256:aaa"))
            .unwrap();
        // the same key cannot be attached to a second account (or twice to the same one)
        assert!(matches!(
            s.create_ssh_key(&key("k2", "u-bob", "SHA256:aaa")),
            Err(Error::AlreadyExists)
        ));
        assert!(matches!(
            s.create_ssh_key(&key("k3", "u-alice", "SHA256:aaa")),
            Err(Error::AlreadyExists)
        ));
        s.create_ssh_key(&key("k4", "u-alice", "SHA256:bbb"))
            .unwrap();

        assert_eq!(s.list_user_ssh_keys("u-alice").unwrap().len(), 2);
        assert!(s.list_user_ssh_keys("u-bob").unwrap().is_empty());
        assert_eq!(
            s.get_ssh_key_by_fingerprint("SHA256:bbb")
                .unwrap()
                .unwrap()
                .id,
            "k4"
        );
        s.update_ssh_key_last_used("k4").unwrap();
        assert!(s.get_ssh_key("k4").unwrap().unwrap().last_used_at.is_some());
        assert!(s.delete_ssh_key("k4").unwrap());
        assert!(!s.delete_ssh_key("k4").unwrap());

        // deleting the principal removes the user and its keys
        assert!(s.delete_principal("p-alice").unwrap());
        assert!(s.get_user("u-alice").unwrap().is_none());
        assert!(s.get_ssh_key("k1").unwrap().is_none());
    }

    #[test]
    fn one_time_tokens_are_single_use_expiring_purpose_bound_and_rate_limited() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        let now = Timestamp::now();
        let tok = |id: &str, hash: &str, purpose: &str, ttl_min: i64| OneTimeToken {
            id: id.into(),
            user_id: u.id.clone(),
            purpose: purpose.into(),
            token_hash: hash.into(),
            email: u.email.clone(),
            created_at: now,
            expires_at: now + crate::time::minutes(ttl_min),
            used_at: None,
        };

        s.create_one_time_token(&tok("1", "h1", PURPOSE_VERIFY_EMAIL, 60), 3)
            .unwrap();
        // wrong purpose and unknown hash find nothing, and do not burn the token
        assert!(
            s.consume_one_time_token("h1", PURPOSE_PASSWORD_RESET, &now)
                .unwrap()
                .is_none()
        );
        assert!(
            s.consume_one_time_token("nope", PURPOSE_VERIFY_EMAIL, &now)
                .unwrap()
                .is_none()
        );
        // single use
        let got = s
            .consume_one_time_token("h1", PURPOSE_VERIFY_EMAIL, &now)
            .unwrap()
            .unwrap();
        assert_eq!(
            (got.user_id.as_str(), got.email.as_str()),
            ("u-alice", "a@example.org")
        );
        assert!(
            s.consume_one_time_token("h1", PURPOSE_VERIFY_EMAIL, &now)
                .unwrap()
                .is_none()
        );

        // expiry
        s.create_one_time_token(&tok("2", "h2", PURPOSE_VERIFY_EMAIL, 10), 3)
            .unwrap();
        let later = now + crate::time::minutes(11);
        assert!(
            s.consume_one_time_token("h2", PURPOSE_VERIFY_EMAIL, &later)
                .unwrap()
                .is_none()
        );

        // a newer token supersedes the older unused one
        s.create_one_time_token(&tok("3", "h3", PURPOSE_PASSWORD_RESET, 60), 3)
            .unwrap();
        s.create_one_time_token(&tok("4", "h4", PURPOSE_PASSWORD_RESET, 60), 3)
            .unwrap();
        assert!(
            s.consume_one_time_token("h3", PURPOSE_PASSWORD_RESET, &now)
                .unwrap()
                .is_none()
        );
        assert!(
            s.consume_one_time_token("h4", PURPOSE_PASSWORD_RESET, &now)
                .unwrap()
                .is_some()
        );

        // at most `max_per_hour` per user and purpose; the other purpose has its own budget
        s.create_one_time_token(&tok("5", "h5", PURPOSE_PASSWORD_RESET, 60), 3)
            .unwrap();
        assert!(matches!(
            s.create_one_time_token(&tok("6", "h6", PURPOSE_PASSWORD_RESET, 60), 3),
            Err(Error::LimitExceeded(_))
        ));
        // verify_email already has 2 recent rows (ids 1 and 2)
        s.create_one_time_token(&tok("7", "h7", PURPOSE_VERIFY_EMAIL, 60), 3)
            .unwrap();
    }

    #[test]
    fn concurrent_consumers_of_one_token_get_exactly_one_success() {
        let (_d, s) = store();
        let s = std::sync::Arc::new(s);
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        let now = Timestamp::now();
        s.create_one_time_token(
            &OneTimeToken {
                id: "1".into(),
                user_id: u.id.clone(),
                purpose: PURPOSE_PASSWORD_RESET.into(),
                token_hash: "h".into(),
                email: u.email.clone(),
                created_at: now,
                expires_at: now + crate::time::minutes(60),
                used_at: None,
            },
            5,
        )
        .unwrap();
        let wins: usize = (0..8)
            .map(|_| {
                let s = std::sync::Arc::clone(&s);
                std::thread::spawn(move || {
                    s.consume_one_time_token("h", PURPOSE_PASSWORD_RESET, &Timestamp::now())
                        .unwrap()
                        .is_some() as usize
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(wins, 1);
    }

    #[test]
    fn email_verification_follows_the_address() {
        let (_d, s) = store();
        let (ns, p, mut u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        assert!(!s.get_user(&u.id).unwrap().unwrap().email_verified);
        s.set_email_verified(&u.id, "a@example.org", &Timestamp::now())
            .unwrap();
        assert!(s.get_user(&u.id).unwrap().unwrap().email_verified);
        // changing the address makes the account unverified again, without touching anything else
        u.email = "new@example.org".into();
        s.update_user(&u).unwrap();
        assert!(!s.get_user(&u.id).unwrap().unwrap().email_verified);
        // verifying a stale address does not count
        s.set_email_verified(&u.id, "a@example.org", &Timestamp::now())
            .unwrap();
        assert!(!s.get_user(&u.id).unwrap().unwrap().email_verified);
        s.set_email_verified(&u.id, "new@example.org", &Timestamp::now())
            .unwrap();
        assert!(s.get_user(&u.id).unwrap().unwrap().email_verified);
    }

    #[test]
    fn totp_enrolment_replay_guard_and_recovery_codes() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        let now = Timestamp::now();
        assert!(s.get_totp(&u.id).unwrap().is_none());

        // pending enrolment can be restarted with a new secret, and does not count as enabled
        s.begin_totp_setup(&u.id, "AAAA", &now).unwrap();
        s.begin_totp_setup(&u.id, "BBBB", &now).unwrap();
        let c = s.get_totp(&u.id).unwrap().unwrap();
        assert_eq!((c.secret.as_str(), c.confirmed), ("BBBB", false));
        assert!(
            !s.use_totp_step(&u.id, 5).unwrap(),
            "a pending credential cannot be used to log in"
        );

        let hashes: Vec<String> = (0..3).map(|i| format!("h{i}")).collect();
        assert!(s.confirm_totp(&u.id, 100, &now, &hashes).unwrap());
        assert!(
            !s.confirm_totp(&u.id, 100, &now, &hashes).unwrap(),
            "already confirmed"
        );
        assert!(matches!(
            s.begin_totp_setup(&u.id, "CCCC", &now),
            Err(Error::AlreadyExists)
        ));
        assert_eq!(
            s.get_totp(&u.id).unwrap().unwrap().secret,
            "BBBB",
            "untouched"
        );

        // replay guard: only a strictly newer step is accepted
        assert!(!s.use_totp_step(&u.id, 100).unwrap());
        assert!(!s.use_totp_step(&u.id, 99).unwrap());
        assert!(s.use_totp_step(&u.id, 101).unwrap());
        assert!(!s.use_totp_step(&u.id, 101).unwrap());

        // recovery codes work once each
        assert_eq!(s.count_recovery_codes(&u.id).unwrap(), 3);
        assert!(s.use_recovery_code(&u.id, "h1", &now).unwrap());
        assert!(!s.use_recovery_code(&u.id, "h1", &now).unwrap());
        assert!(!s.use_recovery_code(&u.id, "nope", &now).unwrap());
        assert_eq!(s.count_recovery_codes(&u.id).unwrap(), 2);
        s.replace_recovery_codes(&u.id, &["x".into()]).unwrap();
        assert_eq!(s.count_recovery_codes(&u.id).unwrap(), 1);
        assert!(
            !s.use_recovery_code(&u.id, "h0", &now).unwrap(),
            "old codes are gone"
        );

        // disabling removes everything and allows a fresh enrolment
        assert!(s.disable_totp(&u.id).unwrap());
        assert!(!s.disable_totp(&u.id).unwrap());
        assert_eq!(s.count_recovery_codes(&u.id).unwrap(), 0);
        s.begin_totp_setup(&u.id, "DDDD", &now).unwrap();
    }

    #[test]
    fn two_threads_presenting_the_same_totp_step_cannot_both_win() {
        let (_d, s) = store();
        let s = std::sync::Arc::new(s);
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        s.begin_totp_setup(&u.id, "AAAA", &Timestamp::now())
            .unwrap();
        assert!(s.confirm_totp(&u.id, 1, &Timestamp::now(), &[]).unwrap());
        let wins: usize = (0..8)
            .map(|_| {
                let s = std::sync::Arc::clone(&s);
                std::thread::spawn(move || s.use_totp_step("u-alice", 50).unwrap() as usize)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(wins, 1);
    }

    #[test]
    fn passkeys_are_unique_per_credential_owned_by_one_user_and_die_with_the_account() {
        let (_d, s) = store();
        let (ns, p, u) = account("alice", "a@example.org");
        s.create_user_account(&ns, &p, &u).unwrap();
        let (ns2, p2, u2) = account("bob", "b@example.org");
        s.create_user_account(&ns2, &p2, &u2).unwrap();
        let now = Timestamp::now();
        let rec = |id: &str, user: &str, cred: &str| PasskeyRecord {
            id: id.into(),
            user_id: user.into(),
            credential_id: cred.into(),
            name: format!("name-{id}"),
            passkey_json: "{}".into(),
            created_at: now,
            last_used_at: None,
        };
        s.create_passkey(&rec("1", &u.id, "cred-a")).unwrap();
        s.create_passkey(&rec("2", &u.id, "cred-b")).unwrap();
        // a credential id is unique across all users
        assert!(matches!(
            s.create_passkey(&rec("3", &u2.id, "cred-a")),
            Err(Error::AlreadyExists)
        ));
        assert_eq!(s.list_user_passkeys(&u.id).unwrap().len(), 2);
        assert!(s.list_user_passkeys(&u2.id).unwrap().is_empty());

        assert_eq!(
            s.get_passkey_by_credential_id("cred-b")
                .unwrap()
                .unwrap()
                .id,
            "2"
        );
        assert!(s.get_passkey_by_credential_id("nope").unwrap().is_none());

        s.update_passkey_credential("1", "{\"counter\":9}", &now)
            .unwrap();
        let got = s.get_passkey_by_credential_id("cred-a").unwrap().unwrap();
        assert_eq!(got.passkey_json, "{\"counter\":9}");
        assert!(got.last_used_at.is_some());

        // only the owner can delete
        assert!(!s.delete_passkey(&u2.id, "1").unwrap());
        assert!(s.delete_passkey(&u.id, "1").unwrap());
        assert!(!s.delete_passkey(&u.id, "1").unwrap());
        assert_eq!(s.list_user_passkeys(&u.id).unwrap().len(), 1);

        // and they go with the account
        s.delete_user_login_tokens(&u.id, None).unwrap();
        s.conn()
            .execute("DELETE FROM users WHERE id = ?1", params![u.id])
            .unwrap();
        assert!(s.get_passkey_by_credential_id("cred-b").unwrap().is_none());
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;
    use tempfile::TempDir;

    fn ns(id: &str, repo_limit: Option<i32>) -> Namespace {
        Namespace {
            id: id.to_string(),
            name: id.to_string(),
            created_at: Timestamp::now(),
            repo_limit,
            storage_limit_bytes: None,
            external_id: None,
        }
    }

    fn repo(ns: &str, name: &str, size: i64) -> Repo {
        Repo {
            id: format!("{ns}-{name}"),
            namespace_id: ns.to_string(),
            name: name.to_string(),
            description: None,
            public: false,
            taken_down: false,
            size_bytes: size,
            folder_id: None,
            last_push_at: None,
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        }
    }

    fn store() -> (TempDir, SqliteStore) {
        let dir = TempDir::new().unwrap();
        let s = SqliteStore::new(dir.path().join("t.db")).unwrap();
        s.initialize().unwrap();
        (dir, s)
    }

    #[test]
    fn repo_limit_is_enforced_per_namespace_and_frees_up_on_delete() {
        let (_d, s) = store();
        s.create_namespace(&ns("small", Some(2))).unwrap();
        s.create_namespace(&ns("other", Some(1))).unwrap();
        s.create_namespace(&ns("free", None)).unwrap();

        s.create_repo(&repo("small", "a", 0)).unwrap();
        s.create_repo(&repo("small", "b", 0)).unwrap();
        match s.create_repo(&repo("small", "c", 0)) {
            Err(Error::LimitExceeded(msg)) => assert!(msg.contains('2'), "{msg}"),
            other => panic!("expected LimitExceeded, got {other:?}"),
        }
        assert!(
            s.get_repo("small", "c").unwrap().is_none(),
            "nothing may be inserted"
        );

        // other namespaces are unaffected
        s.create_repo(&repo("other", "a", 0)).unwrap();
        for i in 0..5 {
            s.create_repo(&repo("free", &format!("r{i}"), 0)).unwrap();
        }

        // deleting one frees a slot
        assert!(s.delete_repo("small-a").unwrap());
        s.create_repo(&repo("small", "c", 0)).unwrap();
    }

    #[test]
    fn a_zero_limit_blocks_all_repos() {
        let (_d, s) = store();
        s.create_namespace(&ns("none", Some(0))).unwrap();
        assert!(matches!(
            s.create_repo(&repo("none", "a", 0)),
            Err(Error::LimitExceeded(_))
        ));
    }

    #[test]
    fn duplicate_repo_names_are_reported_as_already_exists() {
        let (_d, s) = store();
        s.create_namespace(&ns("n", Some(5))).unwrap();
        s.create_repo(&repo("n", "a", 0)).unwrap();
        // a duplicate is a classified conflict (HTTP 409), not an opaque database failure
        assert!(matches!(
            s.create_repo(&repo("n", "a", 0)),
            Err(Error::AlreadyExists)
        ));
    }

    #[test]
    fn storage_usage_sums_the_namespace_repos() {
        let (_d, s) = store();
        s.create_namespace(&ns("n", None)).unwrap();
        s.create_namespace(&ns("m", None)).unwrap();
        assert_eq!(s.namespace_storage_used("n").unwrap(), 0);
        s.create_repo(&repo("n", "a", 1_000)).unwrap();
        s.create_repo(&repo("n", "b", 2_500)).unwrap();
        s.create_repo(&repo("m", "x", 999_999)).unwrap();
        assert_eq!(s.namespace_storage_used("n").unwrap(), 3_500);
        s.update_repo_size("n-a", 10).unwrap();
        assert_eq!(s.namespace_storage_used("n").unwrap(), 2_510);
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::Instant;
    use tempfile::TempDir;

    fn open(pool: usize) -> (TempDir, Arc<SqliteStore>) {
        let dir = TempDir::new().unwrap();
        let s = SqliteStore::with_pool_size(dir.path().join("t.db"), pool).unwrap();
        s.initialize().unwrap();
        (dir, Arc::new(s))
    }

    fn ns(id: &str, limit: Option<i32>) -> Namespace {
        Namespace {
            id: id.into(),
            name: id.into(),
            created_at: Timestamp::now(),
            repo_limit: limit,
            storage_limit_bytes: None,
            external_id: None,
        }
    }

    fn repo(ns: &str, name: &str) -> Repo {
        Repo {
            id: format!("{ns}-{name}"),
            namespace_id: ns.into(),
            name: name.into(),
            description: None,
            public: false,
            taken_down: false,
            size_bytes: 0,
            folder_id: None,
            last_push_at: None,
            created_at: Timestamp::now(),
            updated_at: Timestamp::now(),
        }
    }

    #[test]
    fn pool_size_is_configurable_and_never_zero() {
        assert_eq!(open(3).1.pool_size(), 3);
        assert_eq!(open(0).1.pool_size(), 1);
        let d = default_pool_size();
        assert!((1..=64).contains(&d), "{d}");
    }

    #[test]
    fn every_pooled_connection_has_foreign_keys_on_and_a_busy_timeout() {
        let (_d, s) = open(4);
        let held: Vec<_> = (0..4).map(|_| s.conn()).collect();
        for c in &held {
            let fk: i64 = c
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .unwrap();
            let busy: i64 = c
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            let wal: String = c
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(fk, 1, "foreign_keys must be on for every connection");
            assert_eq!(busy, 5000);
            assert_eq!(wal, "wal");
        }
    }

    #[test]
    fn a_busy_connection_does_not_block_other_readers() {
        let (_d, s) = open(4);
        s.create_namespace(&ns("n", None)).unwrap();

        let _held = s.conn(); // someone is using a connection for a long time
        let (tx, rx) = mpsc::channel();
        let s2 = Arc::clone(&s);
        std::thread::spawn(move || {
            tx.send(s2.get_namespace("n").unwrap().is_some()).unwrap();
        });
        let found = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("a read was blocked by an unrelated checked-out connection");
        assert!(found);
    }

    #[test]
    fn writes_are_visible_to_other_connections_immediately() {
        let (_d, s) = open(4);
        for i in 0..50 {
            let id = format!("ns{i}");
            s.create_namespace(&ns(&id, None)).unwrap();
            // the next call may run on a different pooled connection
            assert!(s.get_namespace(&id).unwrap().is_some(), "{id} not visible");
        }
    }

    #[test]
    fn concurrent_writers_never_hit_busy_errors() {
        let (_d, s) = open(8);
        s.create_namespace(&ns("n", None)).unwrap();

        let threads: Vec<_> = (0..8)
            .map(|t| {
                let s = Arc::clone(&s);
                std::thread::spawn(move || {
                    for i in 0..60 {
                        s.create_repo(&repo("n", &format!("t{t}-r{i}")))
                            .unwrap_or_else(|e| panic!("thread {t} write {i} failed: {e}"));
                        // interleave reads and a second kind of write
                        assert!(s.get_repo("n", &format!("t{t}-r{i}")).unwrap().is_some());
                        s.update_repo_size(&format!("n-t{t}-r{i}"), i as i64)
                            .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(s.list_repos("n", "", 10_000).unwrap().len(), 8 * 60);
    }

    #[test]
    fn repo_limit_stays_exact_when_threads_race_for_the_last_slots() {
        // the check and the insert run in one IMMEDIATE transaction, so racing creators can
        // never overshoot the limit
        let (_d, s) = open(8);
        s.create_namespace(&ns("limited", Some(10))).unwrap();

        let results: Vec<_> = (0..8)
            .map(|t| {
                let s = Arc::clone(&s);
                std::thread::spawn(move || {
                    (0..10)
                        .map(|i| s.create_repo(&repo("limited", &format!("t{t}-r{i}"))))
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();

        let ok = results.iter().filter(|r| r.is_ok()).count();
        let limited = results
            .iter()
            .filter(|r| matches!(r, Err(Error::LimitExceeded(_))))
            .count();
        assert_eq!(ok, 10, "exactly the limit must succeed");
        assert_eq!(
            limited, 70,
            "everything else must be refused as over the limit"
        );
        assert_eq!(s.list_repos("limited", "", 1000).unwrap().len(), 10);
    }

    /// Run with `cargo test --release --lib bench_read_throughput -- --ignored --nocapture`.
    #[test]
    #[ignore = "benchmark, prints timings"]
    fn bench_read_throughput() {
        for pool in [1, 2, 4, 8] {
            let (_d, s) = open(pool);
            s.create_namespace(&ns("n", None)).unwrap();
            for i in 0..200 {
                s.create_repo(&repo("n", &format!("r{i}"))).unwrap();
            }
            let started = Instant::now();
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    let s = Arc::clone(&s);
                    std::thread::spawn(move || {
                        for i in 0..5000 {
                            let _ = s.list_repos("n", "", 200).unwrap();
                            let _ = s.get_repo("n", &format!("r{}", i % 200)).unwrap();
                        }
                    })
                })
                .collect();
            for t in threads {
                t.join().unwrap();
            }
            let secs = started.elapsed().as_secs_f64();
            println!("pool={pool}: {:.0} read ops/s", 8.0 * 5000.0 * 2.0 / secs);
        }
    }
}

#[cfg(test)]
mod deploy_key_tests {
    use super::*;
    use tempfile::TempDir;

    fn setup() -> (TempDir, SqliteStore) {
        let dir = TempDir::new().unwrap();
        let s = SqliteStore::new(dir.path().join("t.db")).unwrap();
        s.initialize().unwrap();
        let now = Timestamp::now();
        let ns = Namespace {
            id: "ns-alice".into(),
            name: "alice".into(),
            created_at: now,
            repo_limit: None,
            storage_limit_bytes: None,
            external_id: None,
        };
        let principal = Principal {
            id: "p-alice".into(),
            primary_namespace_id: ns.id.clone(),
            created_at: now,
            updated_at: now,
        };
        let user = User {
            id: "u-alice".into(),
            principal_id: principal.id.clone(),
            username: String::new(),
            email: "a@example.org".into(),
            display_name: String::new(),
            password_hash: None,
            is_active: true,
            is_admin: false,
            email_verified: false,
            failed_login_count: 0,
            locked_until: None,
            last_login_at: None,
            created_at: now,
            updated_at: now,
        };
        s.create_user_account(&ns, &principal, &user).unwrap();
        for name in ["r1", "r2"] {
            s.create_repo(&Repo {
                id: name.into(),
                namespace_id: "ns-alice".into(),
                name: name.into(),
                description: None,
                public: false,
                taken_down: false,
                size_bytes: 0,
                folder_id: None,
                last_push_at: None,
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        }
        (dir, s)
    }

    fn key(id: &str, fp: &str, repo: Option<&str>, bits: Option<Permission>) -> SshKey {
        SshKey {
            id: id.into(),
            user_id: "u-alice".into(),
            title: id.into(),
            key_type: "ssh-ed25519".into(),
            public_key: "ssh-ed25519 AAAA".into(),
            fingerprint_sha256: fp.into(),
            created_at: Timestamp::now(),
            last_used_at: None,
            expires_at: None,
            scope_repo_id: repo.map(String::from),
            scope: bits,
        }
    }

    #[test]
    fn scope_roundtrips_and_lists_by_repository() {
        let (_d, s) = setup();
        s.create_ssh_key(&key("acct", "SHA256:a", None, None))
            .unwrap();
        s.create_ssh_key(&key(
            "ro",
            "SHA256:b",
            Some("r1"),
            Some(Permission::REPO_READ),
        ))
        .unwrap();
        s.create_ssh_key(&key(
            "rw",
            "SHA256:c",
            Some("r1"),
            Some(Permission::REPO_WRITE),
        ))
        .unwrap();
        s.create_ssh_key(&key(
            "other",
            "SHA256:d",
            Some("r2"),
            Some(Permission::REPO_READ),
        ))
        .unwrap();

        let ro = s.get_ssh_key_by_fingerprint("SHA256:b").unwrap().unwrap();
        assert_eq!(ro.scope_repo_id.as_deref(), Some("r1"));
        assert_eq!(ro.scope, Some(Permission::REPO_READ));
        assert!(
            s.get_ssh_key("acct")
                .unwrap()
                .unwrap()
                .scope_repo_id
                .is_none()
        );

        let r1: Vec<String> = s
            .list_repo_ssh_keys("r1")
            .unwrap()
            .into_iter()
            .map(|k| k.id)
            .collect();
        assert_eq!(r1.len(), 2);
        assert!(r1.contains(&"ro".to_string()) && r1.contains(&"rw".to_string()));
        assert_eq!(s.list_repo_ssh_keys("r2").unwrap().len(), 1);
        // the owner's own listing includes all four
        assert_eq!(s.list_user_ssh_keys("u-alice").unwrap().len(), 4);
    }

    #[test]
    fn deleting_a_repository_deletes_only_its_deploy_keys() {
        let (_d, s) = setup();
        s.create_ssh_key(&key("acct", "SHA256:a", None, None))
            .unwrap();
        s.create_ssh_key(&key(
            "ro",
            "SHA256:b",
            Some("r1"),
            Some(Permission::REPO_READ),
        ))
        .unwrap();
        s.create_ssh_key(&key(
            "other",
            "SHA256:d",
            Some("r2"),
            Some(Permission::REPO_READ),
        ))
        .unwrap();

        assert!(s.delete_repo("r1").unwrap());
        assert!(
            s.get_ssh_key("ro").unwrap().is_none(),
            "deploy key must go with its repo"
        );
        assert!(s.get_ssh_key("acct").unwrap().is_some());
        assert!(s.get_ssh_key("other").unwrap().is_some());
    }

    #[test]
    fn key_expiry_can_be_set_extended_and_cleared() {
        let (_d, s) = setup();
        s.create_ssh_key(&key("k", "SHA256:k", None, None)).unwrap();
        assert!(s.get_ssh_key("k").unwrap().unwrap().expires_at.is_none());

        let soon = Timestamp::now() + crate::time::hours(1);
        assert!(s.update_ssh_key_expiry("k", Some(soon)).unwrap());
        let stored = s.get_ssh_key("k").unwrap().unwrap().expires_at.unwrap();
        assert_eq!(stored, soon, "stored to the nanosecond");

        let later = soon + crate::time::days(30);
        assert!(s.update_ssh_key_expiry("k", Some(later)).unwrap());
        assert!(s.get_ssh_key("k").unwrap().unwrap().expires_at.unwrap() > stored);

        assert!(s.update_ssh_key_expiry("k", None).unwrap());
        assert!(s.get_ssh_key("k").unwrap().unwrap().expires_at.is_none());

        assert!(
            !s.update_ssh_key_expiry("missing", None).unwrap(),
            "unknown key reports false"
        );
    }

    #[test]
    fn a_deploy_key_cannot_point_at_a_missing_repository() {
        let (_d, s) = setup();
        let err = s.create_ssh_key(&key(
            "bad",
            "SHA256:z",
            Some("nope"),
            Some(Permission::REPO_READ),
        ));
        assert!(err.is_err(), "foreign key must be enforced");
    }

    #[test]
    fn migration_3_upgrades_a_database_that_has_account_keys_already() {
        // simulate a database at version 2 with an existing key, then migrate to 3
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("v2.db");
        {
            let mut conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "foreign_keys", "ON").unwrap();
            super::super::migrations::run_with(
                &mut conn,
                &super::super::migrations::MIGRATIONS[..2],
            )
            .unwrap();
            conn.execute("INSERT INTO namespaces (id, name, created_at) VALUES ('n','n','2026-01-01T00:00:00Z')", []).unwrap();
            conn.execute(
                "INSERT INTO principals (id, primary_namespace_id) VALUES ('p','n')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO users (id, principal_id, email, created_at, updated_at) VALUES ('u','p','e@x.org','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [],
            ).unwrap();
            conn.execute(
                "INSERT INTO ssh_keys (id, user_id, title, key_type, public_key, fingerprint_sha256, created_at) VALUES ('old','u','t','ssh-ed25519','ssh-ed25519 AAAA','SHA256:old','2026-01-01T00:00:00Z')",
                [],
            ).unwrap();
        }
        let s = SqliteStore::new(&path).unwrap();
        s.initialize().unwrap(); // applies migration 3
        let old = s.get_ssh_key("old").unwrap().unwrap();
        assert!(
            old.scope_repo_id.is_none() && old.scope.is_none(),
            "existing keys stay account keys"
        );
    }
}

#[cfg(test)]
mod error_tests {
    use super::*;
    use rusqlite::ErrorCode;
    use rusqlite::ffi;
    use tempfile::TempDir;

    fn failure(code: ErrorCode, extended: i32) -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(
            ffi::Error {
                code,
                extended_code: extended,
            },
            None,
        )
    }

    #[test]
    fn constraint_failures_are_classified_by_kind() {
        use ErrorCode::ConstraintViolation as C;
        assert!(matches!(
            Error::from(failure(C, ffi::SQLITE_CONSTRAINT_UNIQUE)),
            Error::AlreadyExists
        ));
        assert!(matches!(
            Error::from(failure(C, ffi::SQLITE_CONSTRAINT_PRIMARYKEY)),
            Error::AlreadyExists
        ));
        assert!(matches!(
            Error::from(failure(C, ffi::SQLITE_CONSTRAINT_FOREIGNKEY)),
            Error::ForeignKey
        ));
        // NOT NULL / CHECK violations are programming errors: they stay opaque
        assert!(matches!(
            Error::from(failure(C, ffi::SQLITE_CONSTRAINT_NOTNULL)),
            Error::Database(_)
        ));
        assert!(matches!(
            Error::from(failure(C, ffi::SQLITE_CONSTRAINT_CHECK)),
            Error::Database(_)
        ));
    }

    #[test]
    fn lock_contention_is_busy_and_other_failures_keep_their_cause() {
        assert!(matches!(
            Error::from(failure(ErrorCode::DatabaseBusy, ffi::SQLITE_BUSY)),
            Error::Busy
        ));
        assert!(matches!(
            Error::from(failure(ErrorCode::DatabaseLocked, ffi::SQLITE_LOCKED)),
            Error::Busy
        ));
        let other = Error::from(rusqlite::Error::InvalidQuery);
        assert!(matches!(other, Error::Database(_)));
        assert!(other.to_string().starts_with("database error: "), "{other}");
    }

    fn store() -> (TempDir, SqliteStore) {
        let dir = TempDir::new().unwrap();
        let s = SqliteStore::new(dir.path().join("t.db")).unwrap();
        s.initialize().unwrap();
        (dir, s)
    }

    #[test]
    fn real_constraint_violations_surface_as_the_neutral_kinds() {
        let (_d, s) = store();
        let now = Timestamp::now();
        let ns = Namespace {
            id: "n".into(),
            name: "n".into(),
            created_at: now,
            repo_limit: None,
            storage_limit_bytes: None,
            external_id: None,
        };
        s.create_namespace(&ns).unwrap();
        // UNIQUE (namespace name)
        let dup = Namespace {
            id: "other-id".into(),
            ..ns.clone()
        };
        assert!(matches!(
            s.create_namespace(&dup),
            Err(Error::AlreadyExists)
        ));
        // PRIMARY KEY (namespace id)
        let same_id = Namespace {
            name: "different".into(),
            ..ns.clone()
        };
        assert!(matches!(
            s.create_namespace(&same_id),
            Err(Error::AlreadyExists)
        ));

        // FOREIGN KEY: a grant for a repository that does not exist
        s.create_principal(&Principal {
            id: "p".into(),
            primary_namespace_id: "n".into(),
            created_at: now,
            updated_at: now,
        })
        .unwrap();
        let grant = RepoGrant {
            principal_id: "p".into(),
            repo_id: "no-such-repo".into(),
            allow_bits: Permission::REPO_READ,
            deny_bits: Permission::default(),
            created_at: now,
            updated_at: now,
        };
        assert!(matches!(
            s.upsert_repo_grant(&grant),
            Err(Error::ForeignKey)
        ));

        // a token for a principal that does not exist is a foreign-key problem, NOT a
        // "lookup collision" (the old code reported every constraint failure as one)
        let token = Token {
            id: "t".into(),
            token_hash: "sha256$x".into(),
            token_lookup: "abcd1234".into(),
            is_admin: false,
            principal_id: Some("ghost".into()),
            created_at: now,
            expires_at: None,
            last_used_at: None,
            scope_repo_id: None,
            scope: None,
        };
        assert!(matches!(s.create_token(&token), Err(Error::ForeignKey)));
    }
}

#[cfg(test)]
mod storage_usage_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn usage_counts_git_size_and_lfs_objects_per_namespace_only() {
        let dir = TempDir::new().unwrap();
        let s = SqliteStore::new(dir.path().join("t.db")).unwrap();
        s.initialize().unwrap();
        let now = Timestamp::now();
        for ns in ["a", "b"] {
            s.create_namespace(&Namespace {
                id: ns.into(),
                name: ns.into(),
                created_at: now,
                repo_limit: None,
                storage_limit_bytes: None,
                external_id: None,
            })
            .unwrap();
        }
        let repo = |id: &str, ns: &str, size: i64| Repo {
            id: id.into(),
            namespace_id: ns.into(),
            name: id.into(),
            description: None,
            public: false,
            taken_down: false,
            size_bytes: size,
            folder_id: None,
            last_push_at: None,
            created_at: now,
            updated_at: now,
        };
        s.create_repo(&repo("a1", "a", 1_000)).unwrap();
        s.create_repo(&repo("a2", "a", 2_000)).unwrap();
        s.create_repo(&repo("b1", "b", 50_000)).unwrap();
        let lfs = |repo: &str, oid: &str, size: i64| LfsObject {
            repo_id: repo.into(),
            oid: oid.into(),
            size,
            created_at: now,
        };
        assert_eq!(s.namespace_storage_used("a").unwrap(), 3_000, "no LFS yet");

        s.create_lfs_object(&lfs("a1", "o1", 10_000)).unwrap();
        s.create_lfs_object(&lfs("a2", "o1", 10_000)).unwrap(); // same oid, other repo: stored twice
        s.create_lfs_object(&lfs("a2", "o2", 500)).unwrap();
        s.create_lfs_object(&lfs("b1", "o9", 7_000_000)).unwrap();
        assert_eq!(
            s.namespace_storage_used("a").unwrap(),
            3_000 + 10_000 + 10_000 + 500
        );
        assert_eq!(s.namespace_storage_used("b").unwrap(), 50_000 + 7_000_000);
        assert_eq!(s.namespace_storage_used("nobody").unwrap(), 0);

        // deleting a repository takes its LFS records out of the total (cascade)
        assert!(s.delete_repo("a1").unwrap());
        assert_eq!(s.namespace_storage_used("a").unwrap(), 2_000 + 10_000 + 500);
    }
}

#[cfg(test)]
mod admin_flag_tests {
    use super::*;
    use tempfile::TempDir;

    fn account(name: &str, admin: bool) -> (Namespace, Principal, User) {
        let now = Timestamp::now();
        let ns = Namespace {
            id: format!("ns-{name}"),
            name: name.into(),
            created_at: now,
            repo_limit: None,
            storage_limit_bytes: None,
            external_id: None,
        };
        let principal = Principal {
            id: format!("p-{name}"),
            primary_namespace_id: ns.id.clone(),
            created_at: now,
            updated_at: now,
        };
        let user = User {
            id: format!("u-{name}"),
            principal_id: principal.id.clone(),
            username: String::new(),
            email: format!("{name}@example.org"),
            display_name: String::new(),
            password_hash: None,
            is_active: true,
            is_admin: admin,
            email_verified: false,
            failed_login_count: 0,
            locked_until: None,
            last_login_at: None,
            created_at: now,
            updated_at: now,
        };
        (ns, principal, user)
    }

    #[test]
    fn the_flag_roundtrips_defaults_to_false_and_can_be_changed() {
        let dir = TempDir::new().unwrap();
        let s = SqliteStore::new(dir.path().join("t.db")).unwrap();
        s.initialize().unwrap();
        for (name, admin) in [("root", true), ("plain", false)] {
            let (ns, p, u) = account(name, admin);
            s.create_user_account(&ns, &p, &u).unwrap();
        }
        assert!(s.get_user("u-root").unwrap().unwrap().is_admin);
        assert!(!s.get_user("u-plain").unwrap().unwrap().is_admin);
        assert!(
            s.get_user_by_username("root").unwrap().unwrap().is_admin,
            "the view exposes it"
        );

        let mut plain = s.get_user("u-plain").unwrap().unwrap();
        plain.is_admin = true;
        s.update_user(&plain).unwrap();
        assert!(
            s.get_user_by_principal_id("p-plain")
                .unwrap()
                .unwrap()
                .is_admin
        );
        plain.is_admin = false;
        s.update_user(&plain).unwrap();
        assert!(!s.get_user("u-plain").unwrap().unwrap().is_admin);
    }

    #[test]
    fn migration_4_keeps_existing_users_and_makes_them_non_admin() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("v3.db");
        {
            let mut conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "foreign_keys", "ON").unwrap();
            super::super::migrations::run_with(
                &mut conn,
                &super::super::migrations::MIGRATIONS[..3],
            )
            .unwrap();
            conn.execute("INSERT INTO namespaces (id, name, created_at) VALUES ('n','legacy','2026-01-01T00:00:00Z')", []).unwrap();
            conn.execute(
                "INSERT INTO principals (id, primary_namespace_id) VALUES ('p','n')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO users (id, principal_id, email, created_at, updated_at) VALUES ('u','p','l@x.org','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
        }
        let s = SqliteStore::new(&path).unwrap();
        s.initialize().unwrap(); // applies migration 4
        let u = s
            .get_user_by_username("legacy")
            .unwrap()
            .expect("existing user survives");
        assert!(!u.is_admin, "nobody becomes an admin by upgrading");
    }
}
