//! Forward-only schema migrations for the SQLite backend.
//!
//! * Each migration has a number, a name and SQL; it runs in its own transaction and is
//!   recorded in `schema_migrations` together with a SHA-256 checksum of its SQL.
//! * On start-up the checksums of already-applied migrations are verified: editing a
//!   shipped migration (instead of adding a new one) is refused.
//! * A database that records a migration this binary does not know is refused
//!   (it was written by a newer version).
//! * Before applying migrations to an existing database, a copy is taken with
//!   `VACUUM INTO <db>.pre-migration-<N>.bak`.
//! * Foreign keys are switched off while a migration runs (SQLite's documented procedure
//!   for schema changes) and `PRAGMA foreign_key_check` must come back empty before commit.
//! * Databases created by girust versions before this runner existed (they have the
//!   baseline tables but no `schema_migrations`) are adopted: missing legacy columns are
//!   added and migration 1 is recorded without being re-run destructively (the baseline
//!   SQL is idempotent `CREATE ... IF NOT EXISTS`).

use rusqlite::{Connection, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};

use super::schema::SCHEMA;
use crate::error::{Error, Result};

pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
    /// Optional Rust step that runs after `sql`, inside the same transaction.
    pub post: Option<fn(&Transaction<'_>) -> Result<()>>,
}

/// All migrations, in order. Never edit a shipped entry; append a new one.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "baseline",
        sql: SCHEMA,
        post: Some(ensure_legacy_token_scope_columns),
    },
    Migration {
        version: 2,
        name: "users_ssh_keys",
        sql: include_str!("migrations/0002_users_ssh_keys.sql"),
        post: None,
    },
    Migration {
        version: 3,
        name: "deploy_keys",
        sql: include_str!("migrations/0003_deploy_keys.sql"),
        post: None,
    },
    Migration {
        version: 4,
        name: "user_admin",
        sql: include_str!("migrations/0004_user_admin.sql"),
        post: None,
    },
    Migration {
        version: 5,
        name: "audit_log",
        sql: include_str!("migrations/0005_audit_log.sql"),
        post: None,
    },
    Migration {
        version: 6,
        name: "email_verification",
        sql: include_str!("migrations/0006_email_verification.sql"),
        post: None,
    },
    Migration {
        version: 7,
        name: "two_factor",
        sql: include_str!("migrations/0007_two_factor.sql"),
        post: None,
    },
    Migration {
        version: 8,
        name: "passkeys",
        sql: include_str!("migrations/0008_passkeys.sql"),
        post: None,
    },
    Migration {
        version: 9,
        name: "token_second_factor",
        sql: include_str!("migrations/0009_token_second_factor.sql"),
        post: None,
    },
    Migration {
        version: 10,
        name: "token_names",
        sql: include_str!("migrations/0010_token_names.sql"),
        post: None,
    },
    Migration {
        version: 11,
        name: "issues_and_pulls",
        sql: include_str!("migrations/0011_issues_and_pulls.sql"),
        post: None,
    },
    Migration {
        version: 12,
        name: "labels_and_assignees",
        sql: include_str!("migrations/0012_labels_and_assignees.sql"),
        post: None,
    },
    Migration {
        version: 13,
        name: "forks",
        sql: include_str!("migrations/0013_forks.sql"),
        post: None,
    },
    Migration {
        version: 14,
        name: "notifications",
        sql: include_str!("migrations/0014_notifications.sql"),
        post: None,
    },
    Migration {
        version: 15,
        name: "reviews",
        sql: include_str!("migrations/0015_reviews.sql"),
        post: None,
    },
    Migration {
        version: 16,
        name: "webhooks",
        sql: include_str!("migrations/0016_webhooks.sql"),
        post: None,
    },
    Migration {
        version: 17,
        name: "default_labels",
        sql: include_str!("migrations/0017_default_labels.sql"),
        post: None,
    },
    Migration {
        version: 18,
        name: "label_policy",
        sql: include_str!("migrations/0018_label_policy.sql"),
        post: None,
    },
    Migration {
        version: 19,
        name: "instance_settings",
        sql: include_str!("migrations/0019_instance_settings.sql"),
        post: None,
    },
    Migration {
        version: 20,
        name: "moderation",
        sql: include_str!("migrations/0020_moderation.sql"),
        post: None,
    },
    Migration {
        version: 21,
        name: "branch_protection",
        sql: include_str!("migrations/0021_branch_protection.sql"),
        post: None,
    },
];

/// Girust's original ad-hoc migration: tokens gained `scope_repo_id` / `scope_bits`.
fn ensure_legacy_token_scope_columns(tx: &Transaction<'_>) -> Result<()> {
    let has_scope: bool = tx.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('tokens') WHERE name = 'scope_repo_id'",
        [],
        |row| row.get::<_, i64>(0).map(|count| count > 0),
    )?;

    if !has_scope {
        tx.execute_batch(
            "ALTER TABLE tokens ADD COLUMN scope_repo_id TEXT REFERENCES repos(id) ON DELETE CASCADE;
             ALTER TABLE tokens ADD COLUMN scope_bits INTEGER;",
        )?;
    }
    Ok(())
}

fn checksum(m: &Migration) -> String {
    let digest = Sha256::digest(m.sql.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Brings the database up to date with [`MIGRATIONS`]. Returns the versions applied now.
pub fn run(conn: &mut Connection) -> Result<Vec<i64>> {
    run_with(conn, MIGRATIONS)
}

pub fn run_with(conn: &mut Connection, migrations: &[Migration]) -> Result<Vec<i64>> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version    INTEGER PRIMARY KEY,
            name       TEXT NOT NULL,
            checksum   TEXT NOT NULL,
            applied_at TEXT NOT NULL
         );",
    )?;

    let applied: Vec<(i64, String)> = conn
        .prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;

    for (version, recorded) in &applied {
        match migrations.iter().find(|m| m.version == *version) {
            None => {
                return Err(Error::Migration(format!(
                    "database has migration {version}, which this version does not know \
                     (was it written by a newer release?)"
                )));
            }
            Some(m) if checksum(m) != *recorded => {
                return Err(Error::Migration(format!(
                    "migration {version} ({}) was modified after it was applied",
                    m.name
                )));
            }
            Some(_) => {}
        }
    }

    let last_applied = applied.last().map(|(v, _)| *v).unwrap_or(0);
    let pending: Vec<&Migration> = migrations
        .iter()
        .filter(|m| m.version > last_applied)
        .collect();

    if pending.is_empty() {
        return Ok(Vec::new());
    }

    // Back up an existing database before touching it. "Existing" = it already has user
    // tables (either recorded migrations or a legacy pre-runner database).
    let has_user_tables: bool = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master \
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name != 'schema_migrations'",
        [],
        |row| row.get::<_, i64>(0).map(|c| c > 0),
    )?;
    if has_user_tables {
        backup(conn, pending[0].version)?;
    }

    let mut done = Vec::new();
    for m in pending {
        apply(conn, m)?;
        done.push(m.version);
    }
    Ok(done)
}

fn backup(conn: &Connection, next_version: i64) -> Result<()> {
    let Some(path) = conn.path().filter(|p| !p.is_empty()).map(str::to_owned) else {
        return Ok(()); // in-memory database
    };
    let target = format!("{path}.pre-migration-{next_version}.bak");
    if std::path::Path::new(&target).exists() {
        return Ok(()); // keep the first backup if a migration is retried
    }
    conn.execute("VACUUM INTO ?1", [&target])?;
    // it holds the same password hashes as the database
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn apply(conn: &mut Connection, m: &Migration) -> Result<()> {
    conn.pragma_update(None, "foreign_keys", "OFF")?;
    let result = apply_in_tx(conn, m);
    // Always restore enforcement, even if the migration failed.
    let restore = conn.pragma_update(None, "foreign_keys", "ON");
    result?;
    restore?;
    Ok(())
}

fn apply_in_tx(conn: &mut Connection, m: &Migration) -> Result<()> {
    let tx = conn.transaction()?;
    tx.execute_batch(m.sql)?;
    if let Some(post) = m.post {
        post(&tx)?;
    }

    let violation: Option<String> = tx
        .query_row("PRAGMA foreign_key_check", [], |row| row.get(0))
        .optional()?;
    if let Some(table) = violation {
        return Err(Error::Migration(format!(
            "migration {} ({}) left foreign key violations in table '{table}'",
            m.version, m.name
        )));
    }

    tx.execute(
        "INSERT INTO schema_migrations (version, name, checksum, applied_at) \
         VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))",
        rusqlite::params![m.version, m.name, checksum(m)],
    )?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn versions(conn: &Connection) -> Vec<i64> {
        conn.prepare("SELECT version FROM schema_migrations ORDER BY version")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap()
    }

    fn has_table(conn: &Connection, name: &str) -> bool {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [name],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            > 0
    }

    #[test]
    fn fresh_database_gets_baseline_and_rerun_is_a_noop() {
        let mut conn = Connection::open_in_memory().unwrap();
        assert_eq!(
            run(&mut conn).unwrap(),
            vec![
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21
            ]
        );
        assert!(
            has_table(&conn, "tokens") && has_table(&conn, "repos") && has_table(&conn, "users")
        );
        assert_eq!(
            versions(&conn),
            vec![
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21
            ]
        );
        assert!(run(&mut conn).unwrap().is_empty());
        let applied_at: String = conn
            .query_row("SELECT applied_at FROM schema_migrations", [], |r| r.get(0))
            .unwrap();
        assert!(applied_at.ends_with('Z'), "{applied_at}");
    }

    #[test]
    fn legacy_database_without_runner_table_is_adopted_with_data_intact() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("legacy.db");
        {
            // a database as older girust versions created it: no scope columns, no schema_migrations
            let legacy_schema = SCHEMA
                .replace(
                    "    scope_repo_id TEXT REFERENCES repos(id) ON DELETE CASCADE,\n",
                    "",
                )
                .replace("    scope_bits INTEGER,\n", "");
            assert!(!legacy_schema.contains("scope_repo_id"));
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(&legacy_schema).unwrap();
            conn.execute(
                "INSERT INTO tokens (id, token_hash, token_lookup, is_admin) VALUES ('t1','h','l1',1)",
                [],
            )
            .unwrap();
        }

        let mut conn = Connection::open(&path).unwrap();
        assert_eq!(
            run(&mut conn).unwrap(),
            vec![
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21
            ]
        );

        let (id, scope): (String, Option<String>) = conn
            .query_row("SELECT id, scope_repo_id FROM tokens", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((id.as_str(), scope), ("t1", None));
        assert!(
            dir.path().join("legacy.db.pre-migration-1.bak").exists(),
            "an existing database must be backed up first"
        );
        assert!(run(&mut conn).unwrap().is_empty());
    }

    #[test]
    fn pending_migration_applies_later_and_failure_rolls_back() {
        const V2: Migration = Migration {
            version: 2,
            name: "add_widgets",
            sql: "CREATE TABLE widgets (id INTEGER PRIMARY KEY);",
            post: None,
        };
        const BAD: Migration = Migration {
            version: 3,
            name: "broken",
            sql: "CREATE TABLE half_done (id INTEGER); THIS IS NOT SQL;",
            post: None,
        };
        let base = &MIGRATIONS[0];
        let mk = |m: &Migration| Migration {
            version: m.version,
            name: m.name,
            sql: m.sql,
            post: m.post,
        };

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("t.db");
        let mut conn = Connection::open(&path).unwrap();
        assert_eq!(run_with(&mut conn, &[mk(base)]).unwrap(), vec![1]);

        assert_eq!(run_with(&mut conn, &[mk(base), mk(&V2)]).unwrap(), vec![2]);
        assert!(has_table(&conn, "widgets"));
        assert!(dir.path().join("t.db.pre-migration-2.bak").exists());

        let err = run_with(&mut conn, &[mk(base), mk(&V2), mk(&BAD)]).unwrap_err();
        assert!(matches!(err, Error::Database(_)), "{err}");
        assert!(
            !has_table(&conn, "half_done"),
            "failed migration must roll back"
        );
        assert_eq!(versions(&conn), vec![1, 2]);
        // foreign keys are enforced again after a failed migration
        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);
    }

    #[test]
    fn modified_or_unknown_migrations_are_refused() {
        let mut conn = Connection::open_in_memory().unwrap();
        run(&mut conn).unwrap();

        conn.execute(
            "UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1",
            [],
        )
        .unwrap();
        let err = run(&mut conn).unwrap_err();
        assert!(err.to_string().contains("modified"), "{err}");

        conn.execute(
            "UPDATE schema_migrations SET checksum = ?1 WHERE version = 1",
            [checksum(&MIGRATIONS[0])],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO schema_migrations VALUES (999, 'future', 'x', '2099-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        let err = run(&mut conn).unwrap_err();
        assert!(err.to_string().contains("newer"), "{err}");
    }
}
