-- Phase 1: human accounts, web sessions, SSH keys.
-- Design rules:
--  * A user IS a principal with credentials. Username is NOT duplicated: it is the name of the
--    principal's primary namespace (single source of truth, rename-safe). See view `user_accounts`.
--  * All permission checks stay on principal_id, so web sessions, API tokens and SSH keys converge.
--  * New timestamps are RFC3339 UTC text, always written by the application.
--  * Secrets at rest: only hashes (password: argon2id PHC string; session: SHA-256 of cookie value).

CREATE TABLE users (
    id                    TEXT PRIMARY KEY,
    principal_id          TEXT NOT NULL UNIQUE REFERENCES principals(id) ON DELETE CASCADE,
    email                 TEXT NOT NULL COLLATE NOCASE,
    display_name          TEXT NOT NULL DEFAULT '',
    password_hash         TEXT,                                  -- NULL = password login disabled (e.g. SSO later)
    is_admin              INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1)),
    is_active             INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    must_change_password  INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    failed_login_count    INTEGER NOT NULL DEFAULT 0,
    locked_until          TEXT,
    last_login_at         TEXT,
    created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE UNIQUE INDEX idx_users_email ON users(email);   -- NOCASE collation applies

CREATE TABLE sessions (
    id            TEXT PRIMARY KEY,                          -- opaque row id (never sent to browser)
    token_hash    TEXT NOT NULL UNIQUE,                      -- hex SHA-256 of the 256-bit cookie value
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token    TEXT NOT NULL,                             -- per-session, rotated on login
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_seen_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at    TEXT NOT NULL,                             -- absolute lifetime
    ip            TEXT,
    user_agent    TEXT
);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE ssh_keys (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title               TEXT NOT NULL,
    key_type            TEXT NOT NULL,                       -- e.g. ssh-ed25519
    public_key          TEXT NOT NULL,                       -- OpenSSH authorized_keys line, comment stripped
    fingerprint_sha256  TEXT NOT NULL UNIQUE,                -- one key == one account, globally
    scope_repo_id       TEXT REFERENCES repos(id) ON DELETE CASCADE,  -- NULL = account key; set = deploy key
    scope_bits          INTEGER,                             -- same bit layout as tokens.scope_bits
    created_at          TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_used_at        TEXT,
    expires_at          TEXT
);
CREATE INDEX idx_ssh_keys_user ON ssh_keys(user_id);

-- Read-only convenience view: username is the primary namespace name.
CREATE VIEW user_accounts AS
SELECT u.*, n.name AS username
FROM users u
JOIN principals p ON p.id = u.principal_id
JOIN namespaces n ON n.id = p.primary_namespace_id;
