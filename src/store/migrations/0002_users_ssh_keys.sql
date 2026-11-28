-- Human accounts, login sessions and SSH keys.
--
-- * A user IS a principal with credentials. The username is NOT stored again: it is the name of
--   the principal's primary namespace (single source of truth). See view `user_accounts`.
-- * A login does not need its own credential type: it mints an ordinary expiring API token
--   (`tokens`), and `login_sessions` marks which tokens came from a password login so they can be
--   listed and revoked ("log out everywhere", password change) without touching API tokens.
-- * Timestamps are RFC3339 UTC text written by the application.
-- * Secrets at rest are hashes only (password: argon2id PHC string).

CREATE TABLE users (
    id                    TEXT PRIMARY KEY,
    principal_id          TEXT NOT NULL UNIQUE REFERENCES principals(id) ON DELETE CASCADE,
    email                 TEXT NOT NULL COLLATE NOCASE,
    display_name          TEXT NOT NULL DEFAULT '',
    password_hash         TEXT,                      -- NULL = password login disabled
    is_active             INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    failed_login_count    INTEGER NOT NULL DEFAULT 0,
    locked_until          TEXT,
    last_login_at         TEXT,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);
CREATE UNIQUE INDEX idx_users_email ON users(email);

CREATE TABLE login_sessions (
    token_id    TEXT PRIMARY KEY REFERENCES tokens(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip          TEXT,
    user_agent  TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX idx_login_sessions_user ON login_sessions(user_id);

CREATE TABLE ssh_keys (
    id                  TEXT PRIMARY KEY,
    user_id             TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title               TEXT NOT NULL,
    key_type            TEXT NOT NULL,                  -- e.g. ssh-ed25519
    public_key          TEXT NOT NULL,                  -- "<type> <base64>" without the comment
    fingerprint_sha256  TEXT NOT NULL UNIQUE,           -- one key belongs to exactly one account
    created_at          TEXT NOT NULL,
    last_used_at        TEXT,
    expires_at          TEXT
);
CREATE INDEX idx_ssh_keys_user ON ssh_keys(user_id);

CREATE VIEW user_accounts AS
SELECT u.id, u.principal_id, n.name AS username, u.email, u.display_name, u.password_hash,
       u.is_active, u.failed_login_count, u.locked_until, u.last_login_at, u.created_at, u.updated_at
FROM users u
JOIN principals p ON p.id = u.principal_id
JOIN namespaces n ON n.id = p.primary_namespace_id;
