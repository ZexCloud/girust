-- Email verification and one-time tokens (also used for password reset).
--
-- A verification is bound to the address it was made for. If the user later changes their
-- email, the stored address no longer matches and the account counts as unverified again, with
-- nothing to clear and no way for the two to drift apart.
CREATE TABLE user_email_verified (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    verified_at TEXT NOT NULL
);

-- Only the SHA-256 of a token is stored, so a copy of the database cannot be replayed.
CREATE TABLE one_time_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('verify_email', 'password_reset')),
    token_hash TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);
CREATE INDEX idx_one_time_tokens_user ON one_time_tokens (user_id, purpose);

DROP VIEW user_accounts;
CREATE VIEW user_accounts AS
SELECT u.id, u.principal_id, n.name AS username, u.email, u.display_name, u.password_hash,
       u.is_active, u.is_admin, u.failed_login_count, u.locked_until, u.last_login_at,
       u.created_at, u.updated_at,
       EXISTS (SELECT 1 FROM user_email_verified v
               WHERE v.user_id = u.id AND v.email = u.email) AS email_verified
FROM users u
JOIN principals p ON p.id = u.principal_id
JOIN namespaces n ON n.id = p.primary_namespace_id;
