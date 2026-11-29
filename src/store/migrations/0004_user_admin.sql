-- Admin users: a user with is_admin = 1 may use the admin API with their ordinary login or API
-- token (the bootstrap admin token created by `admin init` keeps working too).
ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1));

-- the view lists columns explicitly, so it has to be recreated to expose the new one
DROP VIEW user_accounts;
CREATE VIEW user_accounts AS
SELECT u.id, u.principal_id, n.name AS username, u.email, u.display_name, u.password_hash,
       u.is_active, u.is_admin, u.failed_login_count, u.locked_until, u.last_login_at,
       u.created_at, u.updated_at
FROM users u
JOIN principals p ON p.id = u.principal_id
JOIN namespaces n ON n.id = p.primary_namespace_id;
