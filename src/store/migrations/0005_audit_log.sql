-- Admin audit log: one row per state-changing request made through the admin API.
-- The actor columns are deliberately NOT foreign keys: the log must outlive the user or token
-- it names. Request bodies and query strings are never recorded (they can hold passwords).
CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    actor_user_id TEXT,
    actor_name TEXT NOT NULL,
    token_id TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    ip TEXT
);
CREATE INDEX idx_audit_log_actor ON audit_log (actor_name, id);
