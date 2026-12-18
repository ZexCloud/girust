-- Settings an administrator changes from the web app (the first-run setup, then the Admin page).
-- They take precedence over server.toml for the keys they name; see docs/DEPLOY.md.
CREATE TABLE instance_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
