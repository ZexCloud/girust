-- Webhooks: a repository tells a URL when something happens in it.
CREATE TABLE webhooks (
    id         TEXT PRIMARY KEY,
    repo_id    TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    url        TEXT NOT NULL,
    -- sealed with the server's secret key (auth::secretbox); empty = no signature
    secret     TEXT NOT NULL DEFAULT '',
    -- comma-separated event names
    events     TEXT NOT NULL,
    active     INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_webhooks_repo ON webhooks(repo_id);

-- What happened to each attempt, newest 50 per webhook. The request body is not kept.
CREATE TABLE webhook_deliveries (
    id          TEXT PRIMARY KEY,
    hook_id     TEXT NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event       TEXT NOT NULL,
    status      INTEGER,
    error       TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);
CREATE INDEX idx_webhook_deliveries_hook ON webhook_deliveries(hook_id, created_at DESC);
