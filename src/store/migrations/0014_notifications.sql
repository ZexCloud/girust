-- One row per person and thread: a new event on a thread you take part in updates the row and
-- makes it unread again, so a busy thread is one line, not fifty.
CREATE TABLE notifications (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issue_id   TEXT NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
    reason     TEXT NOT NULL CHECK (reason IN ('mention', 'assigned', 'author', 'participating', 'owner')),
    actor_id   TEXT,
    summary    TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    read_at    TEXT,
    UNIQUE (user_id, issue_id)
);
CREATE INDEX idx_notifications_user ON notifications(user_id, updated_at DESC);

-- Per-account preferences. Email about notifications is off until the person turns it on.
CREATE TABLE user_settings (
    user_id      TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    notify_email INTEGER NOT NULL DEFAULT 0 CHECK (notify_email IN (0, 1))
);
