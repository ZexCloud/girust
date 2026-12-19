-- Moderation: reports from users, repository takedowns, and the reason an account was suspended.

-- A report about a repository, a person, or an issue/pull request. `label` and `path` are fixed
-- when the report is made (so the queue still reads sensibly if the target is renamed). A report
-- goes away with the thing it is about.
CREATE TABLE reports (
    id          TEXT PRIMARY KEY,
    reporter_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('repo', 'user', 'issue')),
    repo_id     TEXT REFERENCES repos(id) ON DELETE CASCADE,
    user_id     TEXT REFERENCES users(id) ON DELETE CASCADE,
    issue_id    TEXT REFERENCES issues(id) ON DELETE CASCADE,
    label       TEXT NOT NULL,
    path        TEXT NOT NULL,
    reason      TEXT NOT NULL,
    details     TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'actioned', 'dismissed')),
    note        TEXT NOT NULL DEFAULT '',
    resolved_by TEXT,
    created_at  TEXT NOT NULL,
    resolved_at TEXT
);
CREATE INDEX idx_reports_status ON reports(status, created_at DESC);
CREATE INDEX idx_reports_reporter ON reports(reporter_id, status);

-- A taken-down repository keeps its data but nobody can read or push to it until an administrator
-- restores it. The row is removed with the repository.
CREATE TABLE repo_takedowns (
    repo_id  TEXT PRIMARY KEY REFERENCES repos(id) ON DELETE CASCADE,
    reason   TEXT NOT NULL,
    taken_by TEXT,
    taken_at TEXT NOT NULL
);

-- Why an account is suspended (shown to the person once they sign in with the right password).
CREATE TABLE user_suspensions (
    user_id      TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    reason       TEXT NOT NULL,
    suspended_at TEXT NOT NULL
);
