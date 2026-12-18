-- Who may put labels on a thread. 'author' (the default): people with write access, and whoever
-- opened the thread, on their own thread. 'writers': only people with write access.
CREATE TABLE repo_tracker_settings (
    repo_id      TEXT PRIMARY KEY REFERENCES repos(id) ON DELETE CASCADE,
    label_policy TEXT NOT NULL DEFAULT 'author' CHECK (label_policy IN ('author', 'writers'))
);
