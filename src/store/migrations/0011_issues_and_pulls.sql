-- Issues and pull requests share one numbered sequence per repository (#1, #2, ...), like the
-- tools people know: `#7` is either an issue or a pull request, never both.
--
-- `author_id` is a user id with no foreign key on purpose: deleting an account must not delete
-- the discussion it took part in (the page then shows a "ghost" author).
CREATE TABLE issues (
    id          TEXT PRIMARY KEY,
    repo_id     TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    number      INTEGER NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('issue', 'pull')),
    title       TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '',
    state       TEXT NOT NULL CHECK (state IN ('open', 'closed', 'merged')),
    author_id   TEXT NOT NULL,
    -- pull requests only: branches of this repository, and the commits fixed when it stopped
    -- being open (so a merged or closed pull request can still be shown after its branch is gone)
    base_ref    TEXT,
    head_ref    TEXT,
    base_sha    TEXT,
    head_sha    TEXT,
    merge_sha   TEXT,
    merged_by   TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    closed_at   TEXT,
    UNIQUE (repo_id, number)
);
CREATE INDEX idx_issues_list ON issues(repo_id, kind, state, updated_at DESC);
CREATE INDEX idx_issues_author ON issues(author_id, created_at);

-- Comments, and the events that belong in the same timeline ("closed this", "merged this").
CREATE TABLE issue_comments (
    id          TEXT PRIMARY KEY,
    issue_id    TEXT NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
    event       TEXT NOT NULL DEFAULT 'comment' CHECK (event IN ('comment', 'closed', 'reopened', 'merged')),
    author_id   TEXT NOT NULL,
    body        TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE INDEX idx_issue_comments_issue ON issue_comments(issue_id, created_at);
CREATE INDEX idx_issue_comments_author ON issue_comments(author_id, created_at);
