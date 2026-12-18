-- Reviews of pull requests: an overall verdict (approved, changes requested or just a comment),
-- optionally with comments on lines of the change. Submitted in one go, never edited.
CREATE TABLE pull_reviews (
    id         TEXT PRIMARY KEY,
    issue_id   TEXT NOT NULL REFERENCES issues(id) ON DELETE CASCADE,
    author_id  TEXT NOT NULL,
    state      TEXT NOT NULL CHECK (state IN ('approved', 'changes_requested', 'commented')),
    body       TEXT NOT NULL DEFAULT '',
    -- the head the reviewer was looking at: a later push makes the review outdated
    head_sha   TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_pull_reviews_issue ON pull_reviews(issue_id, created_at);

CREATE TABLE review_comments (
    id         TEXT PRIMARY KEY,
    review_id  TEXT NOT NULL REFERENCES pull_reviews(id) ON DELETE CASCADE,
    path       TEXT NOT NULL,
    -- `new`: a line of the changed file (added or unchanged); `old`: a removed line
    side       TEXT NOT NULL CHECK (side IN ('old', 'new')),
    line       INTEGER NOT NULL,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_review_comments_review ON review_comments(review_id);
