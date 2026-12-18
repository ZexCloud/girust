-- A fork remembers the repository it was made from. `parent_id` goes NULL when that repository is
-- deleted (the fork keeps working); the row goes when the fork is deleted.
CREATE TABLE repo_forks (
    repo_id   TEXT PRIMARY KEY REFERENCES repos(id) ON DELETE CASCADE,
    parent_id TEXT REFERENCES repos(id) ON DELETE SET NULL
);
CREATE INDEX idx_repo_forks_parent ON repo_forks(parent_id);

-- A pull request from a fork names the fork (a repository id). NULL: the branch is in the same
-- repository, as before. No foreign key: a deleted fork leaves the request readable.
ALTER TABLE issues ADD COLUMN head_repo_id TEXT;
