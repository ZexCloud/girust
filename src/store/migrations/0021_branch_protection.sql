-- Branch protection: rules a repository's administrators set for branches whose names match a
-- pattern (`main`, `release/*`, `**`). The rules go away with the repository.
CREATE TABLE branch_protections (
    id                     TEXT PRIMARY KEY,
    repo_id                TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    pattern                TEXT NOT NULL,
    -- nobody pushes (or commits through the web) straight to the branch: changes arrive by pull request
    restrict_pushes        INTEGER NOT NULL DEFAULT 0,
    block_force_push       INTEGER NOT NULL DEFAULT 1,
    block_deletion         INTEGER NOT NULL DEFAULT 1,
    -- approvals a pull request into the branch needs before it can be merged
    required_approvals     INTEGER NOT NULL DEFAULT 0,
    -- an approval of an older version of the branch does not count after new commits
    dismiss_stale          INTEGER NOT NULL DEFAULT 1,
    -- an open "changes requested" review blocks the merge
    block_changes_requested INTEGER NOT NULL DEFAULT 1,
    -- repository administrators follow the rules too
    enforce_admins         INTEGER NOT NULL DEFAULT 0,
    created_at             TEXT NOT NULL,
    UNIQUE (repo_id, pattern)
);
