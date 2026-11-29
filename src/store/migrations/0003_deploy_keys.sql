-- Deploy keys: an SSH key can be limited to one repository (read-only or read/write).
-- Same shape as scoped API tokens (tokens.scope_repo_id / scope_bits).
--   scope_repo_id NULL  => ordinary account key, acts with all of its owner's permissions
--   scope_repo_id set   => may only touch that repository, and never exceeds its owner's permissions
-- Deleting the repository deletes its deploy keys.
ALTER TABLE ssh_keys ADD COLUMN scope_repo_id TEXT REFERENCES repos(id) ON DELETE CASCADE;
ALTER TABLE ssh_keys ADD COLUMN scope_bits INTEGER;
CREATE INDEX idx_ssh_keys_scope_repo ON ssh_keys(scope_repo_id);
