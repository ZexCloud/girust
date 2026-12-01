-- Two-factor protection of API tokens (HTTP-level).
--
-- A user with two-factor on may switch this on. From then on every API token of theirs that is
-- not a login session must be unlocked with a code (`POST /auth/token/unlock`) before it is
-- accepted, and stays unlocked for a limited time.
ALTER TABLE totp_credentials
    ADD COLUMN gate_tokens INTEGER NOT NULL DEFAULT 0 CHECK (gate_tokens IN (0, 1));

CREATE TABLE token_unlocks (
    token_id TEXT PRIMARY KEY REFERENCES tokens(id) ON DELETE CASCADE,
    verified_until TEXT NOT NULL
);
