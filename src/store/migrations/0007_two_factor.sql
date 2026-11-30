-- Two-factor authentication (TOTP) and recovery codes.
--
-- The TOTP secret is stored as is (base32), because the server has to compute codes from it.
-- Anyone who can read the database can therefore produce valid codes; encrypting it needs a
-- server-side key, which does not exist yet.
CREATE TABLE totp_credentials (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret TEXT NOT NULL,
    -- NULL while enrolment is pending (the user has not yet proved their app works)
    confirmed_at TEXT,
    -- the time step of the last accepted code; codes for this step or older are refused (replay)
    last_used_step INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

-- Only hashes are kept; each code works once.
CREATE TABLE recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE,
    used_at TEXT
);
CREATE INDEX idx_recovery_codes_user ON recovery_codes (user_id);
