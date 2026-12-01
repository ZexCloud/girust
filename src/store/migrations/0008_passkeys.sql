-- Passkeys (WebAuthn credentials) used for passwordless sign-in.
--
-- `passkey` is the serialised credential: credential id, public key, signature counter and
-- backup flags. It holds no secret (the private key never leaves the user's authenticator), so
-- it is stored as is. `credential_id` is the base64url credential id, unique across all users.
CREATE TABLE passkeys (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    passkey TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX idx_passkeys_user ON passkeys (user_id);
