-- Personal access tokens get a name ("laptop", "ci") so a user can tell them apart and revoke
-- the right one. Kept beside `tokens` (not a column) so admin-minted and older tokens simply have
-- no row and show up unnamed.
CREATE TABLE token_names (
    token_id TEXT PRIMARY KEY REFERENCES tokens(id) ON DELETE CASCADE,
    name TEXT NOT NULL
);
