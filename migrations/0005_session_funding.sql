-- Session-bound stable funding addresses and late/unassigned funding records.
-- session_funding enforces one stable funding address per session and a globally
-- unique address. unassigned_funding records matching funding vTXOs that arrived
-- while a session was not in PENDING_FUNDING, without binding them to inventory.

CREATE TABLE IF NOT EXISTS session_funding (
    session_id      TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    address         TEXT NOT NULL UNIQUE,
    key_index       INTEGER NOT NULL CHECK (key_index >= 0),
    user_pubkey     TEXT NOT NULL,
    created_at      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS unassigned_funding (
    outpoint        TEXT PRIMARY KEY,
    session_id      TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    address         TEXT NOT NULL,
    user_pubkey     TEXT NOT NULL,
    amount_sats     INTEGER NOT NULL CHECK (amount_sats > 0),
    anchor_height   INTEGER NOT NULL CHECK (anchor_height >= 0),
    expiry_height   INTEGER NOT NULL CHECK (expiry_height >= 0),
    exit_depth      INTEGER NOT NULL DEFAULT 0 CHECK (exit_depth >= 0),
    reason          TEXT NOT NULL,
    discovered_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_unassigned_funding_session
    ON unassigned_funding(session_id);

-- Sessions that existed before migration 0005 have no funding-address binding.
-- They must not silently receive a fresh address during sync; operators must
-- create a new session and re-fund. The marker table is populated on first
-- application of this migration and preserved across idempotent re-migrations.
CREATE TABLE IF NOT EXISTS legacy_sessions (
    session_id      TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    marked_at       INTEGER NOT NULL
);
