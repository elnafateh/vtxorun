-- Persist deterministic treasury derivation metadata alongside sessions.

CREATE TABLE IF NOT EXISTS session_treasury (
    session_id                  TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    agent_recovery_pubkey       TEXT NOT NULL,
    server_recovery_pubkey      TEXT NOT NULL,
    recovery_csv_blocks         INTEGER NOT NULL CHECK (recovery_csv_blocks > 0),
    treasury_address            TEXT NOT NULL,
    treasury_internal_key_hex   TEXT NOT NULL
);

-- Backfill legacy sessions with explicit legacy treasury_destination handling.
INSERT OR IGNORE INTO session_treasury (
    session_id, agent_recovery_pubkey, server_recovery_pubkey,
    recovery_csv_blocks, treasury_address, treasury_internal_key_hex
)
SELECT
    session_id, recovery_pubkey, recovery_pubkey,
    csv_delay_blocks, treasury_destination, ''
FROM sessions;

