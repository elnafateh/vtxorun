-- Track the in-flight recovery intent for a vTXO stuck in SWEEPING after a driver error.

CREATE TABLE IF NOT EXISTS recovery_intents (
    vtxo_id         TEXT PRIMARY KEY REFERENCES vtxo_inventory(vtxo_id) ON DELETE CASCADE,
    session_id      TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    request_hash    TEXT NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE (session_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_recovery_intents_session
    ON recovery_intents(session_id);
