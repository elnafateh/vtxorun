-- vtxorun v2: Bark-as-Source-of-Truth wrapper schema.
-- Drops shadow vtxo_inventory, session_funding, unassigned_funding, legacy_sessions,
-- and per-vtxo recovery_intents tables. Adds 1:1 session_wallets pointer and
-- crash-safe inflight_operations journal.

CREATE TABLE IF NOT EXISTS session_wallets (
    session_id              TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    funding_address         TEXT NOT NULL UNIQUE,
    wallet_dir              TEXT NOT NULL,
    seed_derivation_version INTEGER NOT NULL DEFAULT 2,
    created_at              INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inflight_operations (
    session_id              TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    decision_id             TEXT NOT NULL,
    idempotency_key         TEXT NOT NULL,
    op_kind                 TEXT NOT NULL CHECK (
        op_kind IN ('ARKOOR_SPEND', 'SESSION_RECOVERY')
    ),
    request_hash            TEXT NOT NULL,
    amount_sats             INTEGER NOT NULL CHECK (amount_sats >= 0),
    destination             TEXT NOT NULL,
    bark_cursor_movement_id INTEGER,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);

-- Rebuild policy_decisions without FK to legacy vtxo_inventory and with movement_id.
CREATE TABLE IF NOT EXISTS policy_decisions_v3 (
    decision_id             TEXT PRIMARY KEY,
    session_id              TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    idempotency_key         TEXT NOT NULL,
    action                  TEXT NOT NULL CHECK (
        action IN (
            'ARKOOR_SPEND',
            'ROUND_TREE_COSIGN',
            'FORFEIT_SIGN',
            'RECOVERY_SWEEP'
        )
    ),
    outcome                 TEXT NOT NULL CHECK (outcome IN ('APPROVED', 'REJECTED')),
    requested_sats          INTEGER NOT NULL CHECK (requested_sats >= 0),
    fee_sats                INTEGER NOT NULL CHECK (fee_sats >= 0),
    destination             TEXT,
    movement_id             TEXT,
    request_hash            TEXT NOT NULL,
    rejection_reason        TEXT,
    decision_payload_json   TEXT,
    created_at              INTEGER NOT NULL,
    UNIQUE (session_id, idempotency_key)
);

INSERT OR IGNORE INTO policy_decisions_v3 (
    decision_id, session_id, idempotency_key, action, outcome,
    requested_sats, fee_sats, destination, movement_id, request_hash,
    rejection_reason, decision_payload_json, created_at
)
SELECT
    decision_id, session_id, idempotency_key, action, outcome,
    requested_sats, fee_sats, destination, NULL, request_hash,
    rejection_reason, decision_payload_json, created_at
FROM policy_decisions;

DROP TABLE policy_decisions;
ALTER TABLE policy_decisions_v3 RENAME TO policy_decisions;

CREATE INDEX IF NOT EXISTS idx_decisions_session_created
    ON policy_decisions(session_id, created_at);

DROP TABLE IF EXISTS recovery_intents;
DROP TABLE IF EXISTS unassigned_funding;
DROP TABLE IF EXISTS session_funding;
DROP TABLE IF EXISTS legacy_sessions;
DROP TABLE IF EXISTS vtxo_inventory;
