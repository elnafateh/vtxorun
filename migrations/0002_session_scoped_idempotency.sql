-- Scope policy idempotency keys per session.
-- Rebuild policy_decisions because SQLite cannot drop an inline UNIQUE constraint.

CREATE TABLE IF NOT EXISTS policy_decisions_v2 (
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
    vtxo_id                 TEXT REFERENCES vtxo_inventory(vtxo_id),
    request_hash            TEXT NOT NULL,
    rejection_reason        TEXT,
    decision_payload_json   TEXT,
    created_at              INTEGER NOT NULL,
    UNIQUE (session_id, idempotency_key)
);

INSERT OR IGNORE INTO policy_decisions_v2 (
    decision_id, session_id, idempotency_key, action, outcome,
    requested_sats, fee_sats, destination, vtxo_id, request_hash,
    rejection_reason, decision_payload_json, created_at
)
SELECT
    decision_id, session_id, idempotency_key, action, outcome,
    requested_sats, fee_sats, destination, vtxo_id, request_hash,
    rejection_reason, decision_payload_json, created_at
FROM policy_decisions;

DROP TABLE policy_decisions;
ALTER TABLE policy_decisions_v2 RENAME TO policy_decisions;

CREATE INDEX IF NOT EXISTS idx_decisions_session_created
    ON policy_decisions(session_id, created_at);
