-- vtxorun v2.1: Lightning BOLT11 + L402/LSAT support.
-- Extends inflight_operations with LIGHTNING_PAY kind and L402/payment_hash metadata,
-- and extends policy_decisions.action with LIGHTNING_PAY.

CREATE TABLE IF NOT EXISTS inflight_operations_v2 (
    session_id              TEXT PRIMARY KEY REFERENCES sessions(session_id) ON DELETE CASCADE,
    decision_id             TEXT NOT NULL,
    idempotency_key         TEXT NOT NULL,
    op_kind                 TEXT NOT NULL CHECK (
        op_kind IN ('ARKOOR_SPEND', 'LIGHTNING_PAY', 'SESSION_RECOVERY')
    ),
    request_hash            TEXT NOT NULL,
    amount_sats             INTEGER NOT NULL CHECK (amount_sats >= 0),
    destination             TEXT NOT NULL,
    bark_cursor_movement_id INTEGER,
    invoice_amount_sats     INTEGER CHECK (invoice_amount_sats IS NULL OR invoice_amount_sats >= 0),
    payment_hash_hex        TEXT,
    l402_scheme             TEXT,
    l402_macaroon           TEXT,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);

INSERT OR IGNORE INTO inflight_operations_v2 (
    session_id, decision_id, idempotency_key, op_kind, request_hash,
    amount_sats, destination, bark_cursor_movement_id,
    invoice_amount_sats, payment_hash_hex, l402_scheme, l402_macaroon,
    created_at, updated_at
)
SELECT
    session_id, decision_id, idempotency_key, op_kind, request_hash,
    amount_sats, destination, bark_cursor_movement_id,
    NULL, NULL, NULL, NULL,
    created_at, updated_at
FROM inflight_operations;

DROP TABLE inflight_operations;
ALTER TABLE inflight_operations_v2 RENAME TO inflight_operations;

CREATE TABLE IF NOT EXISTS policy_decisions_v4 (
    decision_id             TEXT PRIMARY KEY,
    session_id              TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    idempotency_key         TEXT NOT NULL,
    action                  TEXT NOT NULL CHECK (
        action IN (
            'ARKOOR_SPEND',
            'LIGHTNING_PAY',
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

INSERT OR IGNORE INTO policy_decisions_v4 (
    decision_id, session_id, idempotency_key, action, outcome,
    requested_sats, fee_sats, destination, movement_id, request_hash,
    rejection_reason, decision_payload_json, created_at
)
SELECT
    decision_id, session_id, idempotency_key, action, outcome,
    requested_sats, fee_sats, destination, movement_id, request_hash,
    rejection_reason, decision_payload_json, created_at
FROM policy_decisions;

DROP TABLE policy_decisions;
ALTER TABLE policy_decisions_v4 RENAME TO policy_decisions;

CREATE INDEX IF NOT EXISTS idx_decisions_session_created
    ON policy_decisions(session_id, created_at);
