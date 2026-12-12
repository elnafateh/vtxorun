-- Arkgate initial schema: sessions, vtxo_inventory, and policy_decisions.
-- Enforces SQLite foreign keys, strict state-machine enums, atomic spend caps,
-- and idempotency_key uniqueness.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sessions (
    session_id          TEXT PRIMARY KEY,
    status              TEXT NOT NULL CHECK (
        status IN (
            'PENDING_FUNDING',
            'ACTIVE',
            'PAUSED',
            'CLOSING',
            'CLOSED',
            'EXPIRED_RECOVERY'
        )
    ),
    agent_pubkey        TEXT NOT NULL,
    policy_pubkey       TEXT NOT NULL,
    recovery_pubkey     TEXT NOT NULL,
    treasury_destination TEXT NOT NULL,
    policy_lock_hex     TEXT NOT NULL,
    csv_delay_blocks    INTEGER NOT NULL CHECK (csv_delay_blocks > 0),
    cap_sats            INTEGER NOT NULL CHECK (cap_sats >= 0),
    spent_sats          INTEGER NOT NULL DEFAULT 0 CHECK (spent_sats >= 0 AND spent_sats <= cap_sats),
    reserved_sats       INTEGER NOT NULL DEFAULT 0 CHECK (reserved_sats >= 0 AND spent_sats + reserved_sats <= cap_sats),
    allowlist_json      TEXT NOT NULL,
    expires_at          INTEGER NOT NULL,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status);

CREATE TABLE IF NOT EXISTS vtxo_inventory (
    vtxo_id                 TEXT PRIMARY KEY,
    session_id              TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    outpoint                TEXT NOT NULL UNIQUE,
    amount_sats             INTEGER NOT NULL CHECK (amount_sats > 0),
    status                  TEXT NOT NULL CHECK (
        status IN (
            'AVAILABLE',
            'RESERVED',
            'IN_ROUND',
            'SPENT_OFFCHAIN',
            'SWEEPING',
            'RECOVERING',
            'SETTLED'
        )
    ),
    policy_lock_hex         TEXT NOT NULL,
    anchor_height           INTEGER NOT NULL CHECK (anchor_height >= 0),
    expiry_height           INTEGER NOT NULL CHECK (expiry_height >= 0),
    reserved_by_decision_id TEXT,
    spent_by_txid           TEXT,
    created_at              INTEGER NOT NULL,
    updated_at              INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vtxo_session_status ON vtxo_inventory(session_id, status);

CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id             TEXT PRIMARY KEY,
    session_id              TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    idempotency_key         TEXT NOT NULL UNIQUE,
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
    created_at              INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_decisions_session_created
    ON policy_decisions(session_id, created_at);
