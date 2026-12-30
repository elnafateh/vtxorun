use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by [`crate::PolicySigner`] during policy validation or signing.
#[derive(Debug, Clone, Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyError {
    #[error("session {0} is not active (current status: {1})")]
    SessionNotActive(String, String),

    #[error("session {0} expired at {1} (current time: {2})")]
    SessionExpired(String, i64, i64),

    #[error("session {0} is not eligible for recovery sweep (status: {1})")]
    SessionNotRecoverable(String, String),

    #[error("destination '{0}' is not in session allowlist")]
    DestinationNotAllowlisted(String),

    #[error("lightning target '{0}' is not in session allowlist")]
    LightningPayeeNotAllowlisted(String),

    #[error("lightning fee {fee_sats} sats exceeds max allowed {max_fee_sats} sats")]
    FeeExceedsLimit { fee_sats: u64, max_fee_sats: u64 },

    #[error("lightning invoice/offer {payment_hash} expired at {expires_at} (current time: {current_time})")]
    InvoiceExpired {
        payment_hash: String,
        expires_at: i64,
        current_time: i64,
    },

    #[error("lightning invoice/offer network '{actual}' does not match session network '{expected}'")]
    InvoiceNetworkMismatch { expected: String, actual: String },

    #[error("session cap exceeded: spent ({spent_sats}) + requested ({requested_sats}) > cap ({cap_sats})")]
    CapExceeded {
        spent_sats: u64,
        requested_sats: u64,
        cap_sats: u64,
    },

    #[error("insufficient spendable balance: available {available_sats} sats, required {required_sats} sats")]
    InsufficientBalance {
        available_sats: u64,
        required_sats: u64,
    },

    #[error("output amount {amount_sats} sats is below dynamic L1 exit floor {exit_floor_sats} sats")]
    BelowExitFloor {
        amount_sats: u64,
        exit_floor_sats: u64,
    },

    #[error("invalid transaction output layout: {0}")]
    InvalidOutputLayout(String),

    #[error("change output lock mismatch: expected session policy lock {expected}, got {actual}")]
    InvalidChangePolicyLock { expected: String, actual: String },

    #[error("vTXO {0} is not owned by session policy lock or is not spendable (status: {1})")]
    InvalidInputVtxo(String, String),

    #[error("round tree invariant violated: {0}")]
    InvalidRoundTreeInvariant(String),

    #[error("forfeit signing refused: {0}")]
    MissingOrInvalidReplacementProof(String),

    #[error("CSV timelock not satisfied: current height {current_height}, required {required_height}")]
    CsvTimelockNotMet {
        current_height: u32,
        required_height: u32,
    },

    #[error("recovery sweep destination '{actual}' does not match treasury '{expected}'")]
    InvalidSweepDestination { expected: String, actual: String },

    #[error("cryptographic signing failed: {0}")]
    SigningFailed(String),

    #[error("invalid policy request: {0}")]
    InvalidInput(String),
}

/// Errors returned by domain state machine transitions.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum StateTransitionError {
    #[error("invalid session state transition from {from} to {to}")]
    InvalidSessionTransition { from: String, to: String },

    #[error("invalid vTXO state transition from {from} to {to}")]
    InvalidVtxoTransition { from: String, to: String },

    #[error("unrecognized state string: {0}")]
    UnknownState(String),
}

/// Errors returned by a [`crate::SessionWallet`] or [`crate::SessionWalletProvider`].
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum BackendError {
    #[error("backend unavailable: {0}")]
    Unavailable(String),

    #[error("vTXO not found: {0}")]
    VtxoNotFound(String),

    #[error("transaction rejected by Ark backend: {0}")]
    TxRejected(String),

    #[error("unsafe destination rejected: {0}")]
    UnsafeDestination(String),

    #[error("internal backend error: {0}")]
    Internal(String),
}

/// High-level errors for control-plane orchestration and persistence.
#[derive(Debug, Clone, Error)]
pub enum VtxorunError {
    #[error(transparent)]
    Policy(#[from] PolicyError),

    #[error(transparent)]
    State(#[from] StateTransitionError),

    #[error(transparent)]
    Backend(#[from] BackendError),

    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("insufficient spendable balance: available {available_sats} sats, required {required_sats} sats")]
    InsufficientSpendableBalance {
        available_sats: u64,
        required_sats: u64,
    },

    #[error("idempotency key '{0}' already used with a different request payload")]
    IdempotencyConflict(String),

    #[error("in-flight operation conflict: {0}")]
    InflightConflict(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),
}
