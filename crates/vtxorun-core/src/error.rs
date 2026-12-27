use thiserror::Error;

/// Errors returned by [`crate::PolicySigner`] during policy validation or signing.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("session {0} is not active (current status: {1})")]
    SessionNotActive(String, String),

    #[error("session {0} expired at {1} (current time: {2})")]
    SessionExpired(String, i64, i64),

    #[error("session {0} is not eligible for recovery sweep (status: {1})")]
    SessionNotRecoverable(String, String),

    #[error("destination '{0}' is not in session allowlist")]
    DestinationNotAllowlisted(String),

    #[error("session cap exceeded: spent ({spent_sats}) + requested ({requested_sats}) > cap ({cap_sats})")]
    CapExceeded {
        spent_sats: u64,
        requested_sats: u64,
        cap_sats: u64,
    },

    #[error("insufficient vTXO balance: vtxo has {vtxo_sats} sats, required {required_sats} sats")]
    InsufficientVtxoValue { vtxo_sats: u64, required_sats: u64 },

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

/// Errors returned by an [`crate::ArkBackend`] implementation.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum BackendError {
    #[error("backend unavailable: {0}")]
    Unavailable(String),

    #[error("vTXO not found: {0}")]
    VtxoNotFound(String),

    #[error("transaction rejected by Ark backend: {0}")]
    TxRejected(String),

    #[error("internal backend error: {0}")]
    Internal(String),
}

/// High-level errors for control-plane orchestration and persistence.
#[derive(Debug, Clone, Error)]
pub enum ArkgateError {
    #[error(transparent)]
    Policy(#[from] PolicyError),

    #[error(transparent)]
    State(#[from] StateTransitionError),

    #[error(transparent)]
    Backend(#[from] BackendError),

    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("no available vTXO can cover {0} sats")]
    NoSpendableVtxo(u64),

    #[error("vtxo {outpoint} is locked in a pending refresh round (round={round_id:?}, movement={movement_id:?}, state={state:?}, reason={reason})")]
    PendingRefreshConflict {
        outpoint: String,
        round_id: Option<String>,
        movement_id: Option<String>,
        state: Option<String>,
        reason: String,
    },

    #[error("idempotency key '{0}' already used with a different request payload")]
    IdempotencyConflict(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("invalid request: {0}")]
    InvalidRequest(String),
}
