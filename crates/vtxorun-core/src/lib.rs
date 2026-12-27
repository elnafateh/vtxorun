pub mod backend;
#[cfg(feature = "bark")]
pub mod bark_backend;
pub mod error;
pub mod in_process_signer;
pub mod mock_backend;
pub mod signer;
pub mod treasury;
pub mod types;

pub use backend::{
    ArkBackend, ArkoorReceipt, ArkoorSubmission, ChainTip, DiscoveredVtxo, FundingAddress,
    RecoverySweepReceipt, RecoverySweepSubmission,
};
#[cfg(feature = "bark")]
pub use bark::{Config as BarkConfig, ImportVtxoArgs as BarkImportVtxoArgs, WalletSeed as BarkWalletSeed};
#[cfg(feature = "bark")]
pub use bark_backend::{
    BarkBackend, BarkOpenOptions, BarkRecoverySweepDriver, DefaultBarkRecoverySweepDriver,
};
pub use error::{ArkgateError, BackendError, PolicyError, StateTransitionError};
pub use in_process_signer::InProcessPolicySigner;
pub use mock_backend::MockArkBackend;
pub use signer::{
    compute_recovery_intent_digest, compute_recovery_intent_digest_hex,
    compute_recovery_sweep_digest, compute_spend_intent_digest, compute_spend_intent_digest_hex,
    ArkOutputLock, ArkOutputSpec, ArkoorSpendSignature, CosignRoundTreeRequest, ForfeitSignature,
    ForfeitTxSpec, PolicySigner, RecoverySweepSignature, ReplacementRoundProof,
    RoundTreeCosignature, RoundTreeLeaf, SignArkoorSpendRequest, SignForfeitTxRequest,
    SignRecoverySweepRequest,
};
pub use treasury::{
    derive_treasury, derive_treasury_address, recovery_leaf_script, TreasuryDerivation,
    TreasuryError,
};
pub use types::{
    DecisionId, DecisionOutcome, Destination, DustChangeWarning, ExitFloorPolicy, PolicyAction,
    PolicyDecision, PolicyLock, RefreshConflict, RoundId, Session, SessionFunding, SessionId,
    SessionStatus, UnassignedFunding, VtxoId, VtxoRecord, VtxoStatus,
};
