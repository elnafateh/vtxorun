pub mod backend;
#[cfg(feature = "bark")]
pub mod bark_backend;
pub mod error;
pub mod in_process_signer;
pub mod kdf;
pub mod mock_backend;
pub mod signer;
pub mod treasury;
pub mod types;

pub use backend::{
    ArkoorSendReceipt, ChainTip, RecoveryDrainReceipt, SessionRecoveryAuth, SessionWallet,
    SessionWalletProvider, WalletMovementSummary,
};
#[cfg(feature = "bark")]
pub use bark::{
    AutoRefreshStrategy as BarkAutoRefreshStrategy, Config as BarkConfig,
    ImportVtxoArgs as BarkImportVtxoArgs, WalletSeed as BarkWalletSeed,
};
#[cfg(feature = "bark")]
pub use bark_backend::{
    BarkOpenOptions, BarkSessionWallet, BarkWalletProvider, BarkWalletProviderConfig,
};
pub use error::{BackendError, PolicyError, StateTransitionError, VtxorunError};
pub use in_process_signer::InProcessPolicySigner;
pub use kdf::{
    derive_onchain_cpfp_seed, derive_session_bark_seed, hkdf_sha256_expand, hkdf_sha256_extract,
    hmac_sha256, validate_session_id_for_path,
};
pub use mock_backend::MockWalletProvider;
pub use signer::{
    compute_recovery_intent_digest, compute_recovery_intent_digest_hex,
    compute_session_recovery_sweep_digest, compute_spend_intent_digest,
    compute_spend_intent_digest_hex, ArkoorSpendSignature, CosignRoundTreeRequest,
    ForfeitSignature, ForfeitTxSpec, PolicySigner, ReplacementRoundProof, RoundTreeCosignature,
    RoundTreeLeaf, SessionRecoverySignature, SignArkoorSpendRequest, SignForfeitTxRequest,
    SignSessionRecoveryRequest,
};
pub use treasury::{
    derive_treasury, derive_treasury_address, recovery_leaf_script, TreasuryDerivation,
    TreasuryError,
};
pub use types::{
    AutoRefreshMode, DecisionId, DecisionOutcome, Destination, DustChangeWarning, ExitFloorPolicy,
    InflightOpKind, InflightOperation, OnchainCpfpInfo, PendingRoundSummary, PolicyAction,
    PolicyDecision, PolicyLock, RecoveryMode, RecoveryStatus, RoundId, Session, SessionBalance,
    SessionId, SessionStatus, SessionWalletRecord, VtxoId, VtxoRecord, VtxoStatus, WalletBalance,
    WalletExitSummary, WalletVtxoSummary,
};
