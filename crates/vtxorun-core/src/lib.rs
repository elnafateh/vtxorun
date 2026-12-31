pub mod backend;
#[cfg(feature = "bark")]
pub mod bark_backend;
pub mod error;
pub mod in_process_signer;
pub mod kdf;
pub mod keystore;
pub mod l402;
pub mod mock_backend;
pub mod signer;
pub mod treasury;
pub mod types;

pub use backend::{
    ArkoorSendReceipt, ChainTip, ConsolidationReceipt, LightningPayReceipt, RecoveryDrainReceipt,
    SessionRecoveryAuth, SessionWallet, SessionWalletProvider, WalletMovementSummary,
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
pub use keystore::{
    pbkdf2_hmac_sha256, write_private_file_atomic, EncryptedKeystore, KeyProtection, KeystoreError,
    MasterMnemonicMaterial, SignerKeyMaterial, DEFAULT_PBKDF2_ITERATIONS, PURPOSE_MASTER_MNEMONIC,
    PURPOSE_SIGNER_KEYS,
};
pub use l402::{
    build_l402_authorization_header, is_public_ip, parse_and_verify_bolt11,
    parse_and_verify_bolt11_ignoring_expiry, parse_and_verify_bolt12_offer,
    parse_and_verify_bolt12_offer_ignoring_expiry, parse_and_verify_lightning_address,
    parse_www_authenticate, validate_macaroon, validate_public_lnaddr_domain, L402Challenge,
    L402Scheme, ParsedBolt11Invoice, ParsedBolt12Offer, ParsedLightningAddress,
};
pub use mock_backend::{MockLightningOutcome, MockWalletProvider};
pub use signer::{
    compute_bolt12_offer_pay_intent_digest, compute_bolt12_offer_pay_intent_digest_hex,
    compute_lightning_address_pay_intent_digest, compute_lightning_address_pay_intent_digest_hex,
    compute_lightning_pay_intent_digest, compute_lightning_pay_intent_digest_hex,
    compute_recovery_intent_digest, compute_recovery_intent_digest_hex,
    compute_session_read_auth_digest, compute_session_read_auth_digest_hex,
    compute_session_recovery_sweep_digest, compute_spend_intent_digest,
    compute_spend_intent_digest_hex, ArkoorSpendSignature, CosignRoundTreeRequest,
    ForfeitSignature, ForfeitTxSpec, LightningPayTarget, LightningPaymentSignature, PolicySigner,
    ReplacementRoundProof, RoundTreeCosignature, RoundTreeLeaf, SessionRecoverySignature,
    SignArkoorSpendRequest, SignForfeitTxRequest, SignLightningPaymentRequest,
    SignSessionRecoveryRequest,
};
pub use treasury::{
    derive_treasury, derive_treasury_address, recovery_leaf_script, TreasuryDerivation,
    TreasuryError,
};
pub use types::{
    bytes_to_hex, AutoRefreshMode, DecisionId, DecisionOutcome, Destination, DustChangeWarning,
    ExitFloorPolicy, InflightOpKind, InflightOperation, LightningPaymentStatus, OnchainCpfpInfo,
    PendingRoundSummary, PolicyAction, PolicyDecision, PolicyLock, RecoveryMode, RecoveryStatus,
    RoundId, Session, SessionBalance, SessionId, SessionStatus, SessionWalletRecord, VtxoId,
    VtxoRecord, VtxoStatus, WalletBalance, WalletExitSummary, WalletVtxoSummary,
};
