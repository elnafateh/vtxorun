use std::sync::Arc;

use async_trait::async_trait;
use bitcoin::Network;
use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

use crate::error::BackendError;
use crate::types::{
    Destination, LightningPaymentStatus, OnchainCpfpInfo, PendingRoundSummary, RecoveryMode,
    RecoveryStatus, SessionId, WalletBalance, WalletExitSummary, WalletVtxoSummary,
};

/// Current L1 chain tip observed by the Ark backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTip {
    pub height: u32,
    pub unix_time: i64,
}

/// Receipt returned after a session wallet executes an arkoor send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkoorSendReceipt {
    pub movement_id: String,
    pub arkoor_txid: String,
    pub amount_sats: u64,
    pub change_sats: u64,
    pub input_count: usize,
}

/// Receipt returned after a session wallet executes or checks a Lightning BOLT11 payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightningPayReceipt {
    pub status: LightningPaymentStatus,
    pub payment_hash_hex: String,
    pub preimage_hex: Option<String>,
    pub invoice_amount_sats: u64,
    pub fee_sats: u64,
    pub movement_id: Option<String>,
}

/// Policy-signed recovery authorization passed into the session wallet recovery driver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecoveryAuth {
    pub session_id: SessionId,
    pub destination: Destination,
    pub mode: RecoveryMode,
    pub fee_rate_sat_vb: Option<u64>,
    pub idempotency_key: String,
    pub sweep_digest_hex: String,
    pub recovery_signature_hex: String,
    pub recovery_pubkey: PublicKey,
}

/// Receipt returned by a session-level recovery drain (offboard or unilateral exit).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryDrainReceipt {
    pub mode_used: RecoveryMode,
    pub status: RecoveryStatus,
    pub sweep_txids: Vec<String>,
    pub swept_amount_sats: u64,
    pub remaining_balance_sats: u64,
    pub broadcast_height: u32,
    pub exit_maturing: bool,
    pub movement_id: Option<String>,
    #[serde(default)]
    pub exits_needing_cpfp: usize,
    #[serde(default)]
    pub cpfp_warning: Option<String>,
}

/// Lightweight movement record used to reconcile in-flight operations after a crash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletMovementSummary {
    pub movement_id: u64,
    pub kind: String,
    pub status: String,
    pub destination: Option<String>,
    pub sent_sats: u64,
    pub txid: Option<String>,
    #[serde(default)]
    pub payment_hash_hex: Option<String>,
}

/// Receipt returned after evaluating or triggering a vTXO consolidation refresh on a session wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationReceipt {
    /// Whether a consolidation round/refresh was actually triggered.
    pub triggered: bool,
    /// Number of spendable vTXOs evaluated (or included in the consolidation).
    pub vtxo_count: usize,
    /// Total spendable satoshis across the evaluated vTXOs.
    pub total_sats: u64,
    /// Maximum `exit_depth` observed among the spendable vTXOs prior to consolidation.
    pub max_exit_depth: u16,
    /// Round identifier returned by the wallet when a round was scheduled/completed.
    #[serde(default)]
    pub round_id: Option<String>,
    /// Consolidation mode executed (`delegated`, `self-signed`, `disabled`, or `noop`).
    pub mode: String,
    /// Human-readable reason when `triggered == false`.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Dedicated per-session Ark wallet abstraction (backed 1:1 by a `bark::Wallet` in production
/// or a per-session `MockSessionWallet` in tests).
///
/// The wallet is the single source of truth for vTXOs, coin selection, online/offline refreshes,
/// pending rounds, offboards, and unilateral exits.
#[async_trait]
pub trait SessionWallet: Send + Sync {
    /// Returns the session wallet's stable Ark funding address (derived once or persisted).
    async fn funding_address(&self) -> Result<String, BackendError>;

    /// Syncs the wallet natively with the Ark server & chain (including pending rounds/refreshes).
    async fn sync(&self) -> Result<(), BackendError>;

    /// Returns the live pessimistic balance breakdown across all non-overlapping buckets.
    async fn balance(&self) -> Result<WalletBalance, BackendError>;

    /// Lists live vTXO summaries directly from the wallet.
    async fn list_vtxos(&self) -> Result<Vec<WalletVtxoSummary>, BackendError>;

    /// Lists pending interactive or delegated rounds directly from the wallet.
    async fn list_pending_rounds(&self) -> Result<Vec<PendingRoundSummary>, BackendError>;

    /// Returns the live unilateral-exit summary (active, claimable, and CPFP-blocked exits).
    async fn exit_summary(&self) -> Result<WalletExitSummary, BackendError> {
        Ok(WalletExitSummary::default())
    }

    /// Returns the current L1 chain tip observed by this wallet.
    async fn chain_tip(&self) -> Result<ChainTip, BackendError>;

    /// Estimates the current L1 fee rate in sat/vB.
    async fn estimate_l1_fee_rate(&self) -> Result<u64, BackendError>;

    /// Sends an arkoor payment using the wallet's native coin selection (single or multi-input).
    async fn send_arkoor(
        &self,
        destination: &Destination,
        amount_sats: u64,
    ) -> Result<ArkoorSendReceipt, BackendError>;

    /// Estimates the exact ASP/Lightning send fee for `amount_sats` given the session's spendable vTXOs.
    async fn estimate_lightning_send_fee(&self, amount_sats: u64) -> Result<u64, BackendError>;

    /// Pays a verified BOLT11 Lightning invoice directly from this session wallet's Ark vTXOs.
    async fn pay_lightning_invoice(
        &self,
        bolt11: &str,
        user_amount_sats: Option<u64>,
        wait: bool,
        retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError>;

    /// Pays a verified BOLT12 Offer (`lno1...`) via the ASP's onion invoice-request flow.
    async fn pay_lightning_offer(
        &self,
        offer: &str,
        user_amount_sats: Option<u64>,
        wait: bool,
        retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError>;

    /// Performs runtime anti-SSRF host validation (e.g. DNS public-IP check) for a Lightning Address
    /// domain before reserving budget or contacting the LNURL-pay endpoint.
    async fn validate_lightning_address_host(&self, _domain: &str) -> Result<(), BackendError> {
        Ok(())
    }

    /// Resolves and pays a validated public Lightning Address (`user@domain`).
    async fn pay_lightning_address(
        &self,
        address: &str,
        amount_sats: u64,
        comment: Option<&str>,
        wait: bool,
        retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError>;

    /// Drives and checks the current settlement state of an in-flight or previously paid Lightning invoice.
    async fn check_lightning_payment(
        &self,
        payment_hash_hex: &str,
        wait: bool,
    ) -> Result<Option<LightningPayReceipt>, BackendError>;

    /// Cooperatively offboards all eligible vTXOs in this session wallet to `treasury_address`.
    async fn offboard_all(
        &self,
        treasury_address: &str,
        auth: &SessionRecoveryAuth,
    ) -> Result<RecoveryDrainReceipt, BackendError>;

    /// Starts or progresses a unilateral L1 exit for the entire session wallet, draining
    /// claimable exits strictly to `treasury_address`.
    async fn progress_unilateral_exit(
        &self,
        treasury_address: &str,
        fee_rate_sat_vb: Option<u64>,
        auth: &SessionRecoveryAuth,
    ) -> Result<RecoveryDrainReceipt, BackendError>;

    /// Returns the latest Bark movement ID (cursor recorded before an in-flight spend).
    async fn last_movement_id(&self) -> Result<Option<u64>, BackendError>;

    /// Returns movements created strictly after `after_movement_id` for crash reconciliation.
    async fn history_since(
        &self,
        after_movement_id: Option<u64>,
    ) -> Result<Vec<WalletMovementSummary>, BackendError>;

    /// Consolidates fragmented or deep `exit_depth` spendable vTXOs into a fresh shallow vTXO
    /// via Bark's native delegated or self-signed round refresh (never mutating `spent_sats`).
    async fn consolidate_vtxos(
        &self,
        _min_vtxo_count: usize,
        _max_exit_depth: u16,
        _force: bool,
    ) -> Result<ConsolidationReceipt, BackendError> {
        Ok(ConsolidationReceipt {
            triggered: false,
            vtxo_count: 0,
            total_sats: 0,
            max_exit_depth: 0,
            round_id: None,
            mode: "noop".to_string(),
            reason: Some("consolidation not supported by backend".to_string()),
        })
    }

    /// Flushes scheduled refreshes (if any) and cleanly shuts down wallet background tasks.
    async fn shutdown(&self) -> Result<(), BackendError> {
        Ok(())
    }
}

/// Factory & lifecycle pool managing 1:1 per-session [`SessionWallet`] instances.
#[async_trait]
pub trait SessionWalletProvider: Send + Sync {
    /// Bitcoin network used for deterministic treasury derivation and session seed KDF.
    fn network(&self) -> Network;

    /// Returns the current chain tip (for session creation/close validation without opening a wallet).
    async fn chain_tip(&self) -> Result<ChainTip, BackendError>;

    /// Opens (or returns cached) isolated [`SessionWallet`] for `session_id`.
    async fn open_wallet(
        &self,
        session_id: &SessionId,
    ) -> Result<Arc<dyn SessionWallet>, BackendError>;

    /// Returns the deterministic directory path for `session_id`'s wallet storage.
    fn wallet_dir(&self, session_id: &SessionId) -> Result<String, BackendError>;

    /// Unloads and shuts down the cached [`SessionWallet`] for `session_id` (e.g., when CLOSED + empty).
    async fn close_wallet(&self, session_id: &SessionId) -> Result<(), BackendError>;

    /// Whether `session_id`'s wallet is currently loaded in the provider's in-memory cache.
    fn is_wallet_open(&self, session_id: &SessionId) -> bool;

    /// Returns the shared master on-chain CPFP anchor wallet address & balance when configured.
    async fn onchain_cpfp_info(&self) -> Result<Option<OnchainCpfpInfo>, BackendError> {
        Ok(None)
    }
}
