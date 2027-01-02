use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vtxorun_core::{
    build_l402_authorization_header, bytes_to_hex, compute_bolt12_offer_pay_intent_digest,
    compute_lightning_address_pay_intent_digest, compute_lightning_pay_intent_digest,
    compute_recovery_intent_digest_hex, compute_spend_intent_digest_hex, derive_treasury,
    parse_and_verify_bolt11_ignoring_expiry, parse_and_verify_bolt12_offer_ignoring_expiry,
    parse_and_verify_lightning_address, parse_www_authenticate, validate_macaroon,
    validate_session_id_for_path, BackendError, ConsolidationReceipt, DecisionId, DecisionOutcome,
    Destination, DustChangeWarning, ExitFloorPolicy, InflightOpKind, L402Scheme,
    LightningPayTarget,
    LightningPaymentStatus, OnchainCpfpInfo, ParsedBolt11Invoice, ParsedBolt12Offer,
    ParsedLightningAddress, PendingRoundSummary, PolicyAction, PolicyDecision, PolicyError,
    PolicyLock, PolicySigner, RecoveryMode, RecoveryStatus, Session, SessionBalance, SessionId,
    SessionRecoveryAuth, SessionStatus, SessionWallet, SessionWalletProvider, SessionWalletRecord,
    SignArkoorSpendRequest, SignLightningPaymentRequest, SignSessionRecoveryRequest, VtxorunError,
    WalletBalance, WalletExitSummary, WalletVtxoSummary,
};
use vtxorun_store::{ReserveOutcome, SessionStore};

/// Source of the current unix timestamp used for expiry checks and state transitions.
pub trait Clock: Send + Sync {
    fn now_unix_secs(&self) -> i64;
}

/// Production wall-clock implementation of [`Clock`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl SystemClock {
    pub fn new() -> Self {
        Self
    }
}

impl Clock for SystemClock {
    fn now_unix_secs(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_secs()).ok())
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone)]
pub struct CreateSessionCommand {
    pub policy_lock: PolicyLock,
    pub treasury_destination: Destination,
    pub cap_sats: u64,
    pub allowlisted_destinations: Vec<Destination>,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct AuthorizeSpendCommand {
    pub session_id: SessionId,
    pub idempotency_key: String,
    pub destination: Destination,
    pub amount_sats: u64,
    /// Opt-in to allow leaving residual spendable balance below the dynamic exit floor.
    pub allow_dust_change: bool,
}

#[derive(Debug, Clone)]
pub struct PayLightningCommand {
    pub session_id: SessionId,
    pub idempotency_key: String,
    pub www_authenticate: Option<String>,
    pub invoice: Option<String>,
    pub macaroon: Option<String>,
    pub offer: Option<String>,
    pub lightning_address: Option<String>,
    pub comment: Option<String>,
    pub amount_sats: Option<u64>,
    /// Explicit required maximum Lightning routing + ASP fee budget in satoshis.
    pub max_fee_sats: u64,
    pub wait: bool,
    pub retry_for_secs: Option<u64>,
}

/// Parsed and validated Lightning payment target (BOLT11/L402, BOLT12 Offer, or Lightning Address).
#[derive(Debug, Clone)]
pub enum ResolvedLightningTarget {
    Bolt11 {
        parsed: ParsedBolt11Invoice,
        l402_scheme: Option<L402Scheme>,
        l402_macaroon: Option<String>,
    },
    Bolt12Offer {
        parsed: ParsedBolt12Offer,
    },
    LightningAddress {
        parsed: ParsedLightningAddress,
    },
}

impl ResolvedLightningTarget {
    pub fn amount_sats(&self) -> u64 {
        match self {
            Self::Bolt11 { parsed, .. } => parsed.amount_sats,
            Self::Bolt12Offer { parsed } => parsed.amount_sats,
            Self::LightningAddress { parsed } => parsed.amount_sats,
        }
    }

    pub fn canonical_destination(&self) -> Destination {
        match self {
            Self::Bolt11 { parsed, .. } => Destination(format!("ln:node:{}", parsed.payee_pubkey_hex)),
            Self::Bolt12Offer { parsed } => Destination(format!("ln:offer:{}", parsed.offer_id_hex)),
            Self::LightningAddress { parsed } => Destination(format!("ln:addr:{}", parsed.normalized)),
        }
    }

    pub fn known_payment_hash_hex(&self) -> Option<&str> {
        match self {
            Self::Bolt11 { parsed, .. } => Some(&parsed.payment_hash_hex),
            Self::Bolt12Offer { .. } | Self::LightningAddress { .. } => None,
        }
    }

    pub fn l402_scheme(&self) -> Option<L402Scheme> {
        match self {
            Self::Bolt11 { l402_scheme, .. } => *l402_scheme,
            Self::Bolt12Offer { .. } | Self::LightningAddress { .. } => None,
        }
    }

    pub fn l402_macaroon(&self) -> Option<&str> {
        match self {
            Self::Bolt11 { l402_macaroon, .. } => l402_macaroon.as_deref(),
            Self::Bolt12Offer { .. } | Self::LightningAddress { .. } => None,
        }
    }

    pub fn offer_id_hex(&self) -> Option<String> {
        match self {
            Self::Bolt12Offer { parsed } => Some(parsed.offer_id_hex.clone()),
            _ => None,
        }
    }

    pub fn lightning_address(&self) -> Option<String> {
        match self {
            Self::LightningAddress { parsed } => Some(parsed.normalized.clone()),
            _ => None,
        }
    }

    pub fn payee_pubkey_hex(&self) -> String {
        match self {
            Self::Bolt11 { parsed, .. } => parsed.payee_pubkey_hex.clone(),
            Self::Bolt12Offer { parsed } => parsed.issuer_pubkey_hex.clone().unwrap_or_default(),
            Self::LightningAddress { .. } => String::new(),
        }
    }

    pub fn intent_digest(
        &self,
        session_id: &SessionId,
        max_fee_sats: u64,
        idempotency_key: &str,
    ) -> [u8; 32] {
        match self {
            Self::Bolt11 {
                parsed,
                l402_macaroon,
                ..
            } => compute_lightning_pay_intent_digest(
                session_id,
                &parsed.payment_hash_hex,
                parsed.amount_sats,
                max_fee_sats,
                l402_macaroon.as_deref(),
                idempotency_key,
            ),
            Self::Bolt12Offer { parsed } => compute_bolt12_offer_pay_intent_digest(
                session_id,
                &parsed.offer_id_hex,
                parsed.amount_sats,
                max_fee_sats,
                idempotency_key,
            ),
            Self::LightningAddress { parsed } => compute_lightning_address_pay_intent_digest(
                session_id,
                &parsed.normalized,
                parsed.amount_sats,
                max_fee_sats,
                parsed.comment.as_deref(),
                idempotency_key,
            ),
        }
    }

    pub fn to_signer_target(&self) -> LightningPayTarget {
        match self {
            Self::Bolt11 { parsed, .. } => LightningPayTarget::Bolt11 {
                payment_hash_hex: parsed.payment_hash_hex.clone(),
                payee_pubkey_hex: parsed.payee_pubkey_hex.clone(),
            },
            Self::Bolt12Offer { parsed } => LightningPayTarget::Bolt12Offer {
                offer_id_hex: parsed.offer_id_hex.clone(),
                issuer_pubkey_hex: parsed.issuer_pubkey_hex.clone(),
            },
            Self::LightningAddress { parsed } => LightningPayTarget::LightningAddress {
                address: parsed.normalized.clone(),
                domain: parsed.domain.clone(),
                comment: parsed.comment.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightningPaymentAuthorization {
    pub decision_id: DecisionId,
    pub session_id: SessionId,
    pub idempotency_key: String,
    pub status: LightningPaymentStatus,
    pub payment_hash_hex: String,
    pub payee_pubkey_hex: String,
    #[serde(default)]
    pub preimage_hex: Option<String>,
    pub invoice_amount_sats: u64,
    pub fee_sats: u64,
    pub total_spent_sats: u64,
    #[serde(default)]
    pub movement_id: Option<String>,
    #[serde(default)]
    pub l402_scheme: Option<L402Scheme>,
    #[serde(default)]
    pub macaroon: Option<String>,
    #[serde(default)]
    pub authorization_header: Option<String>,
    #[serde(default)]
    pub offer_id_hex: Option<String>,
    #[serde(default)]
    pub lightning_address: Option<String>,
    pub replayed: bool,
    #[serde(default)]
    pub payment_intent_digest_hex: String,
    #[serde(default)]
    pub policy_cosign: PolicyCoSignArtifact,
}

#[derive(Debug, Clone)]
pub struct RecoverSessionCommand {
    pub session_id: SessionId,
    pub mode: RecoveryMode,
    pub fee_rate_sat_vb: Option<u64>,
    pub idempotency_key: String,
}

/// Thresholds governing automatic and threshold-checked vTXO consolidation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidationPolicy {
    /// Consolidate when a session has at least this many spendable vTXOs.
    pub min_vtxo_count: usize,
    /// Consolidate when any spendable vTXO has `exit_depth >= max_exit_depth`.
    pub max_exit_depth: u16,
}

impl Default for ConsolidationPolicy {
    fn default() -> Self {
        Self {
            min_vtxo_count: 8,
            max_exit_depth: 12,
        }
    }
}

/// Summary produced by one pass of [`SessionManager::run_maintenance_tick`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceTickReport {
    pub sessions_scanned: usize,
    pub sessions_synced: usize,
    pub sessions_skipped_busy: usize,
    pub sessions_activated: usize,
    pub consolidations_triggered: usize,
    pub recoveries_settled: usize,
    pub errors: usize,
}

#[derive(Debug, Default)]
struct SingleMaintenanceOutcome {
    synced: bool,
    skipped_busy: bool,
    activated: bool,
    consolidated: bool,
    recovery_settled: bool,
    error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyCoSignArtifact {
    pub scheme: String,
    pub spend_intent_digest_hex: String,
    pub policy_digest_hex: String,
    pub agent_pubkey_hex: String,
    pub policy_pubkey_hex: String,
    pub policy_signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendAuthorization {
    pub decision_id: DecisionId,
    pub session_id: SessionId,
    pub idempotency_key: String,
    pub movement_id: String,
    pub arkoor_txid: String,
    pub requested_sats: u64,
    pub change_sats: u64,
    pub input_count: usize,
    pub policy_signature_hex: String,
    pub replayed: bool,
    #[serde(default)]
    pub spend_intent_digest_hex: String,
    #[serde(default)]
    pub policy_cosign: PolicyCoSignArtifact,
    #[serde(default)]
    pub allow_dust_change: bool,
    #[serde(default)]
    pub change_below_exit_floor: bool,
    #[serde(default)]
    pub dust_change_warning: Option<DustChangeWarning>,
    #[serde(default)]
    pub exit_floor_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySweepAuthorization {
    pub decision_id: DecisionId,
    pub session_id: SessionId,
    pub mode_used: RecoveryMode,
    pub sweep_txids: Vec<String>,
    pub sweep_txid: String,
    pub swept_amount_sats: u64,
    pub remaining_balance_sats: u64,
    pub recovery_signature_hex: String,
    #[serde(default)]
    pub replayed: bool,
    #[serde(default)]
    pub status: RecoveryStatus,
    #[serde(default)]
    pub exit_maturing: bool,
    #[serde(default)]
    pub exits_needing_cpfp: usize,
    #[serde(default)]
    pub cpfp_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDetails {
    pub session: Session,
    pub balance: SessionBalance,
    pub vtxos: Vec<WalletVtxoSummary>,
    pub pending_rounds: Vec<PendingRoundSummary>,
    pub recovery_status: RecoveryStatus,
    pub sweep_txid: Option<String>,
    pub exit_maturing: bool,
    #[serde(default)]
    pub exits_needing_cpfp: usize,
    #[serde(default)]
    pub cpfp_warning: Option<String>,
    pub funding_address: Option<String>,
}

/// Control-plane orchestrator coordinating [`SessionStore`], [`PolicySigner`], and
/// 1:1 per-session [`SessionWalletProvider`].
pub struct SessionManager {
    store: Arc<dyn SessionStore>,
    signer: Arc<dyn PolicySigner>,
    wallet_provider: Arc<dyn SessionWalletProvider>,
    exit_floor_policy: ExitFloorPolicy,
    clock: Arc<dyn Clock>,
    session_locks: Mutex<HashMap<SessionId, Arc<tokio::sync::Mutex<()>>>>,
}

impl SessionManager {
    pub fn new(
        store: Arc<dyn SessionStore>,
        signer: Arc<dyn PolicySigner>,
        wallet_provider: Arc<dyn SessionWalletProvider>,
    ) -> Self {
        Self {
            store,
            signer,
            wallet_provider,
            exit_floor_policy: ExitFloorPolicy::default(),
            clock: Arc::new(SystemClock::new()),
            session_locks: Mutex::new(HashMap::new()),
        }
    }

    pub fn new_with_clock(
        store: Arc<dyn SessionStore>,
        signer: Arc<dyn PolicySigner>,
        wallet_provider: Arc<dyn SessionWalletProvider>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::new(store, signer, wallet_provider).with_clock(clock)
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_exit_floor_policy(mut self, policy: ExitFloorPolicy) -> Self {
        self.exit_floor_policy = policy;
        self
    }

    pub fn policy_pubkey_hex(&self) -> Option<String> {
        self.signer.policy_pubkey().map(|pk| pk.to_string())
    }

    pub fn recovery_pubkey_hex(&self) -> Option<String> {
        self.signer.recovery_pubkey().map(|pk| pk.to_string())
    }

    pub fn wallet_provider(&self) -> &Arc<dyn SessionWalletProvider> {
        &self.wallet_provider
    }

    pub fn now_unix_secs(&self) -> i64 {
        self.clock.now_unix_secs()
    }

    /// Returns a point-in-time SQLite aggregate snapshot for `/metrics`.
    pub async fn store_metrics_snapshot(
        &self,
    ) -> Result<vtxorun_store::StoreMetricsSnapshot, VtxorunError> {
        self.store.metrics_snapshot().await
    }

    /// Loads only the persisted `Session` row from SQLite without touching the Bark wallet.
    pub async fn get_session_record(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<Session>, VtxorunError> {
        self.store.get_session(session_id).await
    }

    /// Resolves and cryptographically verifies a Lightning payment target — BOLT11/L402/LSAT,
    /// BOLT12 Offer (`lno1...`), or public Lightning Address (`user@domain`) — against the active
    /// wallet provider network (without enforcing expiry yet so idempotent replays of already-paid
    /// invoices/offers continue to return their cached preimage after expiry).
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_lightning_target(
        &self,
        www_authenticate: Option<&str>,
        invoice: Option<&str>,
        macaroon: Option<&str>,
        offer: Option<&str>,
        lightning_address: Option<&str>,
        comment: Option<&str>,
        amount_sats: Option<u64>,
    ) -> Result<ResolvedLightningTarget, VtxorunError> {
        let www_auth = www_authenticate.map(str::trim).filter(|s| !s.is_empty());
        let raw_inv_param = invoice.map(str::trim).filter(|s| !s.is_empty());
        let mac_param = macaroon.map(str::trim).filter(|s| !s.is_empty());
        let offer_param = offer.map(str::trim).filter(|s| !s.is_empty());
        let lnaddr_param = lightning_address.map(str::trim).filter(|s| !s.is_empty());
        let comment_param = comment.filter(|s| !s.is_empty());

        let has_bolt11 = www_auth.is_some() || raw_inv_param.is_some();
        let has_offer = offer_param.is_some();
        let has_lnaddr = lnaddr_param.is_some();
        let target_count = u8::from(has_bolt11) + u8::from(has_offer) + u8::from(has_lnaddr);
        if target_count == 0 {
            return Err(VtxorunError::InvalidRequest(
                "one of www_authenticate, invoice, offer, or lightning_address must be provided"
                    .to_string(),
            ));
        }
        if target_count > 1 {
            return Err(VtxorunError::InvalidRequest(
                "specify exactly one Lightning target: (www_authenticate/invoice), offer, or lightning_address"
                    .to_string(),
            ));
        }

        if let Some(raw_offer) = offer_param {
            if mac_param.is_some() {
                return Err(VtxorunError::InvalidRequest(
                    "macaroon is only supported with BOLT11/L402 invoices".to_string(),
                ));
            }
            if comment_param.is_some() {
                return Err(VtxorunError::InvalidRequest(
                    "comment is only supported with lightning_address payments".to_string(),
                ));
            }
            let parsed = parse_and_verify_bolt12_offer_ignoring_expiry(
                raw_offer,
                self.wallet_provider.network(),
                amount_sats,
            )?;
            return Ok(ResolvedLightningTarget::Bolt12Offer { parsed });
        }

        if let Some(raw_addr) = lnaddr_param {
            if mac_param.is_some() {
                return Err(VtxorunError::InvalidRequest(
                    "macaroon is only supported with BOLT11/L402 invoices".to_string(),
                ));
            }
            let parsed = parse_and_verify_lightning_address(raw_addr, amount_sats, comment_param)?;
            return Ok(ResolvedLightningTarget::LightningAddress { parsed });
        }

        if comment_param.is_some() {
            return Err(VtxorunError::InvalidRequest(
                "comment is only supported with lightning_address payments".to_string(),
            ));
        }

        let (raw_invoice, l402_scheme, l402_macaroon) = match www_auth {
            Some(header) => {
                let challenge = parse_www_authenticate(header)?;
                if let Some(inv) = raw_inv_param {
                    if inv != challenge.invoice {
                        return Err(VtxorunError::InvalidRequest(
                            "invoice conflicts with www_authenticate invoice".to_string(),
                        ));
                    }
                }
                if let Some(mac) = mac_param {
                    if mac != challenge.macaroon {
                        return Err(VtxorunError::InvalidRequest(
                            "macaroon conflicts with www_authenticate macaroon".to_string(),
                        ));
                    }
                }
                (
                    challenge.invoice,
                    Some(challenge.scheme),
                    Some(challenge.macaroon),
                )
            }
            None => {
                let inv = raw_inv_param.ok_or_else(|| {
                    VtxorunError::InvalidRequest(
                        "either www_authenticate or invoice must be provided".to_string(),
                    )
                })?;
                if let Some(mac) = mac_param {
                    validate_macaroon(mac)?;
                    (
                        inv.to_string(),
                        Some(L402Scheme::L402),
                        Some(mac.to_string()),
                    )
                } else {
                    (inv.to_string(), None, None)
                }
            }
        };

        let parsed = parse_and_verify_bolt11_ignoring_expiry(
            &raw_invoice,
            self.wallet_provider.network(),
            amount_sats,
        )?;
        Ok(ResolvedLightningTarget::Bolt11 {
            parsed,
            l402_scheme,
            l402_macaroon,
        })
    }

    pub async fn onchain_cpfp_info(&self) -> Result<Option<OnchainCpfpInfo>, VtxorunError> {
        Ok(self.wallet_provider.onchain_cpfp_info().await?)
    }

    fn session_lock(&self, session_id: &SessionId) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .session_locks
            .lock()
            .expect("session lock map poisoned");
        Arc::clone(
            locks
                .entry(session_id.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// Reconciles any lingering `inflight_operations` row for `session_id` against the session
    /// wallet's live movement / Lightning send state (prevents orphaned `reserved_sats` or
    /// double-spends after crash).
    async fn reconcile_inflight_locked(
        &self,
        session_id: &SessionId,
        wallet: &dyn SessionWallet,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let Some(inflight) = self.store.get_inflight_operation(session_id).await? else {
            return Ok(());
        };
        if inflight.op_kind == InflightOpKind::LightningPay {
            // For BOLT11 payments, payment_hash_hex is known upfront. For BOLT12 Offers and
            // Lightning Addresses, if a crash happened before payment_hash_hex was saved back,
            // discover it from wallet movements created after bark_cursor_movement_id.
            let payment_hash_hex = match inflight.payment_hash_hex.clone() {
                Some(h) => Some(h),
                None => {
                    let _ = wallet.sync().await;
                    let expected_amt = inflight.invoice_amount_sats.unwrap_or(0);
                    wallet
                        .history_since(inflight.bark_cursor_movement_id)
                        .await
                        .ok()
                        .and_then(|mvs| {
                            mvs.into_iter().rev().find_map(|m| {
                                if expected_amt == 0 || m.sent_sats == expected_amt {
                                    m.payment_hash_hex
                                } else {
                                    None
                                }
                            })
                        })
                }
            };
            let Some(payment_hash_hex) = payment_hash_hex else {
                // No HTLC or payment movement ever started in Bark: safely release reservation.
                self.store
                    .abort_spend_reservation(
                        session_id,
                        &inflight.decision_id,
                        inflight.amount_sats,
                        None,
                        now,
                    )
                    .await?;
                return Ok(());
            };
            match wallet.check_lightning_payment(&payment_hash_hex, false).await {
                Ok(Some(receipt)) if receipt.status == LightningPaymentStatus::Paid => {
                    let session = self
                        .store
                        .get_session(session_id)
                        .await?
                        .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
                    let preimage_hex = receipt.preimage_hex.clone();
                    let l402_scheme = inflight
                        .l402_scheme
                        .as_deref()
                        .and_then(|s| L402Scheme::from_str(s).ok());
                    let authorization_header = match (
                        l402_scheme,
                        inflight.l402_macaroon.as_deref(),
                        preimage_hex.as_deref(),
                    ) {
                        (Some(scheme), Some(mac), Some(preimage)) => {
                            Some(build_l402_authorization_header(scheme, mac, preimage))
                        }
                        _ => None,
                    };
                    let invoice_amount_sats = inflight
                        .invoice_amount_sats
                        .unwrap_or(receipt.invoice_amount_sats);
                    let actual_total_sats = invoice_amount_sats.saturating_add(receipt.fee_sats);
                    let payee_pubkey_hex = inflight
                        .destination
                        .0
                        .strip_prefix("ln:node:")
                        .unwrap_or("")
                        .to_string();
                    let offer_id_hex = inflight
                        .destination
                        .0
                        .strip_prefix("ln:offer:")
                        .map(ToString::to_string);
                    let lightning_address = inflight
                        .destination
                        .0
                        .strip_prefix("ln:addr:")
                        .map(ToString::to_string);
                    let auth = LightningPaymentAuthorization {
                        decision_id: inflight.decision_id.clone(),
                        session_id: session_id.clone(),
                        idempotency_key: inflight.idempotency_key.clone(),
                        status: LightningPaymentStatus::Paid,
                        payment_hash_hex,
                        payee_pubkey_hex,
                        preimage_hex,
                        invoice_amount_sats,
                        fee_sats: receipt.fee_sats,
                        total_spent_sats: actual_total_sats,
                        movement_id: receipt.movement_id.clone(),
                        l402_scheme,
                        macaroon: inflight.l402_macaroon.clone(),
                        authorization_header,
                        offer_id_hex,
                        lightning_address,
                        replayed: false,
                        payment_intent_digest_hex: inflight.request_hash.clone(),
                        policy_cosign: PolicyCoSignArtifact {
                            scheme: "reconciled-from-wallet".to_string(),
                            spend_intent_digest_hex: inflight.request_hash.clone(),
                            policy_digest_hex: String::new(),
                            agent_pubkey_hex: session.agent_pubkey_hex(),
                            policy_pubkey_hex: session.policy_lock.policy_pubkey.to_string(),
                            policy_signature_hex: String::new(),
                        },
                    };
                    let payload_json = serde_json::to_string(&auth)
                        .map_err(|e| VtxorunError::Storage(e.to_string()))?;
                    let decision = PolicyDecision {
                        decision_id: inflight.decision_id.clone(),
                        session_id: session_id.clone(),
                        idempotency_key: inflight.idempotency_key,
                        action: PolicyAction::LightningPay,
                        outcome: DecisionOutcome::Approved,
                        requested_sats: invoice_amount_sats,
                        fee_sats: receipt.fee_sats,
                        destination: Some(inflight.destination),
                        movement_id: receipt.movement_id,
                        request_hash: inflight.request_hash,
                        rejection_reason: None,
                        decision_payload_json: Some(payload_json),
                        created_at: now,
                    };
                    self.store
                        .commit_spend_decision_with_actual(
                            session_id,
                            &inflight.decision_id,
                            inflight.amount_sats,
                            actual_total_sats,
                            decision,
                            now,
                        )
                        .await?;
                }
                Ok(Some(_pending)) => {
                    // HTLC still in flight; leave inflight reservation intact so same-key retry
                    // can poll for settlement and overlapping operations are blocked.
                }
                Ok(None) => {
                    // Bark has no paid record and no active HTLC checkpoint (revoked / never sent).
                    self.store
                        .abort_spend_reservation(
                            session_id,
                            &inflight.decision_id,
                            inflight.amount_sats,
                            None,
                            now,
                        )
                        .await?;
                }
                Err(_) => {
                    // Transient error checking Bark state; keep reservation intact for next retry.
                }
            }
            return Ok(());
        }
        if inflight.op_kind != InflightOpKind::ArkoorSpend {
            return Ok(());
        }

        let _ = wallet.sync().await;
        let movements = wallet.history_since(inflight.bark_cursor_movement_id).await?;
        let matching = movements.iter().find(|m| {
            m.sent_sats == inflight.amount_sats
                && m.destination.as_deref() == Some(inflight.destination.0.as_str())
        });

        match matching {
            Some(mv) if mv.status == "successful" => {
                let session = self
                    .store
                    .get_session(session_id)
                    .await?
                    .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
                let movement_id_str = format!("movement:{}", mv.movement_id);
                let arkoor_txid = mv.txid.clone().unwrap_or_else(|| movement_id_str.clone());
                let auth = SpendAuthorization {
                    decision_id: inflight.decision_id.clone(),
                    session_id: session_id.clone(),
                    idempotency_key: inflight.idempotency_key.clone(),
                    movement_id: movement_id_str.clone(),
                    arkoor_txid,
                    requested_sats: inflight.amount_sats,
                    change_sats: 0,
                    input_count: 0,
                    policy_signature_hex: String::new(),
                    replayed: false,
                    spend_intent_digest_hex: inflight.request_hash.clone(),
                    policy_cosign: PolicyCoSignArtifact {
                        scheme: "reconciled-from-wallet".to_string(),
                        spend_intent_digest_hex: inflight.request_hash.clone(),
                        policy_digest_hex: String::new(),
                        agent_pubkey_hex: session.agent_pubkey_hex(),
                        policy_pubkey_hex: session.policy_lock.policy_pubkey.to_string(),
                        policy_signature_hex: String::new(),
                    },
                    allow_dust_change: false,
                    change_below_exit_floor: false,
                    dust_change_warning: None,
                    exit_floor_sats: 0,
                };
                let payload_json = serde_json::to_string(&auth)
                    .map_err(|e| VtxorunError::Storage(e.to_string()))?;
                let decision = PolicyDecision {
                    decision_id: inflight.decision_id.clone(),
                    session_id: session_id.clone(),
                    idempotency_key: inflight.idempotency_key,
                    action: PolicyAction::ArkoorSpend,
                    outcome: DecisionOutcome::Approved,
                    requested_sats: inflight.amount_sats,
                    fee_sats: 0,
                    destination: Some(inflight.destination),
                    movement_id: Some(movement_id_str),
                    request_hash: inflight.request_hash,
                    rejection_reason: None,
                    decision_payload_json: Some(payload_json),
                    created_at: now,
                };
                self.store
                    .commit_spend_decision(
                        session_id,
                        &inflight.decision_id,
                        inflight.amount_sats,
                        decision,
                        now,
                    )
                    .await?;
            }
            Some(mv) if mv.status == "pending" => {
                return Err(VtxorunError::InflightConflict(format!(
                    "spend {} for session {} is still pending in Bark wallet (movement {})",
                    inflight.idempotency_key, session_id, mv.movement_id
                )));
            }
            _ => {
                // No matching movement occurred in Bark; safely release the reservation.
                self.store
                    .abort_spend_reservation(
                        session_id,
                        &inflight.decision_id,
                        inflight.amount_sats,
                        None,
                        now,
                    )
                    .await?;
            }
        }
        Ok(())
    }

    /// Reconciles all non-closed sessions at daemon startup.
    pub async fn reconcile_on_startup(&self) -> Result<(), VtxorunError> {
        let sessions = self
            .store
            .list_sessions_by_status(&[
                SessionStatus::PendingFunding,
                SessionStatus::Active,
                SessionStatus::Paused,
                SessionStatus::Closing,
                SessionStatus::ExpiredRecovery,
            ])
            .await?;
        let now = self.clock.now_unix_secs();
        for session in sessions {
            if self
                .store
                .get_inflight_operation(&session.session_id)
                .await?
                .is_some()
            {
                let lock = self.session_lock(&session.session_id);
                let _guard = lock.lock().await;
                if let Ok(wallet) = self.wallet_provider.open_wallet(&session.session_id).await {
                    let _ = self
                        .reconcile_inflight_locked(&session.session_id, wallet.as_ref(), now)
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn maybe_unload_wallet(&self, session: &Session, balance: &WalletBalance) {
        if session.status == SessionStatus::Closed && balance.total_sats() == 0 {
            let _ = self.wallet_provider.close_wallet(&session.session_id).await;
        }
    }

    async fn ensure_wallet_record_locked(
        &self,
        session_id: &SessionId,
        wallet: &dyn SessionWallet,
        now: i64,
    ) -> Result<SessionWalletRecord, VtxorunError> {
        if let Some(existing) = self.store.get_session_wallet(session_id).await? {
            return Ok(existing);
        }
        let funding_address = wallet.funding_address().await?;
        let wallet_dir = self.wallet_provider.wallet_dir(session_id)?;
        self.store
            .upsert_session_wallet(SessionWalletRecord {
                session_id: session_id.clone(),
                funding_address,
                wallet_dir,
                seed_derivation_version: 2,
                created_at: now,
            })
            .await
    }

    /// Returns (deriving & persisting once, idempotently) the session wallet's stable Ark funding address.
    pub async fn session_funding_address(
        &self,
        session_id: &SessionId,
    ) -> Result<SessionWalletRecord, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let now = self.clock.now_unix_secs();
        if matches!(
            session.status,
            SessionStatus::Closing | SessionStatus::Closed | SessionStatus::ExpiredRecovery
        ) {
            return Err(VtxorunError::InvalidRequest(format!(
                "cannot allocate funding address for session {} in status {}",
                session.session_id, session.status
            )));
        }
        if session.is_expired_at(now) {
            return Err(PolicyError::SessionExpired(
                session.session_id.0.clone(),
                session.expires_at,
                now,
            )
            .into());
        }
        if let Some(existing) = self.store.get_session_wallet(session_id).await? {
            return Ok(existing);
        }
        let wallet = self.wallet_provider.open_wallet(session_id).await?;
        self.ensure_wallet_record_locked(session_id, wallet.as_ref(), now)
            .await
    }

    pub async fn create_session(&self, cmd: CreateSessionCommand) -> Result<Session, VtxorunError> {
        self.create_session_idempotent_with_treasury(cmd, None, None, None, None, None)
            .await
    }

    pub async fn create_session_idempotent(
        &self,
        cmd: CreateSessionCommand,
        requested_session_id: Option<SessionId>,
        idempotency_key: Option<String>,
    ) -> Result<Session, VtxorunError> {
        self.create_session_idempotent_with_treasury(
            cmd,
            requested_session_id,
            idempotency_key,
            None,
            None,
            None,
        )
        .await
    }

    /// Creates a session with explicit recovery keys and CSV binding for deterministic P2TR treasury derivation.
    pub async fn create_session_idempotent_with_treasury(
        &self,
        mut cmd: CreateSessionCommand,
        requested_session_id: Option<SessionId>,
        idempotency_key: Option<String>,
        agent_recovery_pubkey: Option<PublicKey>,
        server_recovery_pubkey: Option<PublicKey>,
        recovery_csv_blocks: Option<u32>,
    ) -> Result<Session, VtxorunError> {
        if let Some(key) = &idempotency_key {
            if key.trim().is_empty() {
                return Err(VtxorunError::InvalidRequest(
                    "idempotency_key must not be empty".to_string(),
                ));
            }
        }
        if let Some(session_id) = &requested_session_id {
            validate_session_id_for_path(session_id)?;
        }

        if !cmd.treasury_destination.0.trim().is_empty() {
            return Err(VtxorunError::InvalidRequest(
                "treasury_destination override is not supported; treasury is derived from recovery keys"
                    .to_string(),
            ));
        }
        let agent_recovery_pubkey = agent_recovery_pubkey.ok_or_else(|| {
            VtxorunError::InvalidRequest("agent_recovery_pubkey_hex is required".to_string())
        })?;
        let server_recovery_pubkey = match (server_recovery_pubkey, self.signer.recovery_pubkey()) {
            (Some(provided), Some(active)) if provided != active => {
                return Err(VtxorunError::InvalidRequest(format!(
                    "server_recovery_pubkey_hex {} does not match active signer recovery_pubkey_hex {}",
                    provided, active
                )));
            }
            (Some(provided), _) => provided,
            (None, Some(active)) => active,
            (None, None) => cmd.policy_lock.recovery_pubkey,
        };
        if agent_recovery_pubkey == server_recovery_pubkey {
            return Err(VtxorunError::InvalidRequest(
                "agent_recovery_pubkey_hex must differ from server_recovery_pubkey_hex"
                    .to_string(),
            ));
        }
        if cmd.policy_lock.csv_delay_blocks == 0 {
            return Err(VtxorunError::InvalidRequest(
                "csv_delay_blocks must be greater than zero".to_string(),
            ));
        }
        let recovery_csv_blocks = match recovery_csv_blocks {
            Some(csv) => {
                if csv == 0 {
                    return Err(VtxorunError::InvalidRequest(
                        "recovery_csv_blocks must be greater than zero".to_string(),
                    ));
                }
                if cmd.policy_lock.csv_delay_blocks != csv {
                    return Err(VtxorunError::InvalidRequest(format!(
                        "csv_delay_blocks {} conflicts with recovery_csv_blocks {}",
                        cmd.policy_lock.csv_delay_blocks, csv
                    )));
                }
                csv
            }
            None => cmd.policy_lock.csv_delay_blocks,
        };
        cmd.policy_lock.csv_delay_blocks = recovery_csv_blocks;

        let treasury = derive_treasury(
            agent_recovery_pubkey,
            server_recovery_pubkey,
            recovery_csv_blocks,
            self.wallet_provider.network(),
        )
        .map_err(|err| VtxorunError::InvalidRequest(format!("treasury derivation failed: {err}")))?;
        let treasury_destination = Destination(treasury.treasury_address.clone());

        let dedupe = requested_session_id.is_some() || idempotency_key.is_some();
        let target_session_id = if let Some(session_id) = requested_session_id {
            session_id
        } else if let Some(key) = idempotency_key.as_deref() {
            deterministic_session_id(key)
        } else {
            SessionId::new()
        };
        validate_session_id_for_path(&target_session_id)?;

        if dedupe {
            if let Some(existing) = self.store.get_session(&target_session_id).await? {
                if !session_matches_create_command(
                    &existing,
                    &cmd,
                    agent_recovery_pubkey,
                    server_recovery_pubkey,
                    recovery_csv_blocks,
                    &treasury.treasury_address,
                    &treasury.treasury_internal_key_hex,
                ) {
                    return Err(VtxorunError::IdempotencyConflict(target_session_id.0));
                }
                return Ok(existing);
            }
        }

        if let Some(active_policy_pubkey) = self.signer.policy_pubkey() {
            if cmd.policy_lock.policy_pubkey != active_policy_pubkey {
                return Err(VtxorunError::InvalidRequest(format!(
                    "policy_pubkey_hex {} does not match active signer policy_pubkey_hex {}",
                    cmd.policy_lock.policy_pubkey, active_policy_pubkey
                )));
            }
        }
        if let Some(active_recovery_pubkey) = self.signer.recovery_pubkey() {
            if cmd.policy_lock.recovery_pubkey != active_recovery_pubkey {
                return Err(VtxorunError::InvalidRequest(format!(
                    "recovery_pubkey_hex {} does not match active signer recovery_pubkey_hex {}",
                    cmd.policy_lock.recovery_pubkey, active_recovery_pubkey
                )));
            }
        }

        let _ = self.wallet_provider.chain_tip().await?;
        let now = self.clock.now_unix_secs();
        if cmd.expires_at <= now {
            return Err(VtxorunError::InvalidRequest(
                "expires_at must be in the future".to_string(),
            ));
        }

        let session = Session {
            session_id: target_session_id,
            status: SessionStatus::PendingFunding,
            policy_lock: cmd.policy_lock,
            agent_recovery_pubkey,
            server_recovery_pubkey,
            recovery_csv_blocks,
            treasury_address: treasury.treasury_address,
            treasury_internal_key_hex: treasury.treasury_internal_key_hex,
            treasury_destination,
            cap_sats: cmd.cap_sats,
            spent_sats: 0,
            reserved_sats: 0,
            allowlisted_destinations: cmd.allowlisted_destinations,
            expires_at: cmd.expires_at,
            created_at: now,
            updated_at: now,
        };

        self.store.create_session(session).await
    }

    async fn load_session_details_with_wallet(
        &self,
        session: Session,
        wallet: Option<&dyn SessionWallet>,
        now: i64,
    ) -> Result<SessionDetails, VtxorunError> {
        let (wallet_balance, vtxos, pending_rounds, exit_summary) = match wallet {
            Some(w) => (
                w.balance().await?,
                w.list_vtxos().await?,
                w.list_pending_rounds().await?,
                w.exit_summary().await?,
            ),
            None => (
                WalletBalance::default(),
                Vec::new(),
                Vec::new(),
                WalletExitSummary::default(),
            ),
        };

        let balance = SessionBalance::compute_with_exits(&session, wallet_balance, &exit_summary, now);
        let funding_address = self
            .store
            .get_session_wallet(&session.session_id)
            .await?
            .map(|r| r.funding_address);

        let decisions = self.store.list_session_decisions(&session.session_id).await?;
        let latest_recovery = decisions
            .iter()
            .rev()
            .find(|d| {
                d.action == PolicyAction::RecoverySweep && d.outcome == DecisionOutcome::Approved
            })
            .and_then(|d| {
                d.decision_payload_json
                    .as_deref()
                    .and_then(|json| serde_json::from_str::<RecoverySweepAuthorization>(json).ok())
            });

        // Derive exit_maturing strictly from real Bark unilateral-exit state (never from a
        // parked or failed cooperative offboard).
        let exit_maturing =
            wallet_balance.pending_exit_sats > 0 || exit_summary.active_exits > 0;
        let recovery_status = if exit_maturing {
            RecoveryStatus::Exiting
        } else if wallet_balance.pending_offboard_sats > 0 {
            RecoveryStatus::OffboardPending
        } else if latest_recovery.is_some() && wallet_balance.total_sats() == 0 {
            RecoveryStatus::Settled
        } else {
            RecoveryStatus::None
        };
        let sweep_txid = latest_recovery.map(|r| r.sweep_txid);
        let cpfp_warning = if exit_summary.exits_needing_cpfp > 0 {
            Some(format!(
                "{} unilateral exit(s) awaiting CPFP anchor fee-bump; fund the shared on-chain CPFP wallet address",
                exit_summary.exits_needing_cpfp
            ))
        } else {
            None
        };

        Ok(SessionDetails {
            session,
            balance,
            vtxos,
            pending_rounds,
            recovery_status,
            sweep_txid,
            exit_maturing,
            exits_needing_cpfp: exit_summary.exits_needing_cpfp,
            cpfp_warning,
            funding_address,
        })
    }

    pub async fn get_session(&self, session_id: &SessionId) -> Result<SessionDetails, VtxorunError> {
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let now = self.clock.now_unix_secs();

        // Keep closed & unloaded wallets unloaded on passive reads unless already open.
        if session.status == SessionStatus::Closed && !self.wallet_provider.is_wallet_open(session_id)
        {
            return self
                .load_session_details_with_wallet(session, None, now)
                .await;
        }
        let wallet = self.wallet_provider.open_wallet(session_id).await?;
        let details = self
            .load_session_details_with_wallet(session, Some(wallet.as_ref()), now)
            .await?;
        Ok(details)
    }

    /// Syncs the session's dedicated Bark wallet natively, reconciles any crash-interrupted
    /// spend, and pessimistically activates `PENDING_FUNDING -> ACTIVE` strictly when
    /// `balance.spendable_sats > 0` (never crediting pending boards/rounds or reactivating
    /// paused/closing/closed/expired sessions).
    pub async fn sync_session(&self, session_id: &SessionId) -> Result<SessionDetails, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let mut session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let now = self.clock.now_unix_secs();

        let wallet = self.wallet_provider.open_wallet(session_id).await?;
        self.reconcile_inflight_locked(session_id, wallet.as_ref(), now)
            .await?;
        wallet.sync().await?;
        let wallet_balance = wallet.balance().await?;

        // Pessimistic activation: ONLY PENDING_FUNDING + unexpired + confirmed spendable > 0.
        if session.status == SessionStatus::PendingFunding
            && !session.is_expired_at(now)
            && wallet_balance.spendable_sats > 0
        {
            session = self
                .store
                .update_session_status(
                    session_id,
                    SessionStatus::PendingFunding,
                    SessionStatus::Active,
                    now,
                )
                .await?;
        } else {
            // Reload session in case reconciliation updated spent_sats / reserved_sats.
            session = self
                .store
                .get_session(session_id)
                .await?
                .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        }

        let details = self
            .load_session_details_with_wallet(session.clone(), Some(wallet.as_ref()), now)
            .await?;
        self.maybe_unload_wallet(&session, &wallet_balance).await;
        Ok(details)
    }

    /// Consolidates fragmented or deep `exit_depth` spendable vTXOs for a session into a fresh
    /// shallow vTXO via Bark's native refresh round (never mutating `spent_sats` or `reserved_sats`).
    pub async fn consolidate_session(
        &self,
        session_id: &SessionId,
        force: bool,
        policy: ConsolidationPolicy,
    ) -> Result<ConsolidationReceipt, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;

        if matches!(
            session.status,
            SessionStatus::Closing | SessionStatus::Closed | SessionStatus::ExpiredRecovery
        ) {
            return Err(VtxorunError::InvalidRequest(format!(
                "cannot consolidate session {} in status {}",
                session_id.0,
                session.status.as_str()
            )));
        }

        if let Some(inflight) = self.store.get_inflight_operation(session_id).await? {
            return Err(VtxorunError::InflightConflict(format!(
                "cannot consolidate session {} while {} operation ({}) is in flight",
                session_id.0,
                inflight.op_kind.as_str(),
                inflight.idempotency_key
            )));
        }

        let wallet = self.wallet_provider.open_wallet(session_id).await?;
        let receipt = wallet
            .consolidate_vtxos(policy.min_vtxo_count, policy.max_exit_depth, force)
            .await?;
        Ok(receipt)
    }

    /// Executes one bounded-concurrency background maintenance pass across all non-closed sessions:
    /// - Uses non-blocking `try_lock()` per session so live spends/payments are never stalled.
    /// - Reconciles in-flight operations (pending HTLCs / interrupted spends).
    /// - Syncs each wallet natively (advancing boards, delegated rounds, offboards, and exits).
    /// - Pessimistically activates `PENDING_FUNDING -> ACTIVE` when spendable balance arrives.
    /// - Triggers threshold-based vTXO consolidation on `ACTIVE`/`PAUSED` sessions.
    /// - Settles `CLOSING -> CLOSED` and unloads wallets once drained to 0 sats.
    pub async fn run_maintenance_tick(
        self: &Arc<Self>,
        policy: ConsolidationPolicy,
        max_concurrency: usize,
    ) -> Result<MaintenanceTickReport, VtxorunError> {
        let sessions = self
            .store
            .list_sessions_by_status(&[
                SessionStatus::PendingFunding,
                SessionStatus::Active,
                SessionStatus::Paused,
                SessionStatus::Closing,
                SessionStatus::ExpiredRecovery,
            ])
            .await?;

        let mut report = MaintenanceTickReport {
            sessions_scanned: sessions.len(),
            ..MaintenanceTickReport::default()
        };
        if sessions.is_empty() {
            return Ok(report);
        }

        let semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrency.max(1)));
        let mut handles = Vec::with_capacity(sessions.len());

        for session in sessions {
            let mgr = Arc::clone(self);
            let sem = Arc::clone(&semaphore);
            let sid = session.session_id.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                Some(mgr.maintain_single_session(&sid, policy).await)
            }));
        }

        for handle in handles {
            match handle.await {
                Ok(Some(outcome)) => {
                    report.sessions_synced += usize::from(outcome.synced);
                    report.sessions_skipped_busy += usize::from(outcome.skipped_busy);
                    report.sessions_activated += usize::from(outcome.activated);
                    report.consolidations_triggered += usize::from(outcome.consolidated);
                    report.recoveries_settled += usize::from(outcome.recovery_settled);
                    report.errors += usize::from(outcome.error);
                }
                Ok(None) | Err(_) => {
                    report.errors += 1;
                }
            }
        }

        Ok(report)
    }

    async fn maintain_single_session(
        &self,
        session_id: &SessionId,
        policy: ConsolidationPolicy,
    ) -> SingleMaintenanceOutcome {
        let lock = self.session_lock(session_id);
        let Ok(_guard) = lock.try_lock() else {
            return SingleMaintenanceOutcome {
                skipped_busy: true,
                ..Default::default()
            };
        };

        let mut outcome = SingleMaintenanceOutcome::default();
        let now = self.clock.now_unix_secs();

        let Ok(Some(mut session)) = self.store.get_session(session_id).await else {
            return outcome;
        };

        let wallet = match self.wallet_provider.open_wallet(session_id).await {
            Ok(w) => w,
            Err(_) => {
                outcome.error = true;
                return outcome;
            }
        };

        if self
            .reconcile_inflight_locked(session_id, wallet.as_ref(), now)
            .await
            .is_err()
        {
            outcome.error = true;
        }

        // Bound background wallet sync so a slow ASP/Esplora call never holds the session lock
        // past the HTTP request timeout (60s).
        match tokio::time::timeout(std::time::Duration::from_secs(40), wallet.sync()).await {
            Ok(Ok(())) => {
                outcome.synced = true;
            }
            Ok(Err(_)) | Err(_) => {
                outcome.error = true;
                return outcome;
            }
        }

        let wallet_balance = match wallet.balance().await {
            Ok(b) => b,
            Err(_) => {
                outcome.error = true;
                return outcome;
            }
        };

        // Pessimistic activation for newly funded PENDING_FUNDING sessions
        if session.status == SessionStatus::PendingFunding
            && !session.is_expired_at(now)
            && wallet_balance.spendable_sats > 0
        {
            match self
                .store
                .update_session_status(
                    session_id,
                    SessionStatus::PendingFunding,
                    SessionStatus::Active,
                    now,
                )
                .await
            {
                Ok(updated) => {
                    session = updated;
                    outcome.activated = true;
                }
                Err(_) => {
                    outcome.error = true;
                }
            }
        } else if let Ok(Some(reloaded)) = self.store.get_session(session_id).await {
            session = reloaded;
        }

        let has_inflight = self
            .store
            .get_inflight_operation(session_id)
            .await
            .ok()
            .flatten()
            .is_some();

        // Automatic threshold-based consolidation on idle ACTIVE/PAUSED sessions
        if matches!(session.status, SessionStatus::Active | SessionStatus::Paused) && !has_inflight
        {
            match wallet
                .consolidate_vtxos(policy.min_vtxo_count, policy.max_exit_depth, false)
                .await
            {
                Ok(receipt) if receipt.triggered => {
                    outcome.consolidated = true;
                }
                Ok(_) => {}
                Err(_) => {
                    outcome.error = true;
                }
            }
        }

        // Settle CLOSING sessions once a parked offboard or maturing exit has fully drained to 0
        if session.status == SessionStatus::Closing && wallet_balance.total_sats() == 0 {
            let exit_summary = wallet.exit_summary().await.unwrap_or_default();
            if exit_summary.active_exits == 0 && exit_summary.claimable_exits == 0 {
                if self
                    .store
                    .commit_session_recovery(session_id, true, None, now)
                    .await
                    .is_ok()
                {
                    outcome.recovery_settled = true;
                    if let Ok(Some(reloaded)) = self.store.get_session(session_id).await {
                        session = reloaded;
                    }
                } else {
                    outcome.error = true;
                }
            }
        }

        self.maybe_unload_wallet(&session, &wallet_balance).await;
        outcome
    }

    /// Pauses an `ACTIVE` session (prevents spending while preserving top-up isolation).
    pub async fn pause_session(&self, session_id: &SessionId) -> Result<Session, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let now = self.clock.now_unix_secs();
        self.store
            .update_session_status(session_id, session.status, SessionStatus::Paused, now)
            .await
    }

    /// Resumes a `PAUSED` session back to `ACTIVE` if not expired.
    pub async fn resume_session(&self, session_id: &SessionId) -> Result<Session, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let now = self.clock.now_unix_secs();
        if session.is_expired_at(now) {
            return Err(PolicyError::SessionExpired(
                session.session_id.0.clone(),
                session.expires_at,
                now,
            )
            .into());
        }
        self.store
            .update_session_status(session_id, SessionStatus::Paused, SessionStatus::Active, now)
            .await
    }

    /// Requests session closure.
    ///
    /// `ACTIVE`/`PAUSED` transition to `CLOSING`; a second close transitions `CLOSING` to `CLOSED`.
    /// When `CLOSED` and wallet balance is zero, the per-session Bark wallet is immediately unloaded.
    pub async fn close_session(&self, session_id: &SessionId) -> Result<Session, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;

        if session.status == SessionStatus::Closed {
            if self.wallet_provider.is_wallet_open(session_id) {
                if let Ok(wallet) = self.wallet_provider.open_wallet(session_id).await {
                    if let Ok(bal) = wallet.balance().await {
                        self.maybe_unload_wallet(&session, &bal).await;
                    }
                }
            }
            return Ok(session);
        }

        let _ = self.wallet_provider.chain_tip().await?;
        let now = self.clock.now_unix_secs();
        let target = match session.status {
            SessionStatus::PendingFunding => SessionStatus::Closed,
            SessionStatus::Active | SessionStatus::Paused => SessionStatus::Closing,
            SessionStatus::Closing => SessionStatus::Closed,
            SessionStatus::ExpiredRecovery => SessionStatus::Closed,
            SessionStatus::Closed => unreachable!("closed handled above"),
        };

        let updated = self
            .store
            .update_session_status(session_id, session.status, target, now)
            .await?;

        if updated.status == SessionStatus::Closed && self.wallet_provider.is_wallet_open(session_id)
        {
            if let Ok(wallet) = self.wallet_provider.open_wallet(session_id).await {
                if let Ok(bal) = wallet.balance().await {
                    self.maybe_unload_wallet(&updated, &bal).await;
                }
            }
        }
        Ok(updated)
    }

    pub async fn authorize_spend(
        &self,
        cmd: AuthorizeSpendCommand,
    ) -> Result<SpendAuthorization, VtxorunError> {
        if cmd.idempotency_key.trim().is_empty() {
            return Err(VtxorunError::InvalidRequest(
                "idempotency_key must not be empty".to_string(),
            ));
        }
        if cmd.amount_sats == 0 {
            return Err(PolicyError::InvalidInput(
                "requested_sats must be greater than zero".to_string(),
            )
            .into());
        }

        let lock = self.session_lock(&cmd.session_id);
        let _guard = lock.lock().await;

        let existing_session = self
            .store
            .get_session(&cmd.session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(cmd.session_id.0.clone()))?;
        if !existing_session.is_destination_allowlisted(&cmd.destination) {
            return Err(PolicyError::DestinationNotAllowlisted(cmd.destination.0.clone()).into());
        }

        let now = self.clock.now_unix_secs();
        let request_hash = compute_spend_request_hash(&cmd);

        let wallet = self.wallet_provider.open_wallet(&cmd.session_id).await?;
        self.reconcile_inflight_locked(&cmd.session_id, wallet.as_ref(), now)
            .await?;
        let cursor_movement_id = wallet.last_movement_id().await?;

        let reservation = match self
            .store
            .reserve_spend_or_replay(
                &cmd.session_id,
                &cmd.idempotency_key,
                &request_hash,
                &cmd.destination,
                cmd.amount_sats,
                cursor_movement_id,
                now,
            )
            .await?
        {
            ReserveOutcome::Replayed(decision) => {
                return match decision.outcome {
                    DecisionOutcome::Approved => {
                        let json = decision.decision_payload_json.ok_or_else(|| {
                            VtxorunError::Storage(
                                "missing cached payload on approved decision".to_string(),
                            )
                        })?;
                        let mut auth: SpendAuthorization = serde_json::from_str(&json)
                            .map_err(|e| VtxorunError::Storage(e.to_string()))?;
                        auth.replayed = true;
                        if auth.spend_intent_digest_hex.is_empty() {
                            auth.spend_intent_digest_hex = request_hash;
                        }
                        Ok(auth)
                    }
                    DecisionOutcome::Rejected => Err(VtxorunError::Policy(
                        PolicyError::InvalidInput(
                            decision
                                .rejection_reason
                                .unwrap_or_else(|| "spend previously rejected".to_string()),
                        ),
                    )),
                };
            }
            ReserveOutcome::Reserved(res) => res,
            ReserveOutcome::InflightPending(op) => {
                return Err(VtxorunError::InflightConflict(format!(
                    "session {} already has an in-flight {:?} operation (key={})",
                    cmd.session_id, op.op_kind, op.idempotency_key
                )));
            }
        };

        // Pessimistic balance check directly against the session's live Bark wallet.
        let wallet_balance = match wallet.balance().await {
            Ok(bal) => bal,
            Err(backend_err) => {
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.decision_id,
                        cmd.amount_sats,
                        None,
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Backend(backend_err));
            }
        };
        if wallet_balance.spendable_sats < cmd.amount_sats {
            self.store
                .abort_spend_reservation(
                    &cmd.session_id,
                    &reservation.decision_id,
                    cmd.amount_sats,
                    None,
                    now,
                )
                .await?;
            return Err(VtxorunError::InsufficientSpendableBalance {
                available_sats: wallet_balance.spendable_sats,
                required_sats: cmd.amount_sats,
            });
        }

        let l1_fee_rate_sat_vb = match wallet.estimate_l1_fee_rate().await {
            Ok(rate) => rate,
            Err(backend_err) => {
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.decision_id,
                        cmd.amount_sats,
                        None,
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Backend(backend_err));
            }
        };

        let sign_req = SignArkoorSpendRequest {
            session: reservation.session.clone(),
            idempotency_key: cmd.idempotency_key.clone(),
            destination: cmd.destination.clone(),
            requested_sats: cmd.amount_sats,
            available_spendable_sats: wallet_balance.spendable_sats,
            exit_floor_policy: self.exit_floor_policy,
            l1_fee_rate_sat_vb,
            current_time: now,
            allow_dust_change: cmd.allow_dust_change,
        };

        let signature = match self.signer.sign_arkoor_spend(&sign_req).await {
            Ok(sig) => sig,
            Err(policy_err) => {
                let rejected_decision = PolicyDecision {
                    decision_id: reservation.decision_id.clone(),
                    session_id: cmd.session_id.clone(),
                    idempotency_key: cmd.idempotency_key,
                    action: PolicyAction::ArkoorSpend,
                    outcome: DecisionOutcome::Rejected,
                    requested_sats: cmd.amount_sats,
                    fee_sats: 0,
                    destination: Some(cmd.destination),
                    movement_id: None,
                    request_hash,
                    rejection_reason: Some(policy_err.to_string()),
                    decision_payload_json: None,
                    created_at: now,
                };
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.decision_id,
                        cmd.amount_sats,
                        Some(rejected_decision),
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Policy(policy_err));
            }
        };

        let receipt = match wallet.send_arkoor(&cmd.destination, cmd.amount_sats).await {
            Ok(r) => r,
            Err(backend_err) => {
                // Transient backend failure: release reservation without poisoning idempotency key.
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.decision_id,
                        cmd.amount_sats,
                        None,
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Backend(backend_err));
            }
        };

        let policy_cosign = PolicyCoSignArtifact {
            scheme: "schnorr-secp256k1".to_string(),
            spend_intent_digest_hex: request_hash.clone(),
            policy_digest_hex: signature.tx_digest_hex.clone(),
            agent_pubkey_hex: reservation.session.agent_pubkey_hex(),
            policy_pubkey_hex: reservation.session.policy_lock.policy_pubkey.to_string(),
            policy_signature_hex: signature.policy_signature_hex.clone(),
        };
        let remaining = signature.remaining_spendable_sats;
        let change_below_exit_floor = remaining > 0 && remaining < signature.exit_floor_sats;
        let dust_change_warning = if change_below_exit_floor && cmd.allow_dust_change {
            Some(DustChangeWarning {
                remaining_sats: remaining,
                exit_floor_sats: signature.exit_floor_sats,
            })
        } else {
            None
        };

        let auth = SpendAuthorization {
            decision_id: reservation.decision_id.clone(),
            session_id: cmd.session_id.clone(),
            idempotency_key: cmd.idempotency_key.clone(),
            movement_id: receipt.movement_id.clone(),
            arkoor_txid: receipt.arkoor_txid.clone(),
            requested_sats: cmd.amount_sats,
            change_sats: receipt.change_sats,
            input_count: receipt.input_count,
            policy_signature_hex: signature.policy_signature_hex,
            replayed: false,
            spend_intent_digest_hex: request_hash.clone(),
            policy_cosign,
            allow_dust_change: cmd.allow_dust_change,
            change_below_exit_floor,
            dust_change_warning,
            exit_floor_sats: signature.exit_floor_sats,
        };

        let payload_json =
            serde_json::to_string(&auth).map_err(|e| VtxorunError::Storage(e.to_string()))?;

        let approved_decision = PolicyDecision {
            decision_id: reservation.decision_id.clone(),
            session_id: cmd.session_id.clone(),
            idempotency_key: cmd.idempotency_key,
            action: PolicyAction::ArkoorSpend,
            outcome: DecisionOutcome::Approved,
            requested_sats: cmd.amount_sats,
            fee_sats: 0,
            destination: Some(cmd.destination),
            movement_id: Some(receipt.movement_id),
            request_hash,
            rejection_reason: None,
            decision_payload_json: Some(payload_json),
            created_at: now,
        };

        self.store
            .commit_spend_decision(
                &cmd.session_id,
                &reservation.decision_id,
                cmd.amount_sats,
                approved_decision,
                now,
            )
            .await?;

        Ok(auth)
    }

    /// Authorizes and executes a policy-enforced BOLT11 / L402 / LSAT / BOLT12 Offer /
    /// Lightning Address payment from the session's dedicated Bark wallet.
    pub async fn pay_lightning(
        &self,
        cmd: PayLightningCommand,
    ) -> Result<LightningPaymentAuthorization, VtxorunError> {
        if cmd.idempotency_key.trim().is_empty() {
            return Err(VtxorunError::InvalidRequest(
                "idempotency_key must not be empty".to_string(),
            ));
        }

        let target = self.resolve_lightning_target(
            cmd.www_authenticate.as_deref(),
            cmd.invoice.as_deref(),
            cmd.macaroon.as_deref(),
            cmd.offer.as_deref(),
            cmd.lightning_address.as_deref(),
            cmd.comment.as_deref(),
            cmd.amount_sats,
        )?;
        let amount_sats = target.amount_sats();
        let ln_destination = target.canonical_destination();
        let request_hash = bytes_to_hex(&target.intent_digest(
            &cmd.session_id,
            cmd.max_fee_sats,
            &cmd.idempotency_key,
        ));

        let lock = self.session_lock(&cmd.session_id);
        let _guard = lock.lock().await;

        let existing_session = self
            .store
            .get_session(&cmd.session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(cmd.session_id.0.clone()))?;

        let now = self.clock.now_unix_secs();
        let wallet = self.wallet_provider.open_wallet(&cmd.session_id).await?;
        self.reconcile_inflight_locked(&cmd.session_id, wallet.as_ref(), now)
            .await?;

        // 1. Check for idempotent replay of an already-finalized decision (works even after
        //    the original BOLT11/BOLT12 expires so agents can always recover their preimage).
        if let Some(decision) = self
            .store
            .get_decision_by_idempotency_key(&cmd.session_id, &cmd.idempotency_key)
            .await?
        {
            if decision.request_hash != request_hash
                || decision.action != PolicyAction::LightningPay
            {
                return Err(VtxorunError::IdempotencyConflict(cmd.idempotency_key));
            }
            return match decision.outcome {
                DecisionOutcome::Approved => {
                    let json = decision.decision_payload_json.ok_or_else(|| {
                        VtxorunError::Storage(
                            "missing cached payload on approved lightning decision".to_string(),
                        )
                    })?;
                    let mut auth: LightningPaymentAuthorization = serde_json::from_str(&json)
                        .map_err(|e| VtxorunError::Storage(e.to_string()))?;
                    auth.replayed = true;
                    if auth.payment_intent_digest_hex.is_empty() {
                        auth.payment_intent_digest_hex = request_hash;
                    }
                    Ok(auth)
                }
                DecisionOutcome::Rejected => Err(VtxorunError::Policy(PolicyError::InvalidInput(
                    decision
                        .rejection_reason
                        .unwrap_or_else(|| "lightning payment previously rejected".to_string()),
                ))),
            };
        }

        // 2. If this exact Lightning payment is already pending in-flight, poll Bark with `cmd.wait`
        //    instead of initiating a duplicate payment.
        if let Some(inflight) = self.store.get_inflight_operation(&cmd.session_id).await? {
            if inflight.op_kind == InflightOpKind::LightningPay
                && inflight.idempotency_key == cmd.idempotency_key
            {
                if inflight.request_hash != request_hash {
                    return Err(VtxorunError::IdempotencyConflict(cmd.idempotency_key));
                }
                return self
                    .poll_pending_lightning_locked(
                        &existing_session,
                        &inflight,
                        wallet.as_ref(),
                        cmd.wait,
                        now,
                    )
                    .await;
            }
            return Err(VtxorunError::InflightConflict(format!(
                "session {} already has an in-flight {:?} operation (key={})",
                cmd.session_id, inflight.op_kind, inflight.idempotency_key
            )));
        }

        // 3. Fresh Lightning payment policy checks before reserving budget.
        match &target {
            ResolvedLightningTarget::Bolt11 { parsed, .. } => {
                if parsed.expires_at_unix <= now {
                    return Err(PolicyError::InvoiceExpired {
                        payment_hash: parsed.payment_hash_hex.clone(),
                        expires_at: parsed.expires_at_unix,
                        current_time: now,
                    }
                    .into());
                }
                if !existing_session.is_lightning_payee_allowlisted(&parsed.payee_pubkey_hex) {
                    return Err(PolicyError::LightningPayeeNotAllowlisted(
                        parsed.payee_pubkey_hex.clone(),
                    )
                    .into());
                }
            }
            ResolvedLightningTarget::Bolt12Offer { parsed } => {
                if let Some(exp) = parsed.expires_at_unix {
                    if exp <= now {
                        return Err(PolicyError::InvoiceExpired {
                            payment_hash: parsed.offer_id_hex.clone(),
                            expires_at: exp,
                            current_time: now,
                        }
                        .into());
                    }
                }
                if !existing_session.is_bolt12_offer_allowlisted(
                    &parsed.offer_id_hex,
                    parsed.issuer_pubkey_hex.as_deref(),
                ) {
                    return Err(PolicyError::LightningPayeeNotAllowlisted(format!(
                        "offer:{}",
                        parsed.offer_id_hex
                    ))
                    .into());
                }
            }
            ResolvedLightningTarget::LightningAddress { parsed } => {
                if !existing_session
                    .is_lightning_address_allowlisted(&parsed.normalized, &parsed.domain)
                {
                    return Err(PolicyError::LightningPayeeNotAllowlisted(format!(
                        "addr:{}",
                        parsed.normalized
                    ))
                    .into());
                }
                // Runtime anti-SSRF DNS check before estimating fees or reserving budget.
                wallet.validate_lightning_address_host(&parsed.domain).await?;
            }
        }

        // Estimate Lightning send fee via Bark before reserving worst-case budget.
        let estimated_fee_sats = wallet.estimate_lightning_send_fee(amount_sats).await?;
        if estimated_fee_sats > cmd.max_fee_sats {
            return Err(PolicyError::FeeExceedsLimit {
                fee_sats: estimated_fee_sats,
                max_fee_sats: cmd.max_fee_sats,
            }
            .into());
        }

        let reserved_budget_sats = amount_sats.checked_add(cmd.max_fee_sats).ok_or(
            PolicyError::CapExceeded {
                spent_sats: existing_session
                    .spent_sats
                    .saturating_add(existing_session.reserved_sats),
                requested_sats: amount_sats,
                cap_sats: existing_session.cap_sats,
            },
        )?;

        let cursor_movement_id = wallet.last_movement_id().await?;
        let reservation = match self
            .store
            .reserve_lightning_pay_or_replay(
                &cmd.session_id,
                &cmd.idempotency_key,
                &request_hash,
                &ln_destination,
                reserved_budget_sats,
                amount_sats,
                target.known_payment_hash_hex(),
                target.l402_scheme(),
                target.l402_macaroon(),
                cursor_movement_id,
                now,
            )
            .await?
        {
            ReserveOutcome::Replayed(decision) => {
                let json = decision.decision_payload_json.ok_or_else(|| {
                    VtxorunError::Storage(
                        "missing cached payload on approved lightning decision".to_string(),
                    )
                })?;
                let mut auth: LightningPaymentAuthorization = serde_json::from_str(&json)
                    .map_err(|e| VtxorunError::Storage(e.to_string()))?;
                auth.replayed = true;
                return Ok(auth);
            }
            ReserveOutcome::InflightPending(inflight) => {
                return self
                    .poll_pending_lightning_locked(
                        &existing_session,
                        &inflight,
                        wallet.as_ref(),
                        cmd.wait,
                        now,
                    )
                    .await;
            }
            ReserveOutcome::Reserved(res) => res,
        };

        // 4. Pessimistic spendable balance check directly against the session's live Bark wallet.
        let required_wallet_sats = amount_sats.saturating_add(estimated_fee_sats);
        let wallet_balance = match wallet.balance().await {
            Ok(bal) => bal,
            Err(backend_err) => {
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.decision_id,
                        reserved_budget_sats,
                        None,
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Backend(backend_err));
            }
        };
        if wallet_balance.spendable_sats < required_wallet_sats {
            self.store
                .abort_spend_reservation(
                    &cmd.session_id,
                    &reservation.decision_id,
                    reserved_budget_sats,
                    None,
                    now,
                )
                .await?;
            return Err(VtxorunError::InsufficientSpendableBalance {
                available_sats: wallet_balance.spendable_sats,
                required_sats: required_wallet_sats,
            });
        }

        // 5. Policy signer verification & cosignature over the Lightning payment intent.
        let sign_req = SignLightningPaymentRequest {
            session: reservation.session.clone(),
            idempotency_key: cmd.idempotency_key.clone(),
            target: target.to_signer_target(),
            invoice_amount_sats: amount_sats,
            estimated_fee_sats,
            max_fee_sats: cmd.max_fee_sats,
            macaroon: target.l402_macaroon().map(ToString::to_string),
            available_spendable_sats: wallet_balance.spendable_sats,
            current_time: now,
        };
        let signature = match self.signer.sign_lightning_payment(&sign_req).await {
            Ok(sig) => sig,
            Err(policy_err) => {
                let rejected_decision = PolicyDecision {
                    decision_id: reservation.decision_id.clone(),
                    session_id: cmd.session_id.clone(),
                    idempotency_key: cmd.idempotency_key,
                    action: PolicyAction::LightningPay,
                    outcome: DecisionOutcome::Rejected,
                    requested_sats: amount_sats,
                    fee_sats: estimated_fee_sats,
                    destination: Some(ln_destination),
                    movement_id: None,
                    request_hash,
                    rejection_reason: Some(policy_err.to_string()),
                    decision_payload_json: None,
                    created_at: now,
                };
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.decision_id,
                        reserved_budget_sats,
                        Some(rejected_decision),
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Policy(policy_err));
            }
        };

        // 6. Execute payment through the session's Bark wallet.
        let pay_res = match &target {
            ResolvedLightningTarget::Bolt11 { parsed, .. } => {
                wallet
                    .pay_lightning_invoice(
                        &parsed.raw,
                        cmd.amount_sats,
                        cmd.wait,
                        cmd.retry_for_secs,
                    )
                    .await
            }
            ResolvedLightningTarget::Bolt12Offer { parsed } => {
                wallet
                    .pay_lightning_offer(&parsed.raw, cmd.amount_sats, cmd.wait, cmd.retry_for_secs)
                    .await
            }
            ResolvedLightningTarget::LightningAddress { parsed } => {
                wallet
                    .pay_lightning_address(
                        &parsed.normalized,
                        parsed.amount_sats,
                        parsed.comment.as_deref(),
                        cmd.wait,
                        cmd.retry_for_secs,
                    )
                    .await
            }
        };
        let receipt = match pay_res {
            Ok(r) => r,
            Err(backend_err) => {
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.decision_id,
                        reserved_budget_sats,
                        None,
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Backend(backend_err));
            }
        };

        let policy_cosign = PolicyCoSignArtifact {
            scheme: "schnorr-secp256k1".to_string(),
            spend_intent_digest_hex: request_hash.clone(),
            policy_digest_hex: signature.policy_digest_hex,
            agent_pubkey_hex: reservation.session.agent_pubkey_hex(),
            policy_pubkey_hex: reservation.session.policy_lock.policy_pubkey.to_string(),
            policy_signature_hex: signature.policy_signature_hex,
        };

        let actual_total_sats = amount_sats.saturating_add(receipt.fee_sats);

        if receipt.status == LightningPaymentStatus::Pending {
            // Persist the resolved payment_hash_hex for Offer/LightningAddress pending HTLCs
            // so subsequent same-key retries poll check_lightning_payment directly.
            if target.known_payment_hash_hex().is_none() && !receipt.payment_hash_hex.is_empty() {
                let _ = self
                    .store
                    .update_inflight_payment_hash(
                        &cmd.session_id,
                        &reservation.decision_id,
                        &receipt.payment_hash_hex,
                        now,
                    )
                    .await;
            }
            return Ok(LightningPaymentAuthorization {
                decision_id: reservation.decision_id,
                session_id: cmd.session_id,
                idempotency_key: cmd.idempotency_key,
                status: LightningPaymentStatus::Pending,
                payment_hash_hex: receipt.payment_hash_hex,
                payee_pubkey_hex: target.payee_pubkey_hex(),
                preimage_hex: None,
                invoice_amount_sats: amount_sats,
                fee_sats: receipt.fee_sats,
                total_spent_sats: actual_total_sats,
                movement_id: receipt.movement_id,
                l402_scheme: target.l402_scheme(),
                macaroon: target.l402_macaroon().map(ToString::to_string),
                authorization_header: None,
                offer_id_hex: target.offer_id_hex(),
                lightning_address: target.lightning_address(),
                replayed: false,
                payment_intent_digest_hex: request_hash,
                policy_cosign,
            });
        }

        let authorization_header = match (
            target.l402_scheme(),
            target.l402_macaroon(),
            receipt.preimage_hex.as_deref(),
        ) {
            (Some(scheme), Some(mac), Some(preimage)) => {
                Some(build_l402_authorization_header(scheme, mac, preimage))
            }
            _ => None,
        };

        let auth = LightningPaymentAuthorization {
            decision_id: reservation.decision_id.clone(),
            session_id: cmd.session_id.clone(),
            idempotency_key: cmd.idempotency_key.clone(),
            status: LightningPaymentStatus::Paid,
            payment_hash_hex: receipt.payment_hash_hex,
            payee_pubkey_hex: target.payee_pubkey_hex(),
            preimage_hex: receipt.preimage_hex,
            invoice_amount_sats: amount_sats,
            fee_sats: receipt.fee_sats,
            total_spent_sats: actual_total_sats,
            movement_id: receipt.movement_id.clone(),
            l402_scheme: target.l402_scheme(),
            macaroon: target.l402_macaroon().map(ToString::to_string),
            authorization_header,
            offer_id_hex: target.offer_id_hex(),
            lightning_address: target.lightning_address(),
            replayed: false,
            payment_intent_digest_hex: request_hash.clone(),
            policy_cosign,
        };

        let payload_json =
            serde_json::to_string(&auth).map_err(|e| VtxorunError::Storage(e.to_string()))?;
        let approved_decision = PolicyDecision {
            decision_id: reservation.decision_id.clone(),
            session_id: cmd.session_id.clone(),
            idempotency_key: cmd.idempotency_key,
            action: PolicyAction::LightningPay,
            outcome: DecisionOutcome::Approved,
            requested_sats: amount_sats,
            fee_sats: receipt.fee_sats,
            destination: Some(ln_destination),
            movement_id: receipt.movement_id,
            request_hash,
            rejection_reason: None,
            decision_payload_json: Some(payload_json),
            created_at: now,
        };

        // Commit exact (amount + actual_fee) against spent_sats and refund unused fee reserve!
        self.store
            .commit_spend_decision_with_actual(
                &cmd.session_id,
                &reservation.decision_id,
                reserved_budget_sats,
                actual_total_sats,
                approved_decision,
                now,
            )
            .await?;

        Ok(auth)
    }

    async fn poll_pending_lightning_locked(
        &self,
        session: &Session,
        inflight: &vtxorun_core::InflightOperation,
        wallet: &dyn SessionWallet,
        wait: bool,
        now: i64,
    ) -> Result<LightningPaymentAuthorization, VtxorunError> {
        let payment_hash_hex = inflight.payment_hash_hex.clone().ok_or_else(|| {
            VtxorunError::Storage("pending lightning inflight missing payment_hash_hex".to_string())
        })?;
        let payee_pubkey_hex = inflight
            .destination
            .0
            .strip_prefix("ln:node:")
            .unwrap_or("")
            .to_string();
        let offer_id_hex = inflight
            .destination
            .0
            .strip_prefix("ln:offer:")
            .map(ToString::to_string);
        let lightning_address = inflight
            .destination
            .0
            .strip_prefix("ln:addr:")
            .map(ToString::to_string);
        let l402_scheme = inflight
            .l402_scheme
            .as_deref()
            .and_then(|s| L402Scheme::from_str(s).ok());

        let Some(receipt) = wallet
            .check_lightning_payment(&payment_hash_hex, wait)
            .await?
        else {
            // HTLCs failed and were revoked: release reservation without poisoning idempotency key.
            self.store
                .abort_spend_reservation(
                    &session.session_id,
                    &inflight.decision_id,
                    inflight.amount_sats,
                    None,
                    now,
                )
                .await?;
            return Err(VtxorunError::Backend(BackendError::TxRejected(
                "lightning payment failed and HTLCs were revoked".to_string(),
            )));
        };

        let invoice_amount_sats = inflight
            .invoice_amount_sats
            .unwrap_or(receipt.invoice_amount_sats);
        let actual_total_sats = invoice_amount_sats.saturating_add(receipt.fee_sats);

        if receipt.status == LightningPaymentStatus::Pending {
            return Ok(LightningPaymentAuthorization {
                decision_id: inflight.decision_id.clone(),
                session_id: session.session_id.clone(),
                idempotency_key: inflight.idempotency_key.clone(),
                status: LightningPaymentStatus::Pending,
                payment_hash_hex,
                payee_pubkey_hex,
                preimage_hex: None,
                invoice_amount_sats,
                fee_sats: receipt.fee_sats,
                total_spent_sats: actual_total_sats,
                movement_id: receipt.movement_id,
                l402_scheme,
                macaroon: inflight.l402_macaroon.clone(),
                authorization_header: None,
                offer_id_hex,
                lightning_address,
                replayed: false,
                payment_intent_digest_hex: inflight.request_hash.clone(),
                policy_cosign: PolicyCoSignArtifact {
                    scheme: "pending-htlc".to_string(),
                    spend_intent_digest_hex: inflight.request_hash.clone(),
                    policy_digest_hex: String::new(),
                    agent_pubkey_hex: session.agent_pubkey_hex(),
                    policy_pubkey_hex: session.policy_lock.policy_pubkey.to_string(),
                    policy_signature_hex: String::new(),
                },
            });
        }

        let authorization_header = match (
            l402_scheme,
            inflight.l402_macaroon.as_deref(),
            receipt.preimage_hex.as_deref(),
        ) {
            (Some(scheme), Some(mac), Some(preimage)) => {
                Some(build_l402_authorization_header(scheme, mac, preimage))
            }
            _ => None,
        };
        let auth = LightningPaymentAuthorization {
            decision_id: inflight.decision_id.clone(),
            session_id: session.session_id.clone(),
            idempotency_key: inflight.idempotency_key.clone(),
            status: LightningPaymentStatus::Paid,
            payment_hash_hex,
            payee_pubkey_hex,
            preimage_hex: receipt.preimage_hex,
            invoice_amount_sats,
            fee_sats: receipt.fee_sats,
            total_spent_sats: actual_total_sats,
            movement_id: receipt.movement_id.clone(),
            l402_scheme,
            macaroon: inflight.l402_macaroon.clone(),
            authorization_header,
            offer_id_hex,
            lightning_address,
            replayed: false,
            payment_intent_digest_hex: inflight.request_hash.clone(),
            policy_cosign: PolicyCoSignArtifact {
                scheme: "settled-from-pending".to_string(),
                spend_intent_digest_hex: inflight.request_hash.clone(),
                policy_digest_hex: String::new(),
                agent_pubkey_hex: session.agent_pubkey_hex(),
                policy_pubkey_hex: session.policy_lock.policy_pubkey.to_string(),
                policy_signature_hex: String::new(),
            },
        };
        let payload_json =
            serde_json::to_string(&auth).map_err(|e| VtxorunError::Storage(e.to_string()))?;
        let approved_decision = PolicyDecision {
            decision_id: inflight.decision_id.clone(),
            session_id: session.session_id.clone(),
            idempotency_key: inflight.idempotency_key.clone(),
            action: PolicyAction::LightningPay,
            outcome: DecisionOutcome::Approved,
            requested_sats: invoice_amount_sats,
            fee_sats: receipt.fee_sats,
            destination: Some(inflight.destination.clone()),
            movement_id: receipt.movement_id,
            request_hash: inflight.request_hash.clone(),
            rejection_reason: None,
            decision_payload_json: Some(payload_json),
            created_at: now,
        };
        self.store
            .commit_spend_decision_with_actual(
                &session.session_id,
                &inflight.decision_id,
                inflight.amount_sats,
                actual_total_sats,
                approved_decision,
                now,
            )
            .await?;
        Ok(auth)
    }

    /// Session-level recovery drain strictly bound to the session's derived `treasury_address`.
    ///
    /// Supports `AUTO` (cooperative offboard with unilateral exit fallback),
    /// `COOPERATIVE_OFFBOARD`, and `UNILATERAL_EXIT`. Automatically unloads the session's
    /// Bark wallet once `CLOSED` with zero remaining balance.
    pub async fn recover_session(
        &self,
        cmd: RecoverSessionCommand,
    ) -> Result<RecoverySweepAuthorization, VtxorunError> {
        if cmd.idempotency_key.trim().is_empty() {
            return Err(VtxorunError::InvalidRequest(
                "idempotency_key must not be empty".to_string(),
            ));
        }

        let lock = self.session_lock(&cmd.session_id);
        let _guard = lock.lock().await;

        let session = self
            .store
            .get_session(&cmd.session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(cmd.session_id.0.clone()))?;
        let sweep_destination = Destination(session.treasury_address.clone());
        let request_hash = compute_recovery_request_hash(
            &cmd.session_id,
            &sweep_destination,
            cmd.mode,
            cmd.fee_rate_sat_vb,
            &cmd.idempotency_key,
        );

        if let Some(existing) = self
            .store
            .get_decision_by_idempotency_key(&cmd.session_id, &cmd.idempotency_key)
            .await?
        {
            if existing.request_hash != request_hash
                || existing.action != PolicyAction::RecoverySweep
            {
                return Err(VtxorunError::IdempotencyConflict(cmd.idempotency_key));
            }
            return match existing.outcome {
                DecisionOutcome::Approved => {
                    let json = existing.decision_payload_json.ok_or_else(|| {
                        VtxorunError::Storage(
                            "missing cached payload on approved recovery decision".to_string(),
                        )
                    })?;
                    let mut auth: RecoverySweepAuthorization = serde_json::from_str(&json)
                        .map_err(|e| VtxorunError::Storage(e.to_string()))?;
                    auth.replayed = true;
                    Ok(auth)
                }
                DecisionOutcome::Rejected => Err(VtxorunError::Policy(PolicyError::InvalidInput(
                    existing
                        .rejection_reason
                        .unwrap_or_else(|| "recovery previously rejected".to_string()),
                ))),
            };
        }

        if let Some(active_recovery_pubkey) = self.signer.recovery_pubkey() {
            if session.policy_lock.recovery_pubkey != active_recovery_pubkey {
                return Err(VtxorunError::InvalidRequest(format!(
                    "session recovery_pubkey_hex {} does not match active signer recovery_pubkey_hex {}",
                    session.policy_lock.recovery_pubkey, active_recovery_pubkey
                )));
            }
        }

        let now = self.clock.now_unix_secs();
        let is_recoverable_status = matches!(
            session.status,
            SessionStatus::ExpiredRecovery | SessionStatus::Closing | SessionStatus::Closed
        );
        if !session.is_expired_at(now) && !is_recoverable_status {
            return Err(VtxorunError::InvalidRequest(format!(
                "session {} is not eligible for recovery (status: {}, expires_at: {})",
                session.session_id, session.status, session.expires_at
            )));
        }

        let wallet = self.wallet_provider.open_wallet(&cmd.session_id).await?;
        self.reconcile_inflight_locked(&cmd.session_id, wallet.as_ref(), now)
            .await?;
        let _ = wallet.sync().await;
        let wallet_balance = wallet.balance().await?;
        let exit_summary = wallet.exit_summary().await?;
        if wallet_balance.total_sats() == 0 {
            return Err(VtxorunError::InvalidRequest(format!(
                "session {} wallet has zero balance to recover",
                cmd.session_id
            )));
        }

        // Prevent split-brain between a parked Bark cooperative offboard checkpoint and
        // unilateral exits on the same vTXOs.
        if cmd.mode == RecoveryMode::UnilateralExit && wallet_balance.pending_offboard_sats > 0 {
            return Err(VtxorunError::InflightConflict(format!(
                "cannot start unilateral exit for session {} while {} sats are locked in a pending Bark offboard checkpoint; sync or retry cooperative offboard",
                cmd.session_id, wallet_balance.pending_offboard_sats
            )));
        }

        let tip = wallet.chain_tip().await?;
        let sig = self
            .signer
            .sign_session_recovery(&SignSessionRecoveryRequest {
                session: session.clone(),
                sweep_destination: sweep_destination.clone(),
                mode: cmd.mode,
                fee_rate_sat_vb: cmd.fee_rate_sat_vb,
                total_balance_sats: wallet_balance.total_sats(),
                idempotency_key: cmd.idempotency_key.clone(),
                current_block_height: tip.height,
                current_time: now,
            })
            .await?;

        let decision_id = self
            .store
            .get_inflight_operation(&cmd.session_id)
            .await?
            .filter(|op| {
                op.op_kind == InflightOpKind::SessionRecovery
                    && op.idempotency_key == cmd.idempotency_key
                    && op.request_hash == request_hash
            })
            .map(|op| op.decision_id)
            .unwrap_or_else(DecisionId::new);

        self.store
            .begin_session_recovery(
                &cmd.session_id,
                &decision_id,
                &cmd.idempotency_key,
                &request_hash,
                &sweep_destination,
                now,
            )
            .await?;

        let recovery_auth = SessionRecoveryAuth {
            session_id: cmd.session_id.clone(),
            destination: sweep_destination.clone(),
            mode: cmd.mode,
            fee_rate_sat_vb: cmd.fee_rate_sat_vb,
            idempotency_key: cmd.idempotency_key.clone(),
            sweep_digest_hex: sig.sweep_digest_hex,
            recovery_signature_hex: sig.recovery_signature_hex.clone(),
            recovery_pubkey: session.policy_lock.recovery_pubkey,
        };

        let receipt_res = match cmd.mode {
            RecoveryMode::CooperativeOffboard => {
                wallet
                    .offboard_all(&session.treasury_address, &recovery_auth)
                    .await
            }
            RecoveryMode::UnilateralExit => {
                wallet
                    .progress_unilateral_exit(
                        &session.treasury_address,
                        cmd.fee_rate_sat_vb,
                        &recovery_auth,
                    )
                    .await
            }
            RecoveryMode::Auto => {
                if wallet_balance.pending_exit_sats > 0 || exit_summary.active_exits > 0 {
                    wallet
                        .progress_unilateral_exit(
                            &session.treasury_address,
                            cmd.fee_rate_sat_vb,
                            &recovery_auth,
                        )
                        .await
                } else if wallet_balance.pending_offboard_sats > 0 {
                    // Re-drive the existing parked Bark offboard checkpoint; never launch
                    // conflicting unilateral exits on locked offboard inputs.
                    wallet
                        .offboard_all(&session.treasury_address, &recovery_auth)
                        .await
                } else {
                    match wallet
                        .offboard_all(&session.treasury_address, &recovery_auth)
                        .await
                    {
                        Ok(r) => Ok(r),
                        Err(BackendError::Unavailable(offboard_err)) => {
                            // Only fall back to unilateral exit if Bark did NOT leave a pending
                            // offboard checkpoint locking the vTXOs.
                            let post_bal = wallet.balance().await.unwrap_or(wallet_balance);
                            if post_bal.pending_offboard_sats > 0 {
                                Err(BackendError::Unavailable(offboard_err))
                            } else {
                                wallet
                                    .progress_unilateral_exit(
                                        &session.treasury_address,
                                        cmd.fee_rate_sat_vb,
                                        &recovery_auth,
                                    )
                                    .await
                            }
                        }
                        Err(other) => Err(other),
                    }
                }
            }
        };

        let receipt = match receipt_res {
            Ok(r) => r,
            Err(backend_err) => {
                // Clean up the inflight recovery row when nothing is actually pending in Bark
                // so failed calls do not leave orphaned state or bogus exit_maturing=true.
                let post_bal = wallet.balance().await.unwrap_or(wallet_balance);
                let post_exits = wallet.exit_summary().await.unwrap_or_default();
                if post_bal.pending_offboard_sats == 0
                    && post_bal.pending_exit_sats == 0
                    && post_exits.active_exits == 0
                {
                    let _ = self
                        .store
                        .abort_session_recovery(&cmd.session_id, &decision_id)
                        .await;
                }
                return Err(VtxorunError::Backend(backend_err));
            }
        };

        let primary_txid = receipt
            .sweep_txids
            .first()
            .cloned()
            .unwrap_or_default();
        let settled =
            receipt.status == RecoveryStatus::Settled && receipt.remaining_balance_sats == 0;

        let auth = RecoverySweepAuthorization {
            decision_id: decision_id.clone(),
            session_id: cmd.session_id.clone(),
            mode_used: receipt.mode_used,
            sweep_txids: receipt.sweep_txids,
            sweep_txid: primary_txid,
            swept_amount_sats: receipt.swept_amount_sats,
            remaining_balance_sats: receipt.remaining_balance_sats,
            recovery_signature_hex: sig.recovery_signature_hex,
            replayed: false,
            status: receipt.status,
            exit_maturing: receipt.exit_maturing,
            exits_needing_cpfp: receipt.exits_needing_cpfp,
            cpfp_warning: receipt.cpfp_warning,
        };

        if settled {
            let decision = PolicyDecision {
                decision_id,
                session_id: cmd.session_id.clone(),
                idempotency_key: cmd.idempotency_key,
                action: PolicyAction::RecoverySweep,
                outcome: DecisionOutcome::Approved,
                requested_sats: receipt.swept_amount_sats,
                fee_sats: 0,
                destination: Some(sweep_destination),
                movement_id: receipt.movement_id,
                request_hash,
                rejection_reason: None,
                decision_payload_json: Some(
                    serde_json::to_string(&auth)
                        .map_err(|e| VtxorunError::Storage(e.to_string()))?,
                ),
                created_at: now,
            };
            self.store
                .commit_session_recovery(&cmd.session_id, true, Some(decision), now)
                .await?;
            // Session is now CLOSED with zero remaining balance: unload the Bark wallet handle.
            let _ = self.wallet_provider.close_wallet(&cmd.session_id).await;
        } else {
            self.store
                .commit_session_recovery(&cmd.session_id, false, None, now)
                .await?;
        }

        Ok(auth)
    }
}

fn session_matches_create_command(
    session: &Session,
    cmd: &CreateSessionCommand,
    agent_recovery_pubkey: PublicKey,
    server_recovery_pubkey: PublicKey,
    recovery_csv_blocks: u32,
    treasury_address: &str,
    treasury_internal_key_hex: &str,
) -> bool {
    session.policy_lock == cmd.policy_lock
        && session.agent_recovery_pubkey == agent_recovery_pubkey
        && session.server_recovery_pubkey == server_recovery_pubkey
        && session.recovery_csv_blocks == recovery_csv_blocks
        && session.treasury_address == treasury_address
        && session.treasury_internal_key_hex == treasury_internal_key_hex
        && session.cap_sats == cmd.cap_sats
        && session.allowlisted_destinations == cmd.allowlisted_destinations
        && session.expires_at == cmd.expires_at
}

fn deterministic_session_id(idempotency_key: &str) -> SessionId {
    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:session_create:v1:");
    hasher.update(idempotency_key.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = |slice: &[u8]| -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(slice.len() * 2);
        for byte in slice {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    };
    SessionId(format!(
        "{}-{}-{}-{}-{}",
        hex(&bytes[0..4]),
        hex(&bytes[4..6]),
        hex(&bytes[6..8]),
        hex(&bytes[8..10]),
        hex(&bytes[10..16])
    ))
}

fn compute_recovery_request_hash(
    session_id: &SessionId,
    destination: &Destination,
    mode: RecoveryMode,
    fee_rate_sat_vb: Option<u64>,
    idempotency_key: &str,
) -> String {
    compute_recovery_intent_digest_hex(
        session_id,
        destination,
        mode,
        fee_rate_sat_vb,
        idempotency_key,
    )
}

fn compute_spend_request_hash(cmd: &AuthorizeSpendCommand) -> String {
    compute_spend_intent_digest_hex(
        &cmd.session_id,
        &cmd.destination,
        cmd.amount_sats,
        &cmd.idempotency_key,
        cmd.allow_dust_change,
    )
}
