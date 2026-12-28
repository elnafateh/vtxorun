use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vtxorun_core::{
    compute_recovery_intent_digest_hex, compute_spend_intent_digest_hex, derive_treasury,
    validate_session_id_for_path, BackendError, DecisionId, DecisionOutcome, Destination,
    DustChangeWarning, ExitFloorPolicy, InflightOpKind, OnchainCpfpInfo, PendingRoundSummary,
    PolicyAction, PolicyDecision, PolicyError, PolicyLock, PolicySigner, RecoveryMode,
    RecoveryStatus, Session, SessionBalance, SessionId, SessionRecoveryAuth, SessionStatus,
    SessionWallet, SessionWalletProvider, SessionWalletRecord, SignArkoorSpendRequest,
    SignSessionRecoveryRequest, VtxorunError, WalletBalance, WalletExitSummary, WalletVtxoSummary,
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
pub struct RecoverSessionCommand {
    pub session_id: SessionId,
    pub mode: RecoveryMode,
    pub fee_rate_sat_vb: Option<u64>,
    pub idempotency_key: String,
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
    /// wallet's live movement history (prevents orphaned `reserved_sats` or double-spends after crash).
    async fn reconcile_inflight_locked(
        &self,
        session_id: &SessionId,
        wallet: &dyn SessionWallet,
        now: i64,
    ) -> Result<(), VtxorunError> {
        let Some(inflight) = self.store.get_inflight_operation(session_id).await? else {
            return Ok(());
        };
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
