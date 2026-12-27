use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use vtxorun_core::{
    compute_recovery_intent_digest_hex, compute_spend_intent_digest_hex, derive_treasury,
    ArkBackend, ArkOutputLock, ArkOutputSpec, ArkoorSubmission, VtxorunError, BackendError,
    DecisionId, DecisionOutcome, Destination, DiscoveredVtxo, DustChangeWarning, ExitFloorPolicy,
    PolicyAction, PolicyDecision, PolicyError, PolicyLock, PolicySigner, RefreshConflict,
    RecoverySweepSubmission, Session, SessionFunding, SessionId, SessionStatus,
    SignArkoorSpendRequest, SignRecoverySweepRequest, UnassignedFunding, VtxoId, VtxoRecord,
    VtxoStatus,
};
use bitcoin::OutPoint;
use secp256k1::PublicKey;
use vtxorun_store::{ReserveOutcome, SessionStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Expiry headroom required for a funding vTXO to be bound or spent.
/// A vTXO is eligible only when `expiry_height > chain_tip + margin`.
/// Defaults to Bark's typical refresh expiry threshold (28 blocks) plus a 4-block buffer.
pub const DEFAULT_VTXO_EXPIRY_SAFETY_MARGIN_BLOCKS: u32 = 32;

/// Source of the current unix timestamp used for expiry checks and sweep state changes.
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
    pub fee_sats: u64,
    /// Optional explicit output list (used when callers/agents supply an arkoor tx layout;
    /// `PolicySigner` always enforces that change stays under the session's 2-of-2 + CSV lock).
    pub explicit_outputs: Option<Vec<ArkOutputSpec>>,
    /// Opt-in to persist a below-exit-floor change vTXO with an explicit warning.
    pub allow_dust_change: bool,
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
    pub input_vtxo_id: VtxoId,
    pub arkoor_txid: String,
    pub requested_sats: u64,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub change_vtxo_id: Option<VtxoId>,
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
    pub vtxo_id: VtxoId,
    pub sweep_txid: String,
    pub sweep_amount_sats: u64,
    pub recovery_signature_hex: String,
    #[serde(default)]
    pub replayed: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub exit_maturing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDetails {
    pub session: Session,
    pub vtxos: Vec<VtxoRecord>,
    #[serde(default)]
    pub recovery_status: String,
    #[serde(default)]
    pub sweep_txid: Option<String>,
    #[serde(default)]
    pub exit_maturing: bool,
    #[serde(default)]
    pub funding_address: Option<String>,
    #[serde(default)]
    pub funding_address_key_index: Option<u32>,
    #[serde(default)]
    pub funding_user_pubkey_hex: Option<String>,
    #[serde(default)]
    pub late_vtxos: Vec<UnassignedFunding>,
    #[serde(default)]
    pub pending_refresh_vtxos: Vec<OutPoint>,
    #[serde(default)]
    pub refresh_conflicts: Vec<RefreshConflict>,
}

fn build_session_details(
    session: Session,
    vtxos: Vec<VtxoRecord>,
    funding: Option<SessionFunding>,
    late_vtxos: Vec<UnassignedFunding>,
    refresh_conflicts: Vec<RefreshConflict>,
) -> SessionDetails {
    let sweep_txid = vtxos
        .iter()
        .filter(|vtxo| vtxo.status == VtxoStatus::Settled)
        .filter_map(|vtxo| {
            vtxo.spent_by_txid
                .clone()
                .map(|txid| (vtxo.updated_at, txid))
        })
        .max_by_key(|(updated_at, _)| *updated_at)
        .map(|(_, txid)| txid);
    let has_sweeping = vtxos
        .iter()
        .any(|vtxo| matches!(vtxo.status, VtxoStatus::Sweeping | VtxoStatus::Recovering));
    let settled_count = vtxos
        .iter()
        .filter(|vtxo| vtxo.status == VtxoStatus::Settled)
        .count();
    let pending_count = vtxos
        .iter()
        .filter(|vtxo| !matches!(vtxo.status, VtxoStatus::Settled | VtxoStatus::SpentOffchain))
        .count();
    let recovery_status = if has_sweeping {
        "SWEEPING"
    } else if settled_count > 0 && pending_count > 0 {
        "PARTIAL"
    } else if settled_count > 0 {
        "SETTLED"
    } else {
        "NONE"
    };
    let (funding_address, funding_address_key_index, funding_user_pubkey_hex) = match funding {
        Some(f) => (
            Some(f.address),
            Some(f.key_index),
            Some(f.user_pubkey.to_string()),
        ),
        None => (None, None, None),
    };
    let pending_refresh_vtxos = refresh_conflicts
        .iter()
        .map(|conflict| conflict.outpoint)
        .collect();
    SessionDetails {
        session,
        vtxos,
        recovery_status: recovery_status.to_string(),
        sweep_txid,
        exit_maturing: has_sweeping,
        funding_address,
        funding_address_key_index,
        funding_user_pubkey_hex,
        late_vtxos,
        pending_refresh_vtxos,
        refresh_conflicts,
    }
}

/// Control-plane orchestrator coordinating [`SessionStore`], [`PolicySigner`], and [`ArkBackend`].
pub struct SessionManager {
    store: Arc<dyn SessionStore>,
    signer: Arc<dyn PolicySigner>,
    backend: Arc<dyn ArkBackend>,
    exit_floor_policy: ExitFloorPolicy,
    expiry_safety_margin_blocks: u32,
    clock: Arc<dyn Clock>,
    /// Per-session serialization locks. Entries are retained for the process lifetime;
    /// the map is bounded by the number of sessions processed by this server instance.
    session_locks: Mutex<HashMap<SessionId, Arc<tokio::sync::Mutex<()>>>>,
}

impl SessionManager {
    pub fn new(
        store: Arc<dyn SessionStore>,
        signer: Arc<dyn PolicySigner>,
        backend: Arc<dyn ArkBackend>,
    ) -> Self {
        Self {
            store,
            signer,
            backend,
            exit_floor_policy: ExitFloorPolicy::default(),
            expiry_safety_margin_blocks: DEFAULT_VTXO_EXPIRY_SAFETY_MARGIN_BLOCKS,
            clock: Arc::new(SystemClock::new()),
            session_locks: Mutex::new(HashMap::new()),
        }
    }

    pub fn new_with_clock(
        store: Arc<dyn SessionStore>,
        signer: Arc<dyn PolicySigner>,
        backend: Arc<dyn ArkBackend>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::new(store, signer, backend).with_clock(clock)
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_exit_floor_policy(mut self, policy: ExitFloorPolicy) -> Self {
        self.exit_floor_policy = policy;
        self
    }

    /// Overrides the documented expiry safety margin used at sync and spend time.
    pub fn with_expiry_safety_margin_blocks(mut self, margin: u32) -> Self {
        self.expiry_safety_margin_blocks = margin;
        self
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

    fn non_bindable_reason(status: SessionStatus) -> &'static str {
        match status {
            SessionStatus::PendingFunding => "PENDING_FUNDING",
            SessionStatus::Active => "SESSION_ACTIVE_TOPUP_UNASSIGNED",
            SessionStatus::Paused => "SESSION_PAUSED_UNASSIGNED",
            SessionStatus::Closing => "SESSION_CLOSING_UNASSIGNED",
            SessionStatus::Closed => "SESSION_CLOSED_UNASSIGNED",
            SessionStatus::ExpiredRecovery => "SESSION_EXPIRED_RECOVERY_UNASSIGNED",
        }
    }

    fn ensure_not_terminal_or_expired(
        &self,
        session: &Session,
        now: i64,
    ) -> Result<(), VtxorunError> {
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
        Ok(())
    }

    fn legacy_pending_funding_error(session: &Session) -> VtxorunError {
        VtxorunError::InvalidRequest(format!(
            "legacy session {} predates session funding bindings and cannot newly bind funds; create a new session and re-fund",
            session.session_id
        ))
    }

    async fn allocate_session_funding_locked(
        &self,
        session: &Session,
    ) -> Result<SessionFunding, VtxorunError> {
        if let Some(existing) = self.store.get_session_funding(&session.session_id).await? {
            return Ok(existing);
        }
        let now = self.clock.now_unix_secs();
        self.ensure_not_terminal_or_expired(session, now)?;
        if session.status != SessionStatus::PendingFunding {
            return Err(VtxorunError::InvalidRequest(format!(
                "cannot allocate funding address for session {} in status {}; funding addresses are only created for PENDING_FUNDING sessions",
                session.session_id, session.status
            )));
        }
        if self.store.is_legacy_session(&session.session_id).await? {
            return Err(Self::legacy_pending_funding_error(session));
        }
        let allocated = self
            .backend
            .allocate_funding_address(&session.session_id)
            .await?;
        let funding = SessionFunding {
            session_id: session.session_id.clone(),
            address: allocated.address,
            key_index: allocated.key_index,
            user_pubkey: allocated.user_pubkey,
            created_at: now,
        };
        match self.store.insert_session_funding(funding.clone()).await {
            Ok(saved) => Ok(saved),
            Err(err) => {
                if let Some(existing) =
                    self.store.get_session_funding(&session.session_id).await?
                {
                    Ok(existing)
                } else {
                    Err(err)
                }
            }
        }
    }

    async fn ensure_session_funding_locked(
        &self,
        session_id: &SessionId,
    ) -> Result<SessionFunding, VtxorunError> {
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        self.allocate_session_funding_locked(&session).await
    }

    /// Returns (creating once, idempotently) the stable funding address record for a session.
    /// Terminal and expired sessions are rejected without allocating a fresh Bark key index.
    pub async fn session_funding_address(
        &self,
        session_id: &SessionId,
    ) -> Result<SessionFunding, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let now = self.clock.now_unix_secs();
        self.ensure_not_terminal_or_expired(&session, now)?;
        if let Some(existing) = self.store.get_session_funding(session_id).await? {
            return Ok(existing);
        }
        if session.status == SessionStatus::PendingFunding
            && self.store.is_legacy_session(session_id).await?
        {
            return Err(Self::legacy_pending_funding_error(&session));
        }
        self.allocate_session_funding_locked(&session).await
    }

    pub async fn create_session(&self, cmd: CreateSessionCommand) -> Result<Session, VtxorunError> {
        self.create_session_idempotent_with_treasury(cmd, None, None, None, None, None)
            .await
    }

    /// Creates a session, optionally deduplicating retries by client session id or idempotency key.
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

    /// Creates a session with explicit recovery keys and CSV binding for treasury derivation.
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
            if session_id.0.trim().is_empty() {
                return Err(VtxorunError::InvalidRequest(
                    "session_id must not be empty".to_string(),
                ));
            }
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
            self.backend.network(),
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

        let _ = self.backend.chain_tip().await?;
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

    async fn load_session_details(
        &self,
        session_id: &SessionId,
    ) -> Result<SessionDetails, VtxorunError> {
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let vtxos = self.store.list_session_vtxos(session_id, None).await?;
        let funding = self.store.get_session_funding(session_id).await?;
        let late_vtxos = self
            .store
            .list_unassigned_funding(Some(session_id))
            .await?;
        let relevant: HashSet<OutPoint> = vtxos
            .iter()
            .map(|vtxo| vtxo.outpoint)
            .chain(late_vtxos.iter().map(|late| late.outpoint))
            .collect();
        let mut refresh_conflicts = self.backend.list_pending_refresh_inputs().await?;
        refresh_conflicts.retain(|conflict| relevant.contains(&conflict.outpoint));
        Ok(build_session_details(
            session,
            vtxos,
            funding,
            late_vtxos,
            refresh_conflicts,
        ))
    }

    async fn record_late_funding(
        &self,
        session_id: &SessionId,
        funding: &SessionFunding,
        discovered: &DiscoveredVtxo,
        reason: &str,
        now: i64,
    ) -> Result<(), VtxorunError> {
        if let Some(existing) = self
            .store
            .get_vtxo_by_outpoint(&discovered.outpoint)
            .await?
        {
            if existing.session_id == *session_id {
                // Same-session outpoints are skipped idempotently regardless of status.
                return Ok(());
            }
            return Err(VtxorunError::InvalidRequest(format!(
                "outpoint {} is already bound to session {}",
                discovered.outpoint, existing.session_id
            )));
        }
        self.store
            .record_unassigned_funding(UnassignedFunding {
                outpoint: discovered.outpoint,
                session_id: session_id.clone(),
                address: funding.address.clone(),
                user_pubkey: discovered.user_pubkey,
                amount_sats: discovered.amount_sats,
                anchor_height: discovered.anchor_height,
                expiry_height: discovered.expiry_height,
                exit_depth: discovered.exit_depth,
                reason: reason.to_string(),
                discovered_at: now,
            })
            .await
    }

    /// Registers a discovered funding vTXO for the session, enforcing the same
    /// funding-address and PENDING_FUNDING binding rules as [`Self::sync_session`].
    pub async fn fund_and_activate_session(
        &self,
        session_id: &SessionId,
        discovered: DiscoveredVtxo,
    ) -> Result<SessionDetails, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let funding = self.ensure_session_funding_locked(session_id).await?;
        let expected_lock = session.policy_lock.canonical_lock_hex();
        if discovered.policy_lock_hex != expected_lock {
            return Err(PolicyError::InvalidChangePolicyLock {
                expected: expected_lock,
                actual: discovered.policy_lock_hex,
            }
            .into());
        }
        if discovered.user_pubkey != funding.user_pubkey {
            return Err(VtxorunError::InvalidRequest(format!(
                "vtxo {} does not belong to session funding address pubkey",
                discovered.outpoint
            )));
        }
        let tip = self.backend.chain_tip().await?;
        let now = self.clock.now_unix_secs();
        let min_expiry = tip
            .height
            .saturating_add(self.expiry_safety_margin_blocks);
        let pending_refresh_outpoints: HashSet<OutPoint> = self
            .backend
            .list_pending_refresh_inputs()
            .await?
            .into_iter()
            .map(|conflict| conflict.outpoint)
            .collect();
        if session.status == SessionStatus::PendingFunding
            && pending_refresh_outpoints.contains(&discovered.outpoint)
        {
            self.record_late_funding(
                session_id,
                &funding,
                &discovered,
                "PENDING_REFRESH_ROUND",
                now,
            )
            .await?;
        } else if session.status == SessionStatus::PendingFunding {
            if discovered.expiry_height <= min_expiry {
                self.record_late_funding(
                    session_id,
                    &funding,
                    &discovered,
                    "EXPIRY_WITHIN_REFRESH_THRESHOLD",
                    now,
                )
                .await?;
            } else {
                self.store
                    .bind_pending_funding_vtxos(
                        session_id,
                        &funding.user_pubkey,
                        &expected_lock,
                        vec![discovered],
                        now,
                    )
                    .await?;
            }
        } else {
            self.record_late_funding(
                session_id,
                &funding,
                &discovered,
                Self::non_bindable_reason(session.status),
                now,
            )
            .await?;
        }
        self.load_session_details(session_id).await
    }

    pub async fn get_session(&self, session_id: &SessionId) -> Result<SessionDetails, VtxorunError> {
        self.load_session_details(session_id).await
    }

    pub fn policy_pubkey_hex(&self) -> Option<String> {
        self.signer.policy_pubkey().map(|pk| pk.to_string())
    }

    pub fn recovery_pubkey_hex(&self) -> Option<String> {
        self.signer.recovery_pubkey().map(|pk| pk.to_string())
    }

    async fn detect_bound_pending_refresh_conflicts(
        &self,
        session_id: &SessionId,
    ) -> Result<Vec<RefreshConflict>, VtxorunError> {
        let existing = self.store.list_session_vtxos(session_id, None).await?;
        let bound_available: Vec<OutPoint> = existing
            .iter()
            .filter(|vtxo| vtxo.status == VtxoStatus::Available)
            .map(|vtxo| vtxo.outpoint)
            .collect();
        let conflicts = self.backend.list_pending_refresh_inputs().await?;
        for bound in &bound_available {
            if let Some(conflict) = conflicts
                .iter()
                .find(|conflict| conflict.outpoint == *bound)
            {
                return Err(VtxorunError::PendingRefreshConflict {
                    outpoint: conflict.outpoint.to_string(),
                    round_id: conflict.round_id.clone(),
                    movement_id: conflict.movement_id.clone(),
                    state: conflict.state.clone(),
                    reason: conflict.reason.clone(),
                });
            }
        }
        Ok(conflicts)
    }

    async fn sync_wallet_and_record_late_funding(
        &self,
        session_id: &SessionId,
        funding: &SessionFunding,
        expected_lock: &str,
        reason: &str,
        now: i64,
    ) -> Result<(), VtxorunError> {
        self.backend.sync_wallet().await?;
        let discovered = self
            .backend
            .list_funding_vtxos(
                session_id,
                &funding.address,
                expected_lock,
                &funding.user_pubkey,
            )
            .await?;
        let pending_refresh: HashSet<OutPoint> = self
            .backend
            .list_pending_refresh_inputs()
            .await?
            .into_iter()
            .map(|conflict| conflict.outpoint)
            .collect();
        for discovered_vtxo in discovered {
            if discovered_vtxo.user_pubkey != funding.user_pubkey {
                continue;
            }
            let effective_reason = if pending_refresh.contains(&discovered_vtxo.outpoint) {
                "PENDING_REFRESH_ROUND"
            } else {
                reason
            };
            self.record_late_funding(
                session_id,
                funding,
                &discovered_vtxo,
                effective_reason,
                now,
            )
            .await?;
        }
        Ok(())
    }

    /// Syncs the backend wallet, binds eligible funding vTXOs only while the session is
    /// `PENDING_FUNDING`, and records late/unassigned funding for every other lifecycle state.
    ///
    /// Funding vTXOs must match the persisted session funding address user pubkey and satisfy
    /// `expiry_height > chain_tip + expiry_safety_margin_blocks`. Closing/terminal sessions still
    /// persist newly observed matching vTXOs as late funding before returning an error, and never
    /// bind them. Sessions past `expires_at` are rejected with `SessionExpired`.
    pub async fn sync_session(&self, session_id: &SessionId) -> Result<SessionDetails, VtxorunError> {
        let lock = self.session_lock(session_id);
        let _guard = lock.lock().await;
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let terminal = matches!(
            session.status,
            SessionStatus::Closing | SessionStatus::Closed | SessionStatus::ExpiredRecovery
        );
        let now = self.clock.now_unix_secs();
        let expired_now = session.is_expired_at(now);
        let existing_funding = self.store.get_session_funding(session_id).await?;

        if session.status == SessionStatus::PendingFunding
            && existing_funding.is_none()
            && self.store.is_legacy_session(session_id).await?
        {
            return Err(Self::legacy_pending_funding_error(&session));
        }

        // Terminal and time-expired sessions must never allocate a new funding key index or
        // activate/bind funds. If a funding row already exists, still discover matching vTXOs
        // and record them as late/unassigned before returning the lifecycle error.
        if terminal || expired_now {
            if let Some(funding) = existing_funding {
                let expected_lock = session.policy_lock.canonical_lock_hex();
                let reason = if terminal {
                    Self::non_bindable_reason(session.status)
                } else {
                    "SESSION_EXPIRED_UNASSIGNED"
                };
                self.sync_wallet_and_record_late_funding(
                    session_id,
                    &funding,
                    &expected_lock,
                    reason,
                    now,
                )
                .await?;
                let _ = self
                    .detect_bound_pending_refresh_conflicts(session_id)
                    .await?;
            }
            if terminal {
                return Err(VtxorunError::InvalidRequest(format!(
                    "cannot sync session {} in status {}",
                    session.session_id, session.status
                )));
            }
            return Err(PolicyError::SessionExpired(
                session.session_id.0.clone(),
                session.expires_at,
                now,
            )
            .into());
        }

        let tip = self.backend.chain_tip().await?;
        let min_expiry = tip
            .height
            .saturating_add(self.expiry_safety_margin_blocks);
        let expected_lock = session.policy_lock.canonical_lock_hex();
        let funding = match existing_funding {
            Some(funding) => funding,
            None => {
                if session.status != SessionStatus::PendingFunding {
                    return Err(VtxorunError::InvalidRequest(format!(
                        "session {} has no funding-address binding; create a new session",
                        session.session_id
                    )));
                }
                if self.store.is_legacy_session(session_id).await? {
                    return Err(Self::legacy_pending_funding_error(&session));
                }
                self.allocate_session_funding_locked(&session).await?
            }
        };

        let existing = self.store.list_session_vtxos(session_id, None).await?;
        let bound_available: Vec<OutPoint> = existing
            .iter()
            .filter(|vtxo| vtxo.status == VtxoStatus::Available)
            .map(|vtxo| vtxo.outpoint)
            .collect();

        self.backend.sync_wallet().await?;
        let pending_refresh_conflicts = self
            .detect_bound_pending_refresh_conflicts(session_id)
            .await?;

        // Detect refresh/outpoint replacement for already-bound vTXOs. Bark's AutoRefreshStrategy
        // is pinned to Disabled, but scheduled delegated refreshes may still exist on older data.
        if let Some(wallet_outpoints) = self.backend.list_wallet_outpoints().await? {
            let wallet_set: HashSet<OutPoint> = wallet_outpoints.into_iter().collect();
            for bound in &bound_available {
                if !wallet_set.contains(bound) {
                    return Err(VtxorunError::Backend(BackendError::TxRejected(format!(
                        "session-bound vtxo {bound} disappeared or was replaced by backend refresh"
                    ))));
                }
            }
        }

        let discovered = self
            .backend
            .list_funding_vtxos(
                session_id,
                &funding.address,
                &expected_lock,
                &funding.user_pubkey,
            )
            .await?;

        let mut bind_candidates = Vec::new();
        let mut late_candidates: Vec<(DiscoveredVtxo, &'static str)> = Vec::new();
        for discovered_vtxo in discovered {
            if discovered_vtxo.user_pubkey != funding.user_pubkey {
                continue;
            }
            if let Some(existing_vtxo) = self
                .store
                .get_vtxo_by_outpoint(&discovered_vtxo.outpoint)
                .await?
            {
                if existing_vtxo.session_id == *session_id {
                    // Same-session in-flight or terminal outpoints are skipped idempotently.
                    continue;
                }
                return Err(VtxorunError::InvalidRequest(format!(
                    "outpoint {} is already bound to session {}",
                    discovered_vtxo.outpoint, existing_vtxo.session_id
                )));
            }

            if pending_refresh_conflicts
                .iter()
                .any(|conflict| conflict.outpoint == discovered_vtxo.outpoint)
            {
                late_candidates.push((discovered_vtxo, "PENDING_REFRESH_ROUND"));
                continue;
            }

            if session.status == SessionStatus::PendingFunding {
                if discovered_vtxo.policy_lock_hex != expected_lock {
                    return Err(PolicyError::InvalidChangePolicyLock {
                        expected: expected_lock,
                        actual: discovered_vtxo.policy_lock_hex,
                    }
                    .into());
                }
                if discovered_vtxo.expiry_height <= min_expiry {
                    late_candidates.push((discovered_vtxo, "EXPIRY_WITHIN_REFRESH_THRESHOLD"));
                    continue;
                }
                bind_candidates.push(discovered_vtxo);
            } else {
                late_candidates.push((
                    discovered_vtxo,
                    Self::non_bindable_reason(session.status),
                ));
            }
        }

        if session.status == SessionStatus::PendingFunding && !bind_candidates.is_empty() {
            self.store
                .bind_pending_funding_vtxos(
                    session_id,
                    &funding.user_pubkey,
                    &expected_lock,
                    bind_candidates,
                    now,
                )
                .await?;
        }

        for (discovered_vtxo, reason) in late_candidates {
            self.record_late_funding(
                session_id,
                &funding,
                &discovered_vtxo,
                reason,
                now,
            )
            .await?;
        }

        self.load_session_details(session_id).await
    }

    /// Requests session closure.
    ///
    /// Active and paused sessions transition to `CLOSING`; a second close call moves
    /// `CLOSING` to `CLOSED`. Calling close on an already `CLOSED` session is idempotent and
    /// returns the unchanged session.
    pub async fn close_session(&self, session_id: &SessionId) -> Result<Session, VtxorunError> {
        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;

        if session.status == SessionStatus::Closed {
            return Ok(session);
        }
        let _ = self.backend.chain_tip().await?;
        let now = self.clock.now_unix_secs();
        let target = match session.status {
            SessionStatus::PendingFunding => SessionStatus::Closed,
            SessionStatus::Active | SessionStatus::Paused => SessionStatus::Closing,
            SessionStatus::Closing => SessionStatus::Closed,
            SessionStatus::ExpiredRecovery => SessionStatus::Closed,
            SessionStatus::Closed => unreachable!("closed handled above"),
        };

        self.store
            .update_session_status(session_id, session.status, target, now)
            .await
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
        if cmd.fee_sats != 0 {
            return Err(VtxorunError::InvalidRequest(
                "non-zero fee_sats is not supported".to_string(),
            ));
        }

        let existing_session = self
            .store
            .get_session(&cmd.session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(cmd.session_id.0.clone()))?;
        if !existing_session.is_destination_allowlisted(&cmd.destination) {
            return Err(PolicyError::DestinationNotAllowlisted(cmd.destination.0.clone()).into());
        }

        let request_hash = compute_spend_request_hash(&cmd);
        let tip = self.backend.chain_tip().await?;
        let now = self.clock.now_unix_secs();
        let l1_fee_rate_sat_vb = self.backend.estimate_l1_fee_rate().await?;
        let min_expiry = tip
            .height
            .saturating_add(self.expiry_safety_margin_blocks);
        let pending_refresh_conflicts = self.backend.list_pending_refresh_inputs().await?;

        let reservation = match self
            .store
            .reserve_spend_or_replay(
                &cmd.session_id,
                &cmd.idempotency_key,
                &request_hash,
                cmd.amount_sats,
                cmd.fee_sats,
                min_expiry,
                pending_refresh_conflicts,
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
                            auth.spend_intent_digest_hex = request_hash.clone();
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

        let policy_lock_hex = reservation.session.policy_lock.canonical_lock_hex();
        let required_sats = cmd.amount_sats.saturating_add(cmd.fee_sats);
        let expected_change_sats = reservation.vtxo.amount_sats.saturating_sub(required_sats);

        let outputs = match cmd.explicit_outputs {
            Some(custom) => custom,
            None => {
                let mut outs = vec![ArkOutputSpec {
                    amount_sats: cmd.amount_sats,
                    lock: ArkOutputLock::ExternalDestination {
                        destination: cmd.destination.clone(),
                    },
                }];
                if expected_change_sats > 0 {
                    outs.push(ArkOutputSpec {
                        amount_sats: expected_change_sats,
                        lock: ArkOutputLock::SessionPolicy {
                            policy_lock_hex: policy_lock_hex.clone(),
                        },
                    });
                }
                outs
            }
        };

        let sign_req = SignArkoorSpendRequest {
            session: reservation.session.clone(),
            vtxo: reservation.vtxo.clone(),
            idempotency_key: cmd.idempotency_key.clone(),
            destination: cmd.destination.clone(),
            requested_sats: cmd.amount_sats,
            fee_sats: cmd.fee_sats,
            outputs,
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
                    fee_sats: cmd.fee_sats,
                    destination: Some(cmd.destination),
                    vtxo_id: Some(reservation.vtxo.vtxo_id.clone()),
                    request_hash,
                    rejection_reason: Some(policy_err.to_string()),
                    decision_payload_json: None,
                    created_at: now,
                };
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.vtxo.vtxo_id,
                        &reservation.decision_id,
                        cmd.amount_sats,
                        Some(rejected_decision),
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Policy(policy_err));
            }
        };

        let receipt = match self
            .backend
            .submit_arkoor_tx(ArkoorSubmission {
                session_id: cmd.session_id.clone(),
                input_outpoint: reservation.vtxo.outpoint,
                destination: cmd.destination.clone(),
                requested_sats: cmd.amount_sats,
                fee_sats: cmd.fee_sats,
                change_sats: signature.change_output_sats,
                policy_lock_hex: policy_lock_hex.clone(),
                tx_digest_hex: signature.tx_digest_hex.clone(),
                policy_signature_hex: signature.policy_signature_hex.clone(),
            })
            .await
        {
            Ok(r) => r,
            Err(backend_err) => {
                // Release reservation without caching a permanent policy rejection so transient
                // backend errors do not corrupt spent_sats or lock the vTXO.
                self.store
                    .abort_spend_reservation(
                        &cmd.session_id,
                        &reservation.vtxo.vtxo_id,
                        &reservation.decision_id,
                        cmd.amount_sats,
                        None,
                        now,
                    )
                    .await?;
                return Err(VtxorunError::Backend(backend_err));
            }
        };

        let change_vtxo = receipt.change_vtxo.map(|dv| VtxoRecord {
            vtxo_id: VtxoId::new(),
            session_id: cmd.session_id.clone(),
            outpoint: dv.outpoint,
            amount_sats: dv.amount_sats,
            status: VtxoStatus::Available,
            policy_lock_hex: dv.policy_lock_hex,
            anchor_height: dv.anchor_height,
            expiry_height: dv.expiry_height,
            exit_depth: dv.exit_depth,
            reserved_by_decision_id: None,
            spent_by_txid: None,
            created_at: now,
            updated_at: now,
        });

        let policy_cosign = PolicyCoSignArtifact {
            scheme: "schnorr-secp256k1".to_string(),
            spend_intent_digest_hex: request_hash.clone(),
            policy_digest_hex: signature.tx_digest_hex.clone(),
            agent_pubkey_hex: reservation.session.agent_pubkey_hex(),
            policy_pubkey_hex: reservation
                .session
                .policy_lock
                .policy_pubkey
                .to_string(),
            policy_signature_hex: signature.policy_signature_hex.clone(),
        };
        let change_below_exit_floor = signature.change_output_sats > 0
            && signature.change_output_sats < signature.exit_floor_sats;
        let dust_change_warning = if change_below_exit_floor && cmd.allow_dust_change {
            Some(DustChangeWarning {
                change_sats: signature.change_output_sats,
                exit_floor_sats: signature.exit_floor_sats,
            })
        } else {
            None
        };
        let auth = SpendAuthorization {
            decision_id: reservation.decision_id.clone(),
            session_id: cmd.session_id.clone(),
            idempotency_key: cmd.idempotency_key.clone(),
            input_vtxo_id: reservation.vtxo.vtxo_id.clone(),
            arkoor_txid: receipt.arkoor_txid.clone(),
            requested_sats: cmd.amount_sats,
            fee_sats: cmd.fee_sats,
            change_sats: signature.change_output_sats,
            change_vtxo_id: change_vtxo.as_ref().map(|v| v.vtxo_id.clone()),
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
            decision_id: reservation.decision_id,
            session_id: cmd.session_id.clone(),
            idempotency_key: cmd.idempotency_key,
            action: PolicyAction::ArkoorSpend,
            outcome: DecisionOutcome::Approved,
            requested_sats: cmd.amount_sats,
            fee_sats: cmd.fee_sats,
            destination: Some(cmd.destination),
            vtxo_id: Some(reservation.vtxo.vtxo_id.clone()),
            request_hash,
            rejection_reason: None,
            decision_payload_json: Some(payload_json),
            created_at: now,
        };

        self.store
            .commit_spend_decision(
                &cmd.session_id,
                &reservation.vtxo.vtxo_id,
                cmd.amount_sats,
                &receipt.arkoor_txid,
                change_vtxo,
                approved_decision,
                now,
            )
            .await?;

        Ok(auth)
    }

    pub async fn recover_expired_vtxo(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        _sweep_destination: Destination,
        sweep_fee_sats: u64,
        idempotency_key: String,
    ) -> Result<RecoverySweepAuthorization, VtxorunError> {
        self.recover_expired_vtxo_bound(session_id, vtxo_id, sweep_fee_sats, idempotency_key)
            .await
    }

    /// Recovery sweep bound strictly to the session's derived treasury address.
    pub async fn recover_expired_vtxo_bound(
        &self,
        session_id: &SessionId,
        vtxo_id: &VtxoId,
        sweep_fee_sats: u64,
        idempotency_key: String,
    ) -> Result<RecoverySweepAuthorization, VtxorunError> {
        if idempotency_key.trim().is_empty() {
            return Err(VtxorunError::InvalidRequest(
                "idempotency_key must not be empty".to_string(),
            ));
        }

        let session = self
            .store
            .get_session(session_id)
            .await?
            .ok_or_else(|| VtxorunError::SessionNotFound(session_id.0.clone()))?;
        let sweep_destination = Destination(session.treasury_address.clone());
        let request_hash = compute_recovery_request_hash(
            session_id,
            vtxo_id,
            &sweep_destination,
            sweep_fee_sats,
            &idempotency_key,
        );
        if let Some(existing) = self
            .store
            .get_decision_by_idempotency_key(session_id, &idempotency_key)
            .await?
        {
            if existing.request_hash != request_hash
                || existing.action != PolicyAction::RecoverySweep
            {
                return Err(VtxorunError::IdempotencyConflict(idempotency_key));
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
                    if auth.status.is_empty() {
                        auth.status = "SETTLED".to_string();
                    }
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

        let vtxos = self.store.list_session_vtxos(session_id, None).await?;
        let vtxo = vtxos
            .into_iter()
            .find(|v| &v.vtxo_id == vtxo_id)
            .ok_or_else(|| VtxorunError::InvalidRequest(format!("vtxo {vtxo_id} not found")))?;
        if matches!(vtxo.status, VtxoStatus::Settled | VtxoStatus::SpentOffchain) {
            return Err(VtxorunError::InvalidRequest(format!(
                "vtxo {} is not eligible for recovery (status: {})",
                vtxo_id, vtxo.status
            )));
        }

        let tip = self.backend.chain_tip().await?;
        let now = self.clock.now_unix_secs();
        let is_recoverable_status = matches!(
            session.status,
            SessionStatus::ExpiredRecovery | SessionStatus::Closing
        );
        if !session.is_expired_at(now) && !is_recoverable_status {
            return Err(VtxorunError::InvalidRequest(format!(
                "session {} is not eligible for recovery (status: {}, expires_at: {})",
                session.session_id, session.status, session.expires_at
            )));
        }

        let sign_req = SignRecoverySweepRequest {
            session: session.clone(),
            vtxo: vtxo.clone(),
            sweep_destination: sweep_destination.clone(),
            sweep_fee_sats,
            current_block_height: tip.height,
            current_time: now,
        };

        let sig = self.signer.sign_recovery_sweep(&sign_req).await?;
        self.store
            .begin_recovery_sweep(
                session_id,
                vtxo_id,
                &idempotency_key,
                &request_hash,
                now,
            )
            .await?;
        let receipt = self
            .backend
            .broadcast_recovery_sweep(RecoverySweepSubmission {
                session_id: session_id.clone(),
                input_outpoint: vtxo.outpoint,
                destination: sweep_destination.clone(),
                sweep_amount_sats: sig.sweep_amount_sats,
                fee_sats: sweep_fee_sats,
                sweep_digest_hex: sig.sweep_digest_hex,
                recovery_signature_hex: sig.recovery_signature_hex.clone(),
                recovery_pubkey: session.policy_lock.recovery_pubkey,
            })
            .await?;

        let decision_id = DecisionId::new();
        let auth = RecoverySweepAuthorization {
            decision_id: decision_id.clone(),
            session_id: session_id.clone(),
            vtxo_id: vtxo_id.clone(),
            sweep_txid: receipt.sweep_txid.clone(),
            sweep_amount_sats: sig.sweep_amount_sats,
            recovery_signature_hex: sig.recovery_signature_hex,
            replayed: false,
            status: "SETTLED".to_string(),
            exit_maturing: false,
        };

        let decision = PolicyDecision {
            decision_id,
            session_id: session_id.clone(),
            idempotency_key,
            action: PolicyAction::RecoverySweep,
            outcome: DecisionOutcome::Approved,
            requested_sats: sig.sweep_amount_sats,
            fee_sats: sweep_fee_sats,
            destination: Some(sweep_destination),
            vtxo_id: Some(vtxo_id.clone()),
            request_hash,
            rejection_reason: None,
            decision_payload_json: Some(
                serde_json::to_string(&auth).map_err(|e| VtxorunError::Storage(e.to_string()))?,
            ),
            created_at: now,
        };

        self.store
            .commit_recovery_sweep(session_id, vtxo_id, &receipt.sweep_txid, decision, now)
            .await?;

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
    vtxo_id: &VtxoId,
    destination: &Destination,
    fee_sats: u64,
    idempotency_key: &str,
) -> String {
    compute_recovery_intent_digest_hex(
        session_id,
        vtxo_id,
        destination,
        fee_sats,
        idempotency_key,
    )
}

fn compute_spend_request_hash(cmd: &AuthorizeSpendCommand) -> String {
    compute_spend_intent_digest_hex(
        &cmd.session_id,
        &cmd.destination,
        cmd.amount_sats,
        cmd.fee_sats,
        &cmd.idempotency_key,
        cmd.explicit_outputs.as_deref(),
        cmd.allow_dust_change,
    )
}
