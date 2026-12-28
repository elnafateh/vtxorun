use std::fmt;
use std::str::FromStr;

use bitcoin::OutPoint;
use secp256k1::PublicKey;
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::StateTransitionError;

/// Unique identifier for an agent payment session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub String);

impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Unique identifier for a vTXO (used by round-tree / forfeit policy signing primitives).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VtxoId(pub String);

impl VtxoId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }
}

impl Default for VtxoId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for VtxoId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Unique identifier for an audited policy decision.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DecisionId(pub String);

impl DecisionId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }
}

impl Default for DecisionId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for DecisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Unique identifier for an Ark round.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RoundId(pub String);

impl fmt::Display for RoundId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Destination identifier (e.g., Ark address, Bitcoin address, or payee identifier).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Destination(pub String);

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical `2-of-2 (Agent_PubKey + Policy_PubKey) + CSV recovery` locking policy commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyLock {
    pub agent_pubkey: PublicKey,
    pub policy_pubkey: PublicKey,
    pub recovery_pubkey: PublicKey,
    pub csv_delay_blocks: u32,
}

impl PolicyLock {
    /// Deterministic commitment digest representing the `2-of-2 + CSV recovery` script policy.
    pub fn canonical_lock_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"vtxorun:policy_lock:v1");
        hasher.update(self.agent_pubkey.serialize());
        hasher.update(self.policy_pubkey.serialize());
        hasher.update(self.recovery_pubkey.serialize());
        hasher.update(self.csv_delay_blocks.to_be_bytes());
        let digest = hasher.finalize();
        bytes_to_hex(&digest)
    }
}

/// Session lifecycle states:
/// `PENDING_FUNDING -> ACTIVE -> PAUSED/CLOSING -> CLOSED/EXPIRED_RECOVERY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionStatus {
    PendingFunding,
    Active,
    Paused,
    Closing,
    Closed,
    ExpiredRecovery,
}

impl SessionStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingFunding => "PENDING_FUNDING",
            Self::Active => "ACTIVE",
            Self::Paused => "PAUSED",
            Self::Closing => "CLOSING",
            Self::Closed => "CLOSED",
            Self::ExpiredRecovery => "EXPIRED_RECOVERY",
        }
    }

    pub fn can_transition_to(&self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::PendingFunding, Self::Active)
                | (Self::PendingFunding, Self::Closing)
                | (Self::PendingFunding, Self::ExpiredRecovery)
                | (Self::PendingFunding, Self::Closed)
                | (Self::Active, Self::Paused)
                | (Self::Active, Self::Closing)
                | (Self::Active, Self::ExpiredRecovery)
                | (Self::Paused, Self::Active)
                | (Self::Paused, Self::Closing)
                | (Self::Paused, Self::ExpiredRecovery)
                | (Self::Closing, Self::Closed)
                | (Self::Closing, Self::ExpiredRecovery)
                | (Self::ExpiredRecovery, Self::Closed)
        )
    }

    pub fn transition_to(&self, next: Self) -> Result<Self, StateTransitionError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(StateTransitionError::InvalidSessionTransition {
                from: self.as_str().to_string(),
                to: next.as_str().to_string(),
            })
        }
    }
}

impl fmt::Display for SessionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionStatus {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PENDING_FUNDING" => Ok(Self::PendingFunding),
            "ACTIVE" => Ok(Self::Active),
            "PAUSED" => Ok(Self::Paused),
            "CLOSING" => Ok(Self::Closing),
            "CLOSED" => Ok(Self::Closed),
            "EXPIRED_RECOVERY" => Ok(Self::ExpiredRecovery),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// Agent payment session with cumulative spending bounds, TTL, allowlist, and policy keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub session_id: SessionId,
    pub status: SessionStatus,
    pub policy_lock: PolicyLock,
    pub agent_recovery_pubkey: PublicKey,
    pub server_recovery_pubkey: PublicKey,
    pub recovery_csv_blocks: u32,
    pub treasury_address: String,
    pub treasury_internal_key_hex: String,
    pub treasury_destination: Destination,
    pub cap_sats: u64,
    pub spent_sats: u64,
    pub reserved_sats: u64,
    pub allowlisted_destinations: Vec<Destination>,
    pub expires_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Serialize for Session {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut state = serializer.serialize_struct("Session", 17)?;
        state.serialize_field("session_id", &self.session_id)?;
        state.serialize_field("status", &self.status)?;
        state.serialize_field("policy_lock", &self.policy_lock)?;
        state.serialize_field("agent_pubkey_hex", &self.agent_pubkey_hex())?;
        state.serialize_field(
            "agent_recovery_pubkey_hex",
            &self.agent_recovery_pubkey.to_string(),
        )?;
        state.serialize_field(
            "server_recovery_pubkey_hex",
            &self.server_recovery_pubkey.to_string(),
        )?;
        state.serialize_field("recovery_csv_blocks", &self.recovery_csv_blocks)?;
        state.serialize_field("treasury_address", &self.treasury_address)?;
        state.serialize_field("treasury_internal_key_hex", &self.treasury_internal_key_hex)?;
        state.serialize_field("treasury_destination", &self.treasury_destination)?;
        state.serialize_field("cap_sats", &self.cap_sats)?;
        state.serialize_field("spent_sats", &self.spent_sats)?;
        state.serialize_field("reserved_sats", &self.reserved_sats)?;
        state.serialize_field("allowlisted_destinations", &self.allowlisted_destinations)?;
        state.serialize_field("expires_at", &self.expires_at)?;
        state.serialize_field("created_at", &self.created_at)?;
        state.serialize_field("updated_at", &self.updated_at)?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for Session {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct SessionWire {
            session_id: SessionId,
            status: SessionStatus,
            policy_lock: PolicyLock,
            treasury_destination: Destination,
            cap_sats: u64,
            spent_sats: u64,
            reserved_sats: u64,
            allowlisted_destinations: Vec<Destination>,
            expires_at: i64,
            created_at: i64,
            updated_at: i64,
            #[serde(default)]
            agent_recovery_pubkey_hex: Option<String>,
            #[serde(default)]
            server_recovery_pubkey_hex: Option<String>,
            #[serde(default)]
            recovery_csv_blocks: Option<u32>,
            #[serde(default)]
            treasury_address: Option<String>,
            #[serde(default)]
            treasury_internal_key_hex: Option<String>,
        }

        let wire = SessionWire::deserialize(deserializer)?;
        let agent_recovery_pubkey = match wire.agent_recovery_pubkey_hex {
            Some(value) => PublicKey::from_str(&value).map_err(serde::de::Error::custom)?,
            None => wire.policy_lock.recovery_pubkey,
        };
        let server_recovery_pubkey = match wire.server_recovery_pubkey_hex {
            Some(value) => PublicKey::from_str(&value).map_err(serde::de::Error::custom)?,
            None => wire.policy_lock.recovery_pubkey,
        };
        let recovery_csv_blocks = wire
            .recovery_csv_blocks
            .unwrap_or(wire.policy_lock.csv_delay_blocks);
        let treasury_address = wire
            .treasury_address
            .unwrap_or_else(|| wire.treasury_destination.0.clone());
        if treasury_address.trim().is_empty()
            || bitcoin::Address::from_str(&treasury_address).is_err()
        {
            return Err(serde::de::Error::custom(
                "invalid session: treasury_address is not a valid Bitcoin address",
            ));
        }
        Ok(Session {
            session_id: wire.session_id,
            status: wire.status,
            policy_lock: wire.policy_lock,
            agent_recovery_pubkey,
            server_recovery_pubkey,
            recovery_csv_blocks,
            treasury_address,
            treasury_internal_key_hex: wire.treasury_internal_key_hex.unwrap_or_default(),
            treasury_destination: wire.treasury_destination,
            cap_sats: wire.cap_sats,
            spent_sats: wire.spent_sats,
            reserved_sats: wire.reserved_sats,
            allowlisted_destinations: wire.allowlisted_destinations,
            expires_at: wire.expires_at,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        })
    }
}

impl Session {
    pub fn agent_pubkey_hex(&self) -> String {
        self.policy_lock.agent_pubkey.to_string()
    }

    pub fn agent_recovery_pubkey_hex(&self) -> String {
        self.agent_recovery_pubkey.to_string()
    }

    pub fn server_recovery_pubkey_hex(&self) -> String {
        self.server_recovery_pubkey.to_string()
    }

    pub fn remaining_cap_sats(&self) -> u64 {
        self.cap_sats
            .saturating_sub(self.spent_sats.saturating_add(self.reserved_sats))
    }

    pub fn is_expired_at(&self, unix_time: i64) -> bool {
        unix_time >= self.expires_at
    }

    pub fn is_destination_allowlisted(&self, dest: &Destination) -> bool {
        let lower = dest.0.trim().to_ascii_lowercase();
        if lower.starts_with("ln:") {
            return false;
        }
        self.allowlisted_destinations.iter().any(|d| {
            let entry = d.0.trim();
            !entry.to_ascii_lowercase().starts_with("ln:") && d == dest
        })
    }

    /// Checks whether a cryptographically verified BOLT11 payee node pubkey is permitted by
    /// the session's allowlist (`ln:node:<66-char-compressed-pubkey-hex>` or `ln:any`).
    pub fn is_lightning_payee_allowlisted(&self, payee_pubkey_hex: &str) -> bool {
        let target = payee_pubkey_hex.trim().to_ascii_lowercase();
        if target.len() != 66 {
            return false;
        }
        self.allowlisted_destinations.iter().any(|d| {
            let entry = d.0.trim().to_ascii_lowercase();
            if entry == "ln:any" {
                return true;
            }
            if let Some(node) = entry.strip_prefix("ln:node:") {
                return node.trim() == target;
            }
            false
        })
    }

    /// Checks whether a BOLT12 Offer is permitted by the session's allowlist:
    /// `ln:offer:<64-char-offer-id-hex>`, `ln:node:<issuer-pubkey-hex>`, or `ln:any`.
    pub fn is_bolt12_offer_allowlisted(
        &self,
        offer_id_hex: &str,
        issuer_pubkey_hex: Option<&str>,
    ) -> bool {
        let target_id = offer_id_hex.trim().to_ascii_lowercase();
        let target_node = issuer_pubkey_hex.map(|s| s.trim().to_ascii_lowercase());
        self.allowlisted_destinations.iter().any(|d| {
            let entry = d.0.trim().to_ascii_lowercase();
            if entry == "ln:any" {
                return true;
            }
            if let Some(offer_id) = entry.strip_prefix("ln:offer:") {
                if offer_id.trim() == target_id && target_id.len() == 64 {
                    return true;
                }
            }
            if let (Some(node), Some(ref expected)) = (entry.strip_prefix("ln:node:"), &target_node)
            {
                if node.trim() == expected.as_str() && expected.len() == 66 {
                    return true;
                }
            }
            false
        })
    }

    /// Checks whether a validated Lightning Address (`user@domain`) is permitted by the
    /// session's allowlist: `ln:addr:<user@domain>`, `ln:domain:<domain>`, or `ln:any`.
    pub fn is_lightning_address_allowlisted(
        &self,
        normalized_address: &str,
        domain: &str,
    ) -> bool {
        let target_addr = normalized_address.trim().to_ascii_lowercase();
        let target_domain = domain.trim().to_ascii_lowercase();
        self.allowlisted_destinations.iter().any(|d| {
            let entry = d.0.trim().to_ascii_lowercase();
            if entry == "ln:any" {
                return true;
            }
            if let Some(addr) = entry.strip_prefix("ln:addr:") {
                if addr.trim() == target_addr {
                    return true;
                }
            }
            if let Some(dom) = entry.strip_prefix("ln:domain:") {
                if dom.trim().trim_end_matches('.') == target_domain {
                    return true;
                }
            }
            false
        })
    }
}

/// Auto-refresh strategy configured on per-session Bark wallets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoRefreshMode {
    /// Submit a non-interactive delegated refresh in the must-refresh window (plus scheduled
    /// offline delegated refresh). Lightweight and recommended default.
    #[default]
    Delegated,
    /// Join rounds interactively and sign refreshes locally (enables Bark daemon per open wallet;
    /// still retains offline scheduled delegated refresh fallback).
    SelfSigned,
    /// Skip early refreshes in the must-refresh window (relies on scheduled delegated refresh
    /// before expiry).
    Disabled,
}

impl AutoRefreshMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Delegated => "delegated",
            Self::SelfSigned => "self-signed",
            Self::Disabled => "disabled",
        }
    }
}

impl fmt::Display for AutoRefreshMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AutoRefreshMode {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "delegated" => Ok(Self::Delegated),
            "self-signed" | "self_signed" => Ok(Self::SelfSigned),
            "disabled" => Ok(Self::Disabled),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// Direct breakdown of a per-session Bark wallet's balance (non-overlapping buckets).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletBalance {
    pub spendable_sats: u64,
    pub needs_refresh_sats: u64,
    pub pending_in_round_sats: u64,
    pub pending_board_sats: u64,
    pub pending_arkoor_send_sats: u64,
    pub pending_offboard_sats: u64,
    pub pending_exit_sats: u64,
    pub pending_lightning_sats: u64,
}

impl WalletBalance {
    /// All sats currently locked in in-flight operations. Never spendable.
    pub fn pending_sats(&self) -> u64 {
        self.pending_in_round_sats
            .saturating_add(self.pending_board_sats)
            .saturating_add(self.pending_arkoor_send_sats)
            .saturating_add(self.pending_offboard_sats)
            .saturating_add(self.pending_exit_sats)
            .saturating_add(self.pending_lightning_sats)
    }

    /// All sats belonging to the session wallet across every bucket.
    pub fn total_sats(&self) -> u64 {
        self.spendable_sats
            .saturating_add(self.needs_refresh_sats)
            .saturating_add(self.pending_sats())
    }
}

/// Pessimistic session balance view combining Bark live wallet state with policy cap bounds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBalance {
    /// Confirmed, non-expired, unlocked Bark balance spendable right now.
    pub spendable_sats: u64,
    /// Sats needing refresh before arkoor spend (still exitable/offboardable).
    pub needs_refresh_sats: u64,
    /// Sats held in in-flight boards/rounds/sends/exits/offboards. Never spendable.
    pub pending_sats: u64,
    /// Total sats in the session's Bark wallet.
    pub total_sats: u64,
    /// Remaining cumulative policy cap (`cap_sats - spent_sats - reserved_sats`).
    pub remaining_cap_sats: u64,
    /// Actual sats the agent can spend right now:
    /// `min(remaining_cap_sats, spendable_sats)` when ACTIVE and unexpired, else `0`.
    pub effective_spendable_sats: u64,
    /// Funded wallet balance above `remaining_cap_sats` (unspendable by agent; recoverable to treasury).
    pub excess_above_cap_sats: u64,
}

/// Live unilateral-exit state summary projected directly from a session wallet.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletExitSummary {
    /// Number of vTXOs currently tracked in Bark's unilateral exit state machine
    /// (including exits in `awaiting-cpfp-broadcast` before on-chain broadcast).
    pub active_exits: usize,
    /// Number of exits that have matured past CSV and are ready to claim/drain.
    pub claimable_exits: usize,
    /// Number of exits currently stalled awaiting a CPFP anchor fee-bump child tx.
    pub exits_needing_cpfp: usize,
}

/// Live summary of the shared master on-chain CPFP anchor wallet (when configured).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnchainCpfpInfo {
    pub address: String,
    pub balance_sats: u64,
}

impl SessionBalance {
    pub fn compute(session: &Session, wallet: WalletBalance, now: i64) -> Self {
        Self::compute_with_exits(session, wallet, &WalletExitSummary::default(), now)
    }

    /// Pessimistic balance calculation accounting for active unilateral exits (even those
    /// stalled in `awaiting-cpfp-broadcast` where Bark still reports the vTXO as spendable).
    pub fn compute_with_exits(
        session: &Session,
        wallet: WalletBalance,
        exits: &WalletExitSummary,
        now: i64,
    ) -> Self {
        let pending_sats = wallet.pending_sats();
        let total_sats = wallet.total_sats();
        let remaining_cap_sats = session.remaining_cap_sats();
        let effective_spendable_sats = if session.status == SessionStatus::Active
            && !session.is_expired_at(now)
            && exits.active_exits == 0
        {
            remaining_cap_sats.min(wallet.spendable_sats)
        } else {
            0
        };
        let excess_above_cap_sats = total_sats.saturating_sub(remaining_cap_sats);
        Self {
            spendable_sats: wallet.spendable_sats,
            needs_refresh_sats: wallet.needs_refresh_sats,
            pending_sats,
            total_sats,
            remaining_cap_sats,
            effective_spendable_sats,
            excess_above_cap_sats,
        }
    }
}

/// Live read-only vTXO summary projected directly from the session's Bark wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletVtxoSummary {
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub state: String,
    pub expiry_height: u32,
    pub exit_depth: u16,
    pub user_pubkey_hex: String,
    pub needs_refresh: bool,
}

/// Live read-only pending round summary projected directly from the session's Bark wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRoundSummary {
    pub round_id: String,
    pub flow_kind: String,
    pub scheduled_height: Option<u32>,
    pub input_outpoints: Vec<OutPoint>,
    pub movement_id: Option<String>,
}

/// Persisted pointer binding a session 1:1 to its dedicated Bark wallet & funding address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionWalletRecord {
    pub session_id: SessionId,
    pub funding_address: String,
    pub wallet_dir: String,
    pub seed_derivation_version: u32,
    pub created_at: i64,
}

/// Kind of in-flight wallet operation journaled for crash recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InflightOpKind {
    ArkoorSpend,
    LightningPay,
    SessionRecovery,
}

impl InflightOpKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ArkoorSpend => "ARKOOR_SPEND",
            Self::LightningPay => "LIGHTNING_PAY",
            Self::SessionRecovery => "SESSION_RECOVERY",
        }
    }
}

impl FromStr for InflightOpKind {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ARKOOR_SPEND" => Ok(Self::ArkoorSpend),
            "LIGHTNING_PAY" => Ok(Self::LightningPay),
            "SESSION_RECOVERY" => Ok(Self::SessionRecovery),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// Crash-recovery journal row persisted before invoking Bark spend/lightning/recovery mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InflightOperation {
    pub session_id: SessionId,
    pub decision_id: DecisionId,
    pub idempotency_key: String,
    pub op_kind: InflightOpKind,
    pub request_hash: String,
    /// Total sats reserved in `sessions.reserved_sats` (for Lightning: `invoice_amount + max_fee`).
    pub amount_sats: u64,
    pub destination: Destination,
    pub bark_cursor_movement_id: Option<u64>,
    #[serde(default)]
    pub invoice_amount_sats: Option<u64>,
    #[serde(default)]
    pub payment_hash_hex: Option<String>,
    #[serde(default)]
    pub l402_scheme: Option<String>,
    #[serde(default)]
    pub l402_macaroon: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Settlement status of an outgoing Lightning / L402 payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LightningPaymentStatus {
    Paid,
    Pending,
}

impl LightningPaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Paid => "PAID",
            Self::Pending => "PENDING",
        }
    }
}

impl fmt::Display for LightningPaymentStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LightningPaymentStatus {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PAID" => Ok(Self::Paid),
            "PENDING" => Ok(Self::Pending),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// Session-level recovery execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecoveryMode {
    /// Prefer fast cooperative offboard when ASP is reachable; fall back to unilateral exit.
    #[default]
    Auto,
    /// Cooperative L1 sweep of all spendable/refreshable vTXOs via `Wallet::offboard_all`.
    CooperativeOffboard,
    /// Trustless L1 unilateral exit of the entire session wallet via Bark `Exit` manager.
    UnilateralExit,
}

impl RecoveryMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "AUTO",
            Self::CooperativeOffboard => "COOPERATIVE_OFFBOARD",
            Self::UnilateralExit => "UNILATERAL_EXIT",
        }
    }
}

impl fmt::Display for RecoveryMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RecoveryMode {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "" | "AUTO" => Ok(Self::Auto),
            "COOPERATIVE_OFFBOARD" => Ok(Self::CooperativeOffboard),
            "UNILATERAL_EXIT" => Ok(Self::UnilateralExit),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// Status of a session-level recovery drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecoveryStatus {
    #[default]
    None,
    Exiting,
    OffboardPending,
    Settled,
}

impl RecoveryStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::Exiting => "EXITING",
            Self::OffboardPending => "OFFBOARD_PENDING",
            Self::Settled => "SETTLED",
        }
    }
}

impl fmt::Display for RecoveryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RecoveryStatus {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "NONE" => Ok(Self::None),
            "EXITING" => Ok(Self::Exiting),
            "OFFBOARD_PENDING" => Ok(Self::OffboardPending),
            "SETTLED" => Ok(Self::Settled),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// vTXO lifecycle state (retained for PolicySigner round-tree / forfeit verification primitives).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VtxoStatus {
    Available,
    Reserved,
    InRound,
    SpentOffchain,
    Sweeping,
    Recovering,
    Settled,
}

impl VtxoStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Available => "AVAILABLE",
            Self::Reserved => "RESERVED",
            Self::InRound => "IN_ROUND",
            Self::SpentOffchain => "SPENT_OFFCHAIN",
            Self::Sweeping => "SWEEPING",
            Self::Recovering => "RECOVERING",
            Self::Settled => "SETTLED",
        }
    }
}

impl fmt::Display for VtxoStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VtxoStatus {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "AVAILABLE" => Ok(Self::Available),
            "RESERVED" => Ok(Self::Reserved),
            "IN_ROUND" => Ok(Self::InRound),
            "SPENT_OFFCHAIN" => Ok(Self::SpentOffchain),
            "SWEEPING" => Ok(Self::Sweeping),
            "RECOVERING" => Ok(Self::Recovering),
            "SETTLED" => Ok(Self::Settled),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// vTXO descriptor used by [`crate::PolicySigner::cosign_round_tree`] and `sign_forfeit_tx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtxoRecord {
    pub vtxo_id: VtxoId,
    pub session_id: SessionId,
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub status: VtxoStatus,
    pub policy_lock_hex: String,
    pub anchor_height: u32,
    pub expiry_height: u32,
    #[serde(default)]
    pub exit_depth: u16,
    pub reserved_by_decision_id: Option<DecisionId>,
    pub spent_by_txid: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Advisory warning attached to a spend that leaves remaining balance below the L1 exit floor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DustChangeWarning {
    pub remaining_sats: u64,
    pub exit_floor_sats: u64,
}

/// Kind of signing or authorization action evaluated by the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyAction {
    ArkoorSpend,
    LightningPay,
    RoundTreeCosign,
    ForfeitSign,
    RecoverySweep,
}

impl PolicyAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ArkoorSpend => "ARKOOR_SPEND",
            Self::LightningPay => "LIGHTNING_PAY",
            Self::RoundTreeCosign => "ROUND_TREE_COSIGN",
            Self::ForfeitSign => "FORFEIT_SIGN",
            Self::RecoverySweep => "RECOVERY_SWEEP",
        }
    }
}

impl FromStr for PolicyAction {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ARKOOR_SPEND" => Ok(Self::ArkoorSpend),
            "LIGHTNING_PAY" => Ok(Self::LightningPay),
            "ROUND_TREE_COSIGN" => Ok(Self::RoundTreeCosign),
            "FORFEIT_SIGN" => Ok(Self::ForfeitSign),
            "RECOVERY_SWEEP" => Ok(Self::RecoverySweep),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// Outcome of a policy decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionOutcome {
    Approved,
    Rejected,
}

impl DecisionOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
        }
    }
}

impl FromStr for DecisionOutcome {
    type Err = StateTransitionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "APPROVED" => Ok(Self::Approved),
            "REJECTED" => Ok(Self::Rejected),
            other => Err(StateTransitionError::UnknownState(other.to_string())),
        }
    }
}

/// Persisted, idempotent policy decision log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub decision_id: DecisionId,
    pub session_id: SessionId,
    pub idempotency_key: String,
    pub action: PolicyAction,
    pub outcome: DecisionOutcome,
    pub requested_sats: u64,
    pub fee_sats: u64,
    pub destination: Option<Destination>,
    pub movement_id: Option<String>,
    pub request_hash: String,
    pub rejection_reason: Option<String>,
    pub decision_payload_json: Option<String>,
    pub created_at: i64,
}

/// Parameters used to compute the dynamic L1 unilateral-exit floor minimum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitFloorPolicy {
    /// Estimated weight in vbytes required to broadcast a unilateral L1 exit tx.
    pub exit_tx_vbytes: u64,
    /// Safety buffer multiplier in basis points (10_000 = 1.0x, 15_000 = 1.5x).
    pub safety_multiplier_bps: u64,
    /// Minimum L1 economic dust floor in satoshis.
    pub dust_limit_sats: u64,
}

impl Default for ExitFloorPolicy {
    fn default() -> Self {
        Self {
            exit_tx_vbytes: 250,
            safety_multiplier_bps: 15_000,
            dust_limit_sats: 546,
        }
    }
}

impl ExitFloorPolicy {
    /// Computes the minimum viable vTXO / output value in satoshis for a given L1 feerate.
    pub fn minimum_exit_floor_sats(&self, l1_fee_rate_sat_vb: u64) -> u64 {
        let exit_cost = self
            .exit_tx_vbytes
            .saturating_mul(l1_fee_rate_sat_vb)
            .saturating_mul(self.safety_multiplier_bps)
            / 10_000;
        exit_cost.max(self.dust_limit_sats)
    }
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
