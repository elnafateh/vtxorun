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

/// Unique identifier for a vTXO record tracked by vtxorun.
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

/// Canonical `2-of-2 (Agent_PubKey + Policy_PubKey) + CSV recovery` vTXO locking policy.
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
                "legacy session requires migration: treasury_destination is not a valid Bitcoin address",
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
        self.allowlisted_destinations.iter().any(|d| d == dest)
    }
}

/// vTXO inventory lifecycle states:
/// `AVAILABLE -> RESERVED -> IN_ROUND/SPENT_OFFCHAIN/SWEEPING/RECOVERING -> SETTLED`.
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

    pub fn can_transition_to(&self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Available, Self::Reserved)
                | (Self::Available, Self::Recovering)
                | (Self::Available, Self::Sweeping)
                | (Self::Reserved, Self::Available)
                | (Self::Reserved, Self::InRound)
                | (Self::Reserved, Self::SpentOffchain)
                | (Self::Reserved, Self::Sweeping)
                | (Self::Reserved, Self::Recovering)
                | (Self::InRound, Self::Settled)
                | (Self::InRound, Self::Recovering)
                | (Self::SpentOffchain, Self::Settled)
                | (Self::Sweeping, Self::Settled)
                | (Self::Recovering, Self::Settled)
        )
    }

    pub fn transition_to(&self, next: Self) -> Result<Self, StateTransitionError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(StateTransitionError::InvalidVtxoTransition {
                from: self.as_str().to_string(),
                to: next.as_str().to_string(),
            })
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

/// Tracked vTXO inventory entry bound to a session.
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


/// Persisted 1:1 binding between a session and its stable Ark funding address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionFunding {
    pub session_id: SessionId,
    pub address: String,
    pub key_index: u32,
    pub user_pubkey: PublicKey,
    pub created_at: i64,
}

/// Funding vTXO that arrived for an address/session that could not accept it
/// (for example a top-up to an ACTIVE session or funding arriving after close).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnassignedFunding {
    pub outpoint: OutPoint,
    pub session_id: SessionId,
    pub address: String,
    pub user_pubkey: PublicKey,
    pub amount_sats: u64,
    pub anchor_height: u32,
    pub expiry_height: u32,
    #[serde(default)]
    pub exit_depth: u16,
    pub reason: String,
    pub discovered_at: i64,
}

/// Advisory warning attached to a spend that opted into below-exit-floor change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DustChangeWarning {
    pub change_sats: u64,
    pub exit_floor_sats: u64,
}

/// A session/funding-adjacent vTXO detected as an input to a pending Bark
/// refresh/non-interactive round. Exposed for operator visibility; vtxorun never
/// auto-cancels or progresses the round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshConflict {
    pub outpoint: OutPoint,
    pub reason: String,
    #[serde(default)]
    pub round_id: Option<String>,
    #[serde(default)]
    pub movement_id: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

/// Kind of signing or authorization action evaluated by the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyAction {
    ArkoorSpend,
    RoundTreeCosign,
    ForfeitSign,
    RecoverySweep,
}

impl PolicyAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ArkoorSpend => "ARKOOR_SPEND",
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
    pub vtxo_id: Option<VtxoId>,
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
    /// Computes the minimum viable vTXO / change output value in satoshis for a given L1 feerate.
    pub fn minimum_exit_floor_sats(&self, l1_fee_rate_sat_vb: u64) -> u64 {
        let exit_cost = self
            .exit_tx_vbytes
            .saturating_mul(l1_fee_rate_sat_vb)
            .saturating_mul(self.safety_multiplier_bps)
            / 10_000;
        exit_cost.max(self.dust_limit_sats)
    }
}

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
