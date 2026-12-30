use async_trait::async_trait;
use bitcoin::OutPoint;
use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::PolicyError;
use crate::types::{
    bytes_to_hex, Destination, ExitFloorPolicy, RecoveryMode, RoundId, Session, SessionId,
    VtxoRecord,
};

/// Request payload sent across the signing boundary for an arkoor spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignArkoorSpendRequest {
    pub session: Session,
    pub idempotency_key: String,
    pub destination: Destination,
    pub requested_sats: u64,
    pub available_spendable_sats: u64,
    pub exit_floor_policy: ExitFloorPolicy,
    pub l1_fee_rate_sat_vb: u64,
    pub current_time: i64,
    #[serde(default)]
    pub allow_dust_change: bool,
}

/// Policy signer response for an approved arkoor spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkoorSpendSignature {
    pub tx_digest_hex: String,
    pub policy_signature_hex: String,
    pub remaining_spendable_sats: u64,
    pub exit_floor_sats: u64,
}

/// Target identity for a policy-signed Lightning payment (BOLT11, BOLT12 Offer, or Lightning Address).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LightningPayTarget {
    Bolt11 {
        payment_hash_hex: String,
        payee_pubkey_hex: String,
    },
    Bolt12Offer {
        offer_id_hex: String,
        issuer_pubkey_hex: Option<String>,
    },
    LightningAddress {
        address: String,
        domain: String,
        comment: Option<String>,
    },
}

/// Request payload sent across the signing boundary for a Lightning / L402 / BOLT12 / LN-Address payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignLightningPaymentRequest {
    pub session: Session,
    pub idempotency_key: String,
    pub target: LightningPayTarget,
    pub invoice_amount_sats: u64,
    pub estimated_fee_sats: u64,
    pub max_fee_sats: u64,
    pub available_spendable_sats: u64,
    pub macaroon: Option<String>,
    pub current_time: i64,
}

/// Policy signer response for an approved Lightning / L402 payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LightningPaymentSignature {
    pub policy_digest_hex: String,
    pub policy_signature_hex: String,
    pub reserved_budget_sats: u64,
}

/// Leaf in a round vTXO tree presented to [`PolicySigner::cosign_round_tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTreeLeaf {
    pub leaf_index: u32,
    pub amount_sats: u64,
    pub policy_lock_hex: String,
    pub expiry_height: u32,
}

/// Request payload for cosigning an Ark round tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignRoundTreeRequest {
    pub session: Session,
    pub round_id: RoundId,
    pub input_vtxos: Vec<VtxoRecord>,
    pub tree_leaves: Vec<RoundTreeLeaf>,
    pub round_fee_sats: u64,
    pub max_allowed_round_fee_sats: u64,
    pub tree_root_digest_hex: String,
    pub current_time: i64,
}

/// Cosignature produced after verifying round tree leaf and fee invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTreeCosignature {
    pub round_id: RoundId,
    pub tree_root_digest_hex: String,
    pub policy_partial_sig_hex: String,
}

/// Specification of a forfeit transaction offered to the Ark Service Provider (ASP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForfeitTxSpec {
    pub connector_outpoint: OutPoint,
    pub forfeit_amount_sats: u64,
    pub asp_destination: Destination,
}

/// Cryptographic & structural proof that a forfeit tx is paired with a verified
/// replacement round leaf and connector output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacementRoundProof {
    pub round_id: RoundId,
    pub round_txid: String,
    pub connector_outpoint: OutPoint,
    pub connector_amount_sats: u64,
    pub replacement_leaf: RoundTreeLeaf,
    pub tree_root_digest_hex: String,
    pub verified_cosign_sig_hex: String,
}

/// Request payload for signing a forfeit transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignForfeitTxRequest {
    pub session: Session,
    pub forfeited_vtxo: VtxoRecord,
    pub forfeit_tx: ForfeitTxSpec,
    pub replacement_proof: Option<ReplacementRoundProof>,
    pub max_allowed_round_fee_sats: u64,
}

/// Policy signer response for an approved forfeit transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForfeitSignature {
    pub forfeit_digest_hex: String,
    pub policy_signature_hex: String,
}

/// Canonical digest signed by the server recovery key for a policy-approved session recovery drain.
pub fn compute_session_recovery_sweep_digest(
    session_id: &SessionId,
    destination: &Destination,
    mode: RecoveryMode,
    fee_rate_sat_vb: Option<u64>,
    idempotency_key: &str,
) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:session_recovery_sweep:v2:");
    hash_bytes(&mut hasher, session_id.0.as_bytes());
    hash_bytes(&mut hasher, destination.0.as_bytes());
    hash_bytes(&mut hasher, mode.as_str().as_bytes());
    match fee_rate_sat_vb {
        Some(rate) => {
            hasher.update([1u8]);
            hasher.update(rate.to_be_bytes());
        }
        None => hasher.update([0u8]),
    }
    hash_bytes(&mut hasher, idempotency_key.as_bytes());
    hasher.finalize().into()
}

/// Canonical, domain-separated digest of a spend intent signed by the session's agent key.
pub fn compute_spend_intent_digest(
    session_id: &SessionId,
    destination: &Destination,
    amount_sats: u64,
    idempotency_key: &str,
    allow_dust_change: bool,
) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:spend_intent:v2:");
    hash_bytes(&mut hasher, session_id.0.as_bytes());
    hash_bytes(&mut hasher, destination.0.as_bytes());
    hasher.update(amount_sats.to_be_bytes());
    hasher.update([u8::from(allow_dust_change)]);
    hash_bytes(&mut hasher, idempotency_key.as_bytes());
    hasher.finalize().into()
}

/// Hex-encoded canonical spend intent digest.
pub fn compute_spend_intent_digest_hex(
    session_id: &SessionId,
    destination: &Destination,
    amount_sats: u64,
    idempotency_key: &str,
    allow_dust_change: bool,
) -> String {
    bytes_to_hex(&compute_spend_intent_digest(
        session_id,
        destination,
        amount_sats,
        idempotency_key,
        allow_dust_change,
    ))
}

/// Canonical, domain-separated digest of a Lightning / L402 payment intent signed by the agent key.
pub fn compute_lightning_pay_intent_digest(
    session_id: &SessionId,
    payment_hash_hex: &str,
    invoice_amount_sats: u64,
    max_fee_sats: u64,
    macaroon: Option<&str>,
    idempotency_key: &str,
) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:lightning_pay_intent:v1:");
    hash_bytes(&mut hasher, session_id.0.as_bytes());
    hash_bytes(&mut hasher, payment_hash_hex.to_ascii_lowercase().as_bytes());
    hasher.update(invoice_amount_sats.to_be_bytes());
    hasher.update(max_fee_sats.to_be_bytes());
    match macaroon {
        Some(m) => {
            hasher.update([1u8]);
            hash_bytes(&mut hasher, m.as_bytes());
        }
        None => hasher.update([0u8]),
    }
    hash_bytes(&mut hasher, idempotency_key.as_bytes());
    hasher.finalize().into()
}

/// Hex-encoded canonical Lightning / L402 payment intent digest.
pub fn compute_lightning_pay_intent_digest_hex(
    session_id: &SessionId,
    payment_hash_hex: &str,
    invoice_amount_sats: u64,
    max_fee_sats: u64,
    macaroon: Option<&str>,
    idempotency_key: &str,
) -> String {
    bytes_to_hex(&compute_lightning_pay_intent_digest(
        session_id,
        payment_hash_hex,
        invoice_amount_sats,
        max_fee_sats,
        macaroon,
        idempotency_key,
    ))
}

/// Canonical, domain-separated digest of a BOLT12 Offer payment intent signed by the agent key.
pub fn compute_bolt12_offer_pay_intent_digest(
    session_id: &SessionId,
    offer_id_hex: &str,
    amount_sats: u64,
    max_fee_sats: u64,
    idempotency_key: &str,
) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:bolt12_offer_pay_intent:v1:");
    hash_bytes(&mut hasher, session_id.0.as_bytes());
    hash_bytes(&mut hasher, offer_id_hex.to_ascii_lowercase().as_bytes());
    hasher.update(amount_sats.to_be_bytes());
    hasher.update(max_fee_sats.to_be_bytes());
    hash_bytes(&mut hasher, idempotency_key.as_bytes());
    hasher.finalize().into()
}

/// Hex-encoded canonical BOLT12 Offer payment intent digest.
pub fn compute_bolt12_offer_pay_intent_digest_hex(
    session_id: &SessionId,
    offer_id_hex: &str,
    amount_sats: u64,
    max_fee_sats: u64,
    idempotency_key: &str,
) -> String {
    bytes_to_hex(&compute_bolt12_offer_pay_intent_digest(
        session_id,
        offer_id_hex,
        amount_sats,
        max_fee_sats,
        idempotency_key,
    ))
}

/// Canonical, domain-separated digest of a Lightning Address payment intent signed by the agent key.
pub fn compute_lightning_address_pay_intent_digest(
    session_id: &SessionId,
    normalized_address: &str,
    amount_sats: u64,
    max_fee_sats: u64,
    comment: Option<&str>,
    idempotency_key: &str,
) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:lightning_address_pay_intent:v1:");
    hash_bytes(&mut hasher, session_id.0.as_bytes());
    hash_bytes(
        &mut hasher,
        normalized_address.trim().to_ascii_lowercase().as_bytes(),
    );
    hasher.update(amount_sats.to_be_bytes());
    hasher.update(max_fee_sats.to_be_bytes());
    match comment {
        Some(c) if !c.is_empty() => {
            hasher.update([1u8]);
            hash_bytes(&mut hasher, c.as_bytes());
        }
        _ => hasher.update([0u8]),
    }
    hash_bytes(&mut hasher, idempotency_key.as_bytes());
    hasher.finalize().into()
}

/// Hex-encoded canonical Lightning Address payment intent digest.
pub fn compute_lightning_address_pay_intent_digest_hex(
    session_id: &SessionId,
    normalized_address: &str,
    amount_sats: u64,
    max_fee_sats: u64,
    comment: Option<&str>,
    idempotency_key: &str,
) -> String {
    bytes_to_hex(&compute_lightning_address_pay_intent_digest(
        session_id,
        normalized_address,
        amount_sats,
        max_fee_sats,
        comment,
        idempotency_key,
    ))
}

/// Canonical, domain-separated session-level recovery intent digest signed by the agent recovery key.
pub fn compute_recovery_intent_digest(
    session_id: &SessionId,
    destination: &Destination,
    mode: RecoveryMode,
    fee_rate_sat_vb: Option<u64>,
    idempotency_key: &str,
) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:recovery_intent:v2:");
    hash_bytes(&mut hasher, session_id.0.as_bytes());
    hash_bytes(&mut hasher, destination.0.as_bytes());
    hash_bytes(&mut hasher, mode.as_str().as_bytes());
    match fee_rate_sat_vb {
        Some(rate) => {
            hasher.update([1u8]);
            hasher.update(rate.to_be_bytes());
        }
        None => hasher.update([0u8]),
    }
    hash_bytes(&mut hasher, idempotency_key.as_bytes());
    hasher.finalize().into()
}

/// Hex-encoded canonical recovery intent digest.
pub fn compute_recovery_intent_digest_hex(
    session_id: &SessionId,
    destination: &Destination,
    mode: RecoveryMode,
    fee_rate_sat_vb: Option<u64>,
    idempotency_key: &str,
) -> String {
    bytes_to_hex(&compute_recovery_intent_digest(
        session_id,
        destination,
        mode,
        fee_rate_sat_vb,
        idempotency_key,
    ))
}

/// Canonical, domain-separated digest signed by an agent key to authenticate
/// session read (`GET /v1/sessions/:id`) and sync (`POST /v1/sessions/:id/sync`) requests
/// without needing the operator admin bearer token.
pub fn compute_session_read_auth_digest(
    session_id: &SessionId,
    unix_timestamp: i64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:session_read_auth:v1:");
    hasher.update((session_id.0.len() as u64).to_be_bytes());
    hasher.update(session_id.0.as_bytes());
    hasher.update(unix_timestamp.to_be_bytes());
    hasher.finalize().into()
}

/// Hex-encoded canonical session read/sync auth digest.
pub fn compute_session_read_auth_digest_hex(
    session_id: &SessionId,
    unix_timestamp: i64,
) -> String {
    bytes_to_hex(&compute_session_read_auth_digest(session_id, unix_timestamp))
}

/// Request payload for authorizing a session-level recovery drain back to the derived treasury.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignSessionRecoveryRequest {
    pub session: Session,
    pub sweep_destination: Destination,
    pub mode: RecoveryMode,
    pub fee_rate_sat_vb: Option<u64>,
    pub total_balance_sats: u64,
    pub idempotency_key: String,
    pub current_block_height: u32,
    pub current_time: i64,
}

/// Policy signer response for an approved session recovery drain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecoverySignature {
    pub sweep_digest_hex: String,
    pub recovery_signature_hex: String,
}

/// Cryptographic and policy-enforcement boundary isolating key material and rule checks
/// from the control plane (`InProcessPolicySigner` locally; enclave/gRPC daemon in prod).
#[async_trait]
pub trait PolicySigner: Send + Sync {
    /// Returns the active policy public key when the signer exposes one.
    fn policy_pubkey(&self) -> Option<PublicKey> {
        None
    }

    /// Returns the active recovery public key when the signer exposes one.
    fn recovery_pubkey(&self) -> Option<PublicKey> {
        None
    }

    /// Validates destination allowlist, cumulative session cap, TTL, spendable balance,
    /// and dynamic L1 exit-floor before signing an arkoor spend authorization.
    async fn sign_arkoor_spend(
        &self,
        req: &SignArkoorSpendRequest,
    ) -> Result<ArkoorSpendSignature, PolicyError>;

    /// Validates Lightning payee allowlist (`ln:node:<pubkey>` or `ln:any`), explicit `max_fee_sats`,
    /// cumulative session cap (`invoice_amount + max_fee`), TTL, and spendable balance before
    /// authorizing a BOLT11 / L402 Lightning payment (without L1 exit-floor dust blocking).
    async fn sign_lightning_payment(
        &self,
        req: &SignLightningPaymentRequest,
    ) -> Result<LightningPaymentSignature, PolicyError>;

    /// Verifies round tree leaf and fee invariants before MuSig2/tree cosigning.
    async fn cosign_round_tree(
        &self,
        req: &CosignRoundTreeRequest,
    ) -> Result<RoundTreeCosignature, PolicyError>;

    /// Refuses to sign any forfeit transaction unless paired with verified replacement
    /// round/connector outputs.
    async fn sign_forfeit_tx(
        &self,
        req: &SignForfeitTxRequest,
    ) -> Result<ForfeitSignature, PolicyError>;

    /// Authorizes a session-level recovery drain strictly to the session's derived treasury.
    async fn sign_session_recovery(
        &self,
        req: &SignSessionRecoveryRequest,
    ) -> Result<SessionRecoverySignature, PolicyError>;
}
