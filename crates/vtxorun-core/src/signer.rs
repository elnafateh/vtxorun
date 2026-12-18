use async_trait::async_trait;
use bitcoin::OutPoint;
use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::PolicyError;
use crate::types::{Destination, ExitFloorPolicy, RoundId, Session, SessionId, VtxoRecord};

/// Locking policy for an Ark out-of-round (arkoor) transaction output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArkOutputLock {
    /// Locked back to the session's `2-of-2 (Agent_PubKey + Policy_PubKey) + CSV recovery` policy.
    SessionPolicy { policy_lock_hex: String },
    /// Payment output locked to an external payee destination.
    ExternalDestination { destination: Destination },
}

/// Explicit output specification inspected by [`PolicySigner::sign_arkoor_spend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkOutputSpec {
    pub amount_sats: u64,
    pub lock: ArkOutputLock,
}

/// Request payload sent across the signing boundary for an arkoor spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignArkoorSpendRequest {
    pub session: Session,
    pub vtxo: VtxoRecord,
    pub idempotency_key: String,
    pub destination: Destination,
    pub requested_sats: u64,
    pub fee_sats: u64,
    pub outputs: Vec<ArkOutputSpec>,
    pub exit_floor_policy: ExitFloorPolicy,
    pub l1_fee_rate_sat_vb: u64,
    pub current_time: i64,
}

/// Policy signer response for an approved arkoor spend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkoorSpendSignature {
    pub tx_digest_hex: String,
    pub policy_signature_hex: String,
    pub change_output_sats: u64,
    pub exit_floor_sats: u64,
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

/// Canonical digest signed by the recovery key for a policy-approved recovery sweep.
pub fn compute_recovery_sweep_digest(
    session_id: &SessionId,
    input_outpoint: &OutPoint,
    destination: &Destination,
    sweep_amount_sats: u64,
    fee_sats: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"arkgate:recovery_sweep:v1");
    hasher.update(session_id.0.as_bytes());
    hasher.update(input_outpoint.to_string().as_bytes());
    hasher.update(destination.0.as_bytes());
    hasher.update(sweep_amount_sats.to_be_bytes());
    hasher.update(fee_sats.to_be_bytes());
    hasher.finalize().into()
}

/// Request payload for signing a CSV-locked recovery sweep back to the master treasury.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRecoverySweepRequest {
    pub session: Session,
    pub vtxo: VtxoRecord,
    pub sweep_destination: Destination,
    pub sweep_fee_sats: u64,
    pub current_block_height: u32,
    pub current_time: i64,
}

/// Policy signer response for an approved recovery sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySweepSignature {
    pub sweep_digest_hex: String,
    pub recovery_signature_hex: String,
    pub sweep_amount_sats: u64,
}

/// Cryptographic and policy-enforcement boundary isolating key material and rule checks
/// from the control plane (`InProcessPolicySigner` in M1; enclave/gRPC daemon in M2).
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

    /// Validates destination allowlist, cumulative session cap, TTL, dynamic L1 exit-floor,
    /// and change output `2-of-2 + CSV` policy lock before signing an arkoor spend.
    async fn sign_arkoor_spend(
        &self,
        req: &SignArkoorSpendRequest,
    ) -> Result<ArkoorSpendSignature, PolicyError>;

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

    /// Signs a recovery sweep back to the master treasury once the relative CSV timelock
    /// condition is satisfied.
    async fn sign_recovery_sweep(
        &self,
        req: &SignRecoverySweepRequest,
    ) -> Result<RecoverySweepSignature, PolicyError>;
}
