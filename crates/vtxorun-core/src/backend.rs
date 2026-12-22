use async_trait::async_trait;
use bitcoin::{Network, OutPoint};
use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

use crate::error::BackendError;
use crate::types::{Destination, SessionId};

/// Current L1 chain tip observed by the Ark backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTip {
    pub height: u32,
    pub unix_time: i64,
}

/// vTXO discovered or created on the Ark backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredVtxo {
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub policy_lock_hex: String,
    pub anchor_height: u32,
    pub expiry_height: u32,
}

/// Submission of a policy-signed arkoor spend to the Ark backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkoorSubmission {
    pub session_id: SessionId,
    pub input_outpoint: OutPoint,
    pub destination: Destination,
    pub requested_sats: u64,
    pub fee_sats: u64,
    pub change_sats: u64,
    pub policy_lock_hex: String,
    pub tx_digest_hex: String,
    pub policy_signature_hex: String,
}

/// Receipt returned after an arkoor spend is accepted by the Ark backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArkoorReceipt {
    pub arkoor_txid: String,
    pub change_vtxo: Option<DiscoveredVtxo>,
}

/// Submission of a CSV recovery sweep transaction to L1/Ark backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySweepSubmission {
    pub session_id: SessionId,
    pub input_outpoint: OutPoint,
    pub destination: Destination,
    pub sweep_amount_sats: u64,
    pub fee_sats: u64,
    pub sweep_digest_hex: String,
    pub recovery_signature_hex: String,
    pub recovery_pubkey: PublicKey,
}

/// Receipt returned after a recovery sweep transaction is broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySweepReceipt {
    pub sweep_txid: String,
    pub broadcast_height: u32,
}

/// Abstraction over Ark protocol transport and Bitcoin chain state
/// (backed by a deterministic in-memory/regtest mock in M1, ready for `bark`/`ark-rs`).
#[async_trait]
pub trait ArkBackend: Send + Sync {
    async fn chain_tip(&self) -> Result<ChainTip, BackendError>;

    async fn estimate_l1_fee_rate(&self) -> Result<u64, BackendError>;

    /// Bitcoin network used for deterministic treasury address derivation.
    fn network(&self) -> Network {
        Network::Signet
    }

    /// Returns an Ark receive address for funding wallet vTXOs.
    async fn funding_address(&self) -> Result<String, BackendError> {
        Err(BackendError::Unavailable(
            "backend does not expose an Ark funding address".to_string(),
        ))
    }

    /// Best-effort wallet sync so newly received vTXOs become discoverable.
    async fn sync_wallet(&self) -> Result<(), BackendError> {
        Ok(())
    }

    async fn list_session_vtxos(
        &self,
        session_id: &SessionId,
        policy_lock_hex: &str,
    ) -> Result<Vec<DiscoveredVtxo>, BackendError>;

    async fn submit_arkoor_tx(
        &self,
        submission: ArkoorSubmission,
    ) -> Result<ArkoorReceipt, BackendError>;

    async fn broadcast_recovery_sweep(
        &self,
        submission: RecoverySweepSubmission,
    ) -> Result<RecoverySweepReceipt, BackendError>;
}
