use async_trait::async_trait;
use bitcoin::{Network, OutPoint};
use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

use crate::error::BackendError;
use crate::types::{Destination, RefreshConflict, SessionId};

/// Current L1 chain tip observed by the Ark backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTip {
    pub height: u32,
    pub unix_time: i64,
}

/// Funding address allocated by the backend for a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundingAddress {
    pub address: String,
    pub key_index: u32,
    pub user_pubkey: PublicKey,
}

/// vTXO discovered or created on the Ark backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredVtxo {
    pub outpoint: OutPoint,
    pub amount_sats: u64,
    pub policy_lock_hex: String,
    pub anchor_height: u32,
    pub expiry_height: u32,
    pub exit_depth: u16,
    pub user_pubkey: PublicKey,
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

    /// Allocates a fresh, session-bound Ark funding address.
    async fn allocate_funding_address(
        &self,
        _session_id: &SessionId,
    ) -> Result<FundingAddress, BackendError> {
        Err(BackendError::Unavailable(
            "backend does not support allocating session funding addresses".to_string(),
        ))
    }

    /// Lists wallet vTXOs owned by the session's funding address user pubkey.
    async fn list_funding_vtxos(
        &self,
        session_id: &SessionId,
        _funding_address: &str,
        policy_lock_hex: &str,
        user_pubkey: &PublicKey,
    ) -> Result<Vec<DiscoveredVtxo>, BackendError> {
        let vtxos = self
            .list_session_vtxos(session_id, policy_lock_hex)
            .await?;
        Ok(vtxos
            .into_iter()
            .filter(|vtxo| &vtxo.user_pubkey == user_pubkey)
            .collect())
    }

    /// Lists the outpoints the backend wallet still considers unspent.
    ///
    /// Returns `Ok(None)` when the backend cannot enumerate wallet state; callers
    /// skip refresh/outpoint-replacement detection in that case.
    async fn list_wallet_outpoints(&self) -> Result<Option<Vec<OutPoint>>, BackendError> {
        Ok(None)
    }

    /// Enumerates inputs of pending refresh/non-interactive rounds observed by the backend.
    ///
    /// These outpoints must never be bound as spendable funding, and spending them must fail
    /// closed with a pending-refresh conflict. vtxorun exposes them but never cancels or
    /// progresses the round itself.
    async fn list_pending_refresh_inputs(&self) -> Result<Vec<RefreshConflict>, BackendError> {
        Ok(Vec::new())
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
