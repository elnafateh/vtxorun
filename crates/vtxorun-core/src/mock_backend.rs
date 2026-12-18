use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{OutPoint, Txid};
use sha2::{Digest, Sha256};

use crate::backend::{
    ArkBackend, ArkoorReceipt, ArkoorSubmission, ChainTip, DiscoveredVtxo, RecoverySweepReceipt,
    RecoverySweepSubmission,
};
use crate::error::BackendError;
use crate::types::{bytes_to_hex, SessionId};

#[derive(Debug, Clone)]
struct MockVtxoEntry {
    session_id: SessionId,
    vtxo: DiscoveredVtxo,
    spent: bool,
}

#[derive(Debug)]
struct MockState {
    tip: ChainTip,
    l1_fee_rate_sat_vb: u64,
    vtxos: HashMap<OutPoint, MockVtxoEntry>,
    tx_counter: u64,
    swept_txids: Vec<String>,
}

/// Deterministic regtest/in-memory [`ArkBackend`] for offline testing in Milestone 1.
pub struct MockArkBackend {
    state: RwLock<MockState>,
}

impl MockArkBackend {
    pub fn new(initial_height: u32, initial_unix_time: i64, l1_fee_rate_sat_vb: u64) -> Self {
        Self {
            state: RwLock::new(MockState {
                tip: ChainTip {
                    height: initial_height,
                    unix_time: initial_unix_time,
                },
                l1_fee_rate_sat_vb,
                vtxos: HashMap::new(),
                tx_counter: 0,
                swept_txids: Vec::new(),
            }),
        }
    }

    pub fn set_chain_tip(&self, height: u32, unix_time: i64) {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        guard.tip = ChainTip { height, unix_time };
    }

    pub fn advance_blocks(&self, blocks: u32, seconds_elapsed: i64) {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        guard.tip.height = guard.tip.height.saturating_add(blocks);
        guard.tip.unix_time = guard.tip.unix_time.saturating_add(seconds_elapsed);
    }

    pub fn set_l1_fee_rate(&self, sat_vb: u64) {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        guard.l1_fee_rate_sat_vb = sat_vb;
    }

    pub fn fund_session_vtxo(
        &self,
        session_id: SessionId,
        amount_sats: u64,
        policy_lock_hex: String,
        expiry_height: u32,
    ) -> DiscoveredVtxo {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        guard.tx_counter += 1;
        let outpoint = deterministic_outpoint("fund", guard.tx_counter, 0);
        let vtxo = DiscoveredVtxo {
            outpoint,
            amount_sats,
            policy_lock_hex,
            anchor_height: guard.tip.height,
            expiry_height,
        };
        guard.vtxos.insert(
            outpoint,
            MockVtxoEntry {
                session_id,
                vtxo: vtxo.clone(),
                spent: false,
            },
        );
        vtxo
    }

    pub fn swept_txids(&self) -> Vec<String> {
        let guard = self.state.read().expect("mock backend lock poisoned");
        guard.swept_txids.clone()
    }
}

fn deterministic_txid(tag: &str, nonce: u64) -> Txid {
    let mut hasher = Sha256::new();
    hasher.update(b"arkgate:mock_tx:");
    hasher.update(tag.as_bytes());
    hasher.update(nonce.to_be_bytes());
    let first: [u8; 32] = hasher.finalize().into();
    Txid::from_raw_hash(sha256d::Hash::hash(&first))
}

fn deterministic_outpoint(tag: &str, nonce: u64, vout: u32) -> OutPoint {
    OutPoint {
        txid: deterministic_txid(tag, nonce),
        vout,
    }
}

#[async_trait]
impl ArkBackend for MockArkBackend {
    async fn chain_tip(&self) -> Result<ChainTip, BackendError> {
        let guard = self
            .state
            .read()
            .map_err(|_| BackendError::Internal("lock poisoned".into()))?;
        Ok(guard.tip)
    }

    async fn estimate_l1_fee_rate(&self) -> Result<u64, BackendError> {
        let guard = self
            .state
            .read()
            .map_err(|_| BackendError::Internal("lock poisoned".into()))?;
        Ok(guard.l1_fee_rate_sat_vb)
    }

    async fn funding_address(&self) -> Result<String, BackendError> {
        Ok("ark1mockfundingaddress0000000000000000000000000000000000000000".to_string())
    }

    async fn list_session_vtxos(
        &self,
        session_id: &SessionId,
        policy_lock_hex: &str,
    ) -> Result<Vec<DiscoveredVtxo>, BackendError> {
        let guard = self
            .state
            .read()
            .map_err(|_| BackendError::Internal("lock poisoned".into()))?;
        Ok(guard
            .vtxos
            .values()
            .filter(|entry| {
                !entry.spent
                    && &entry.session_id == session_id
                    && entry.vtxo.policy_lock_hex == policy_lock_hex
            })
            .map(|entry| entry.vtxo.clone())
            .collect())
    }

    async fn submit_arkoor_tx(
        &self,
        submission: ArkoorSubmission,
    ) -> Result<ArkoorReceipt, BackendError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BackendError::Internal("lock poisoned".into()))?;

        let tip_height = guard.tip.height;
        let (anchor_height, expiry_height) = {
            let entry = guard
                .vtxos
                .get_mut(&submission.input_outpoint)
                .ok_or_else(|| {
                    BackendError::VtxoNotFound(submission.input_outpoint.to_string())
                })?;

            if entry.spent {
                return Err(BackendError::TxRejected(format!(
                    "vTXO {} already spent",
                    submission.input_outpoint
                )));
            }

            if entry.vtxo.policy_lock_hex != submission.policy_lock_hex {
                return Err(BackendError::TxRejected(
                    "input vTXO policy lock mismatch".to_string(),
                ));
            }

            let expected_total = submission
                .requested_sats
                .saturating_add(submission.fee_sats)
                .saturating_add(submission.change_sats);
            if entry.vtxo.amount_sats != expected_total {
                return Err(BackendError::TxRejected(
                    "arkoor tx outputs do not match input vTXO value".to_string(),
                ));
            }

            entry.spent = true;
            (tip_height, entry.vtxo.expiry_height)
        };

        guard.tx_counter += 1;
        let tx_hash_bytes = Sha256::digest(
            format!(
                "arkoor:{}:{}:{}",
                submission.input_outpoint, submission.tx_digest_hex, guard.tx_counter
            )
            .as_bytes(),
        );
        let arkoor_txid = bytes_to_hex(&tx_hash_bytes);

        let change_vtxo = if submission.change_sats > 0 {
            let change_outpoint = deterministic_outpoint("arkoor_change", guard.tx_counter, 1);
            let discovered = DiscoveredVtxo {
                outpoint: change_outpoint,
                amount_sats: submission.change_sats,
                policy_lock_hex: submission.policy_lock_hex.clone(),
                anchor_height,
                expiry_height,
            };
            guard.vtxos.insert(
                change_outpoint,
                MockVtxoEntry {
                    session_id: submission.session_id,
                    vtxo: discovered.clone(),
                    spent: false,
                },
            );
            Some(discovered)
        } else {
            None
        };

        Ok(ArkoorReceipt {
            arkoor_txid,
            change_vtxo,
        })
    }

    async fn broadcast_recovery_sweep(
        &self,
        submission: RecoverySweepSubmission,
    ) -> Result<RecoverySweepReceipt, BackendError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BackendError::Internal("lock poisoned".into()))?;

        let entry = guard
            .vtxos
            .get_mut(&submission.input_outpoint)
            .ok_or_else(|| BackendError::VtxoNotFound(submission.input_outpoint.to_string()))?;

        if entry.spent {
            return Err(BackendError::TxRejected(format!(
                "vTXO {} already spent",
                submission.input_outpoint
            )));
        }

        entry.spent = true;
        guard.tx_counter += 1;
        let sweep_txid = bytes_to_hex(&Sha256::digest(
            format!(
                "sweep:{}:{}:{}",
                submission.input_outpoint, submission.sweep_digest_hex, guard.tx_counter
            )
            .as_bytes(),
        ));
        guard.swept_txids.push(sweep_txid.clone());

        Ok(RecoverySweepReceipt {
            sweep_txid,
            broadcast_height: guard.tip.height,
        })
    }
}
