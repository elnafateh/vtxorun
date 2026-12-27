use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{OutPoint, Txid};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

use crate::backend::{
    ArkBackend, ArkoorReceipt, ArkoorSubmission, ChainTip, DiscoveredVtxo, FundingAddress,
    RecoverySweepReceipt, RecoverySweepSubmission,
};
use crate::error::BackendError;
use crate::types::{bytes_to_hex, RefreshConflict, SessionId};

#[derive(Debug, Clone)]
struct MockVtxoEntry {
    owner_session: Option<SessionId>,
    funding_address: Option<String>,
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
    funding_addresses: HashMap<SessionId, FundingAddress>,
    next_key_index: u32,
    pending_refresh_inputs: HashMap<OutPoint, RefreshConflict>,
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
                funding_addresses: HashMap::new(),
                next_key_index: 0,
                pending_refresh_inputs: HashMap::new(),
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

    /// Allocates (or returns the already allocated) deterministic funding address for a session.
    pub fn allocate_mock_funding_address(&self, session_id: SessionId) -> FundingAddress {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        ensure_funding_locked(&mut guard, &session_id)
    }

    pub fn fund_session_vtxo(
        &self,
        session_id: SessionId,
        amount_sats: u64,
        policy_lock_hex: String,
        expiry_height: u32,
    ) -> DiscoveredVtxo {
        self.fund_session_vtxo_with_options(
            session_id,
            amount_sats,
            policy_lock_hex,
            expiry_height,
            0,
        )
    }

    pub fn fund_session_vtxo_with_options(
        &self,
        session_id: SessionId,
        amount_sats: u64,
        policy_lock_hex: String,
        expiry_height: u32,
        exit_depth: u16,
    ) -> DiscoveredVtxo {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        let funding = ensure_funding_locked(&mut guard, &session_id);
        let outpoint = next_outpoint(&mut guard, "fund");
        let vtxo = DiscoveredVtxo {
            outpoint,
            amount_sats,
            policy_lock_hex,
            anchor_height: guard.tip.height,
            expiry_height,
            exit_depth,
            user_pubkey: funding.user_pubkey,
        };
        guard.vtxos.insert(
            outpoint,
            MockVtxoEntry {
                owner_session: Some(session_id),
                funding_address: Some(funding.address),
                vtxo: vtxo.clone(),
                spent: false,
            },
        );
        vtxo
    }

    /// Inserts a wallet vTXO not necessarily associated with any session funding address.
    pub fn fund_wallet_vtxo(
        &self,
        owner_session: Option<SessionId>,
        funding_address: Option<String>,
        user_pubkey: PublicKey,
        amount_sats: u64,
        policy_lock_hex: String,
        expiry_height: u32,
        exit_depth: u16,
    ) -> DiscoveredVtxo {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        let outpoint = next_outpoint(&mut guard, "fund");
        let vtxo = DiscoveredVtxo {
            outpoint,
            amount_sats,
            policy_lock_hex,
            anchor_height: guard.tip.height,
            expiry_height,
            exit_depth,
            user_pubkey,
        };
        guard.vtxos.insert(
            outpoint,
            MockVtxoEntry {
                owner_session,
                funding_address,
                vtxo: vtxo.clone(),
                spent: false,
            },
        );
        vtxo
    }

    /// Simulates a Bark refresh replacing a wallet outpoint with a new one.
    pub fn simulate_refresh_replace(&self, outpoint: OutPoint) -> Option<DiscoveredVtxo> {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        let old = guard.vtxos.remove(&outpoint)?;
        let new_outpoint = next_outpoint(&mut guard, "refresh");
        let mut vtxo = old.vtxo;
        vtxo.outpoint = new_outpoint;
        vtxo.expiry_height = vtxo.expiry_height.saturating_add(1);
        guard.vtxos.insert(
            new_outpoint,
            MockVtxoEntry {
                owner_session: old.owner_session,
                funding_address: old.funding_address,
                vtxo: vtxo.clone(),
                spent: false,
            },
        );
        Some(vtxo)
    }

    pub fn swept_txids(&self) -> Vec<String> {
        let guard = self.state.read().expect("mock backend lock poisoned");
        guard.swept_txids.clone()
    }

    pub fn spent_outpoints(&self) -> Vec<OutPoint> {
        let guard = self.state.read().expect("mock backend lock poisoned");
        guard
            .vtxos
            .values()
            .filter(|entry| entry.spent)
            .map(|entry| entry.vtxo.outpoint)
            .collect()
    }

    pub fn funding_address_for_session(&self, session_id: &SessionId) -> Option<FundingAddress> {
        let guard = self.state.read().expect("mock backend lock poisoned");
        guard.funding_addresses.get(session_id).cloned()
    }

    pub fn allocated_key_index_count(&self) -> u32 {
        let guard = self.state.read().expect("mock backend lock poisoned");
        guard.next_key_index
    }

    /// Simulates a Bark pending refresh/non-interactive round holding an input outpoint.
    pub fn mark_pending_refresh_input(
        &self,
        outpoint: OutPoint,
        round_id: Option<String>,
        movement_id: Option<String>,
        state: Option<String>,
    ) -> RefreshConflict {
        let conflict = RefreshConflict {
            outpoint,
            reason: "PENDING_REFRESH_ROUND".to_string(),
            round_id,
            movement_id,
            state,
        };
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        guard
            .pending_refresh_inputs
            .insert(outpoint, conflict.clone());
        conflict
    }

    pub fn clear_pending_refresh_input(&self, outpoint: OutPoint) {
        let mut guard = self.state.write().expect("mock backend lock poisoned");
        guard.pending_refresh_inputs.remove(&outpoint);
    }

    pub fn pending_refresh_conflicts(&self) -> Vec<RefreshConflict> {
        let guard = self.state.read().expect("mock backend lock poisoned");
        let mut out: Vec<_> = guard.pending_refresh_inputs.values().cloned().collect();
        out.sort_by_key(|c| c.outpoint.to_string());
        out
    }
}

fn mock_pubkey_for_index(index: u32) -> PublicKey {
    let mut bytes = [0u8; 32];
    bytes[0] = 0x42;
    bytes[28..32].copy_from_slice(&index.to_be_bytes());
    bytes[31] |= 1;
    let sk = SecretKey::from_slice(&bytes).expect("mock funding key is valid");
    let secp = Secp256k1::new();
    PublicKey::from_secret_key(&secp, &sk)
}

fn ensure_funding_locked(state: &mut MockState, session_id: &SessionId) -> FundingAddress {
    if let Some(existing) = state.funding_addresses.get(session_id) {
        return existing.clone();
    }
    let key_index = state.next_key_index;
    state.next_key_index = state.next_key_index.saturating_add(1);
    let funding = FundingAddress {
        address: format!("ark1mockfundingaddress{:048}", key_index),
        key_index,
        user_pubkey: mock_pubkey_for_index(key_index),
    };
    state
        .funding_addresses
        .insert(session_id.clone(), funding.clone());
    funding
}

fn next_outpoint(state: &mut MockState, tag: &str) -> OutPoint {
    state.tx_counter += 1;
    deterministic_outpoint(tag, state.tx_counter, 0)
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

    async fn allocate_funding_address(
        &self,
        session_id: &SessionId,
    ) -> Result<FundingAddress, BackendError> {
        Ok(self.allocate_mock_funding_address(session_id.clone()))
    }

    async fn list_funding_vtxos(
        &self,
        _session_id: &SessionId,
        funding_address: &str,
        _policy_lock_hex: &str,
        user_pubkey: &PublicKey,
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
                    && entry.funding_address.as_deref() == Some(funding_address)
                    && &entry.vtxo.user_pubkey == user_pubkey
            })
            .map(|entry| entry.vtxo.clone())
            .collect())
    }

    async fn list_wallet_outpoints(&self) -> Result<Option<Vec<OutPoint>>, BackendError> {
        let guard = self
            .state
            .read()
            .map_err(|_| BackendError::Internal("lock poisoned".into()))?;
        Ok(Some(
            guard
                .vtxos
                .values()
                .filter(|entry| !entry.spent)
                .map(|entry| entry.vtxo.outpoint)
                .collect(),
        ))
    }

    async fn list_pending_refresh_inputs(&self) -> Result<Vec<RefreshConflict>, BackendError> {
        Ok(self.pending_refresh_conflicts())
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
                    && entry.owner_session.as_ref() == Some(session_id)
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
        let (anchor_height, expiry_height, owner_session, funding_address, user_pubkey, exit_depth) = {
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
            (
                tip_height,
                entry.vtxo.expiry_height,
                entry.owner_session.clone(),
                entry.funding_address.clone(),
                entry.vtxo.user_pubkey,
                entry.vtxo.exit_depth,
            )
        };

        let change_outpoint = if submission.change_sats > 0 {
            Some(next_outpoint(&mut guard, "arkoor_change"))
        } else {
            None
        };
        let tx_hash_bytes = Sha256::digest(
            format!(
                "arkoor:{}:{}:{}",
                submission.input_outpoint, submission.tx_digest_hex, guard.tx_counter
            )
            .as_bytes(),
        );
        let arkoor_txid = bytes_to_hex(&tx_hash_bytes);

        let change_vtxo = if let Some(change_outpoint) = change_outpoint {
            let discovered = DiscoveredVtxo {
                outpoint: change_outpoint,
                amount_sats: submission.change_sats,
                policy_lock_hex: submission.policy_lock_hex.clone(),
                anchor_height,
                expiry_height,
                exit_depth,
                user_pubkey,
            };
            guard.vtxos.insert(
                change_outpoint,
                MockVtxoEntry {
                    owner_session,
                    funding_address,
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
