use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::{Network, OutPoint, Txid};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

use crate::backend::{
    ArkoorSendReceipt, ChainTip, ConsolidationReceipt, LightningPayReceipt, RecoveryDrainReceipt,
    SessionRecoveryAuth, SessionWallet, SessionWalletProvider, WalletMovementSummary,
};
use crate::error::BackendError;
use crate::kdf::{derive_session_bark_seed, validate_session_id_for_path};
use crate::types::{
    bytes_to_hex, Destination, LightningPaymentStatus, OnchainCpfpInfo, PendingRoundSummary,
    RecoveryMode, RecoveryStatus, SessionId, WalletBalance, WalletExitSummary, WalletVtxoSummary,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MockVtxoBucket {
    Spendable,
    NeedsRefresh,
    PendingBoard,
    PendingInRound,
    PendingOffboard,
    PendingLightning,
    Exiting { claimable_at_height: u32, needs_cpfp: bool },
    Spent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockLightningOutcome {
    Paid,
    Pending,
    FailRevoked,
}

#[derive(Debug, Clone)]
struct MockLightningEntry {
    payment_hash_hex: String,
    preimage_hex: Option<String>,
    invoice_amount_sats: u64,
    fee_sats: u64,
    status: LightningPaymentStatus,
    movement_id: String,
    locked_outpoints: Vec<OutPoint>,
}

#[derive(Debug, Clone)]
struct MockVtxo {
    outpoint: OutPoint,
    amount_sats: u64,
    expiry_height: u32,
    exit_depth: u16,
    user_pubkey: PublicKey,
    bucket: MockVtxoBucket,
}

#[derive(Debug, Clone)]
struct MockPendingRound {
    round_id: String,
    flow_kind: String,
    scheduled_height: Option<u32>,
    inputs: Vec<OutPoint>,
    fee_sats: u64,
}

#[derive(Debug)]
struct MockSessionWalletState {
    session_id: SessionId,
    funding_address: String,
    key_counter: u32,
    tx_counter: u64,
    movement_counter: u64,
    vtxos: Vec<MockVtxo>,
    pending_rounds: Vec<MockPendingRound>,
    movements: Vec<WalletMovementSummary>,
    swept_txids: Vec<String>,
    fail_next_send: bool,
    fail_next_offboard: bool,
    park_next_offboard: bool,
    offboard_unavailable: bool,
    unilateral_exit_delay_blocks: u32,
    cpfp_required_for_exit: bool,
    lightning_fee_sats: u64,
    next_lightning_outcome: MockLightningOutcome,
    lightning_payments: HashMap<String, MockLightningEntry>,
}

impl MockSessionWalletState {
    fn new(session_id: SessionId, master_seed: &[u8; 64], network: Network) -> Self {
        let seed = derive_session_bark_seed(master_seed, network, &session_id)
            .unwrap_or([0x42u8; 64]);
        let prefix = match network {
            Network::Bitcoin => "ark1",
            _ => "tark1",
        };
        let funding_address = format!("{prefix}mock{}", bytes_to_hex(&seed[..24]));
        Self {
            session_id,
            funding_address,
            key_counter: 0,
            tx_counter: 0,
            movement_counter: 0,
            vtxos: Vec::new(),
            pending_rounds: Vec::new(),
            movements: Vec::new(),
            swept_txids: Vec::new(),
            fail_next_send: false,
            fail_next_offboard: false,
            park_next_offboard: false,
            offboard_unavailable: false,
            unilateral_exit_delay_blocks: 0,
            cpfp_required_for_exit: false,
            lightning_fee_sats: 3,
            next_lightning_outcome: MockLightningOutcome::Paid,
            lightning_payments: HashMap::new(),
        }
    }

    fn next_pubkey(&mut self) -> PublicKey {
        self.key_counter = self.key_counter.saturating_add(1);
        let mut hasher = Sha256::new();
        hasher.update(b"vtxorun:mock_vtxo_key:");
        hasher.update(self.session_id.0.as_bytes());
        hasher.update(self.key_counter.to_be_bytes());
        let mut bytes: [u8; 32] = hasher.finalize().into();
        bytes[0] = (bytes[0] & 0x7f) | 0x01;
        let sk = SecretKey::from_slice(&bytes).expect("mock key is valid");
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(&secp, &sk)
    }

    fn next_outpoint(&mut self, tag: &str) -> OutPoint {
        self.tx_counter = self.tx_counter.saturating_add(1);
        let mut hasher = Sha256::new();
        hasher.update(b"vtxorun:mock_outpoint:");
        hasher.update(self.session_id.0.as_bytes());
        hasher.update(tag.as_bytes());
        hasher.update(self.tx_counter.to_be_bytes());
        let first: [u8; 32] = hasher.finalize().into();
        OutPoint {
            txid: Txid::from_raw_hash(sha256d::Hash::hash(&first)),
            vout: 0,
        }
    }

    fn next_txid_hex(&mut self, tag: &str) -> String {
        self.tx_counter = self.tx_counter.saturating_add(1);
        let mut hasher = Sha256::new();
        hasher.update(b"vtxorun:mock_txid:");
        hasher.update(self.session_id.0.as_bytes());
        hasher.update(tag.as_bytes());
        hasher.update(self.tx_counter.to_be_bytes());
        bytes_to_hex(&hasher.finalize())
    }

    fn balance(&self) -> WalletBalance {
        let mut bal = WalletBalance::default();
        for v in &self.vtxos {
            match v.bucket {
                MockVtxoBucket::Spendable => {
                    bal.spendable_sats = bal.spendable_sats.saturating_add(v.amount_sats);
                }
                MockVtxoBucket::NeedsRefresh => {
                    bal.needs_refresh_sats = bal.needs_refresh_sats.saturating_add(v.amount_sats);
                }
                MockVtxoBucket::PendingBoard => {
                    bal.pending_board_sats = bal.pending_board_sats.saturating_add(v.amount_sats);
                }
                MockVtxoBucket::PendingInRound => {
                    bal.pending_in_round_sats =
                        bal.pending_in_round_sats.saturating_add(v.amount_sats);
                }
                MockVtxoBucket::PendingOffboard => {
                    bal.pending_offboard_sats =
                        bal.pending_offboard_sats.saturating_add(v.amount_sats);
                }
                MockVtxoBucket::PendingLightning => {
                    bal.pending_lightning_sats =
                        bal.pending_lightning_sats.saturating_add(v.amount_sats);
                }
                MockVtxoBucket::Exiting { needs_cpfp, .. } => {
                    if needs_cpfp {
                        // Mirrors Bark 0.9.1: before CPFP broadcast, vTXO stays in `spendable`.
                        bal.spendable_sats = bal.spendable_sats.saturating_add(v.amount_sats);
                    } else {
                        bal.pending_exit_sats = bal.pending_exit_sats.saturating_add(v.amount_sats);
                    }
                }
                MockVtxoBucket::Spent => {}
            }
        }
        bal
    }
}

#[derive(Debug)]
struct MockGlobalState {
    network: Network,
    master_seed: [u8; 64],
    tip: ChainTip,
    l1_fee_rate_sat_vb: u64,
    wallets: HashMap<SessionId, Arc<RwLock<MockSessionWalletState>>>,
    open_wallets: HashSet<SessionId>,
    default_offboard_unavailable: bool,
    default_unilateral_exit_delay_blocks: u32,
}

/// Deterministic per-session mock implementation of [`SessionWalletProvider`].
///
/// Supports simulating isolated per-session wallets, pessimistic pending boards,
/// online/offline refresh pubkey rotation & multi-input consolidation, multi-input
/// arkoor spends, cooperative offboards, unilateral exit maturation, and wallet unload.
pub struct MockWalletProvider {
    state: Arc<RwLock<MockGlobalState>>,
}

impl MockWalletProvider {
    pub fn new(initial_height: u32, initial_unix_time: i64, l1_fee_rate_sat_vb: u64) -> Self {
        Self::with_network(
            Network::Signet,
            [0x55u8; 64],
            initial_height,
            initial_unix_time,
            l1_fee_rate_sat_vb,
        )
    }

    pub fn with_network(
        network: Network,
        master_seed: [u8; 64],
        initial_height: u32,
        initial_unix_time: i64,
        l1_fee_rate_sat_vb: u64,
    ) -> Self {
        Self {
            state: Arc::new(RwLock::new(MockGlobalState {
                network,
                master_seed,
                tip: ChainTip {
                    height: initial_height,
                    unix_time: initial_unix_time,
                },
                l1_fee_rate_sat_vb,
                wallets: HashMap::new(),
                open_wallets: HashSet::new(),
                default_offboard_unavailable: false,
                default_unilateral_exit_delay_blocks: 0,
            })),
        }
    }

    pub fn set_chain_tip(&self, height: u32, unix_time: i64) {
        let mut guard = self.state.write().expect("mock lock poisoned");
        guard.tip = ChainTip { height, unix_time };
    }

    pub fn advance_blocks(&self, blocks: u32, seconds_elapsed: i64) {
        let mut guard = self.state.write().expect("mock lock poisoned");
        guard.tip.height = guard.tip.height.saturating_add(blocks);
        guard.tip.unix_time = guard.tip.unix_time.saturating_add(seconds_elapsed);
    }

    pub fn set_l1_fee_rate(&self, sat_vb: u64) {
        let mut guard = self.state.write().expect("mock lock poisoned");
        guard.l1_fee_rate_sat_vb = sat_vb;
    }

    pub fn set_default_offboard_unavailable(&self, unavailable: bool) {
        let mut guard = self.state.write().expect("mock lock poisoned");
        guard.default_offboard_unavailable = unavailable;
    }

    pub fn set_default_unilateral_exit_delay_blocks(&self, blocks: u32) {
        let mut guard = self.state.write().expect("mock lock poisoned");
        guard.default_unilateral_exit_delay_blocks = blocks;
    }

    fn ensure_wallet_state(
        &self,
        session_id: &SessionId,
    ) -> Arc<RwLock<MockSessionWalletState>> {
        let mut guard = self.state.write().expect("mock lock poisoned");
        let network = guard.network;
        let master_seed = guard.master_seed;
        let offboard_unavailable = guard.default_offboard_unavailable;
        let exit_delay = guard.default_unilateral_exit_delay_blocks;
        Arc::clone(guard.wallets.entry(session_id.clone()).or_insert_with(|| {
            let mut ws = MockSessionWalletState::new(session_id.clone(), &master_seed, network);
            ws.offboard_unavailable = offboard_unavailable;
            ws.unilateral_exit_delay_blocks = exit_delay;
            Arc::new(RwLock::new(ws))
        }))
    }

    /// Funds a confirmed, spendable vTXO directly into `session_id`'s isolated wallet.
    pub fn fund_spendable(
        &self,
        session_id: &SessionId,
        amount_sats: u64,
        expiry_height: u32,
    ) -> OutPoint {
        self.fund_spendable_with_depth(session_id, amount_sats, expiry_height, 0)
    }

    /// Funds a confirmed, spendable vTXO with an explicit `exit_depth` (useful for consolidation tests).
    pub fn fund_spendable_with_depth(
        &self,
        session_id: &SessionId,
        amount_sats: u64,
        expiry_height: u32,
        exit_depth: u16,
    ) -> OutPoint {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let outpoint = guard.next_outpoint("fund");
        let user_pubkey = guard.next_pubkey();
        guard.vtxos.push(MockVtxo {
            outpoint,
            amount_sats,
            expiry_height,
            exit_depth,
            user_pubkey,
            bucket: MockVtxoBucket::Spendable,
        });
        outpoint
    }

    /// Registers a pending round summary on `session_id` without locking `Spendable` vTXOs
    /// (mirrors Bark 0.9.1's `delegated-pending` window before ASP lock, or future expiry auto-refresh).
    pub fn add_pending_round(
        &self,
        session_id: &SessionId,
        round_id: impl Into<String>,
        flow_kind: impl Into<String>,
        scheduled_height: Option<u32>,
    ) {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let inputs = guard
            .vtxos
            .iter()
            .filter(|v| v.bucket == MockVtxoBucket::Spendable)
            .map(|v| v.outpoint)
            .collect();
        guard.pending_rounds.push(MockPendingRound {
            round_id: round_id.into(),
            flow_kind: flow_kind.into(),
            scheduled_height,
            inputs,
            fee_sats: 0,
        });
    }

    /// Funds an unconfirmed pending board (NOT spendable until confirmed).
    pub fn fund_pending_board(
        &self,
        session_id: &SessionId,
        amount_sats: u64,
        expiry_height: u32,
    ) -> OutPoint {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let outpoint = guard.next_outpoint("board");
        let user_pubkey = guard.next_pubkey();
        guard.vtxos.push(MockVtxo {
            outpoint,
            amount_sats,
            expiry_height,
            exit_depth: 0,
            user_pubkey,
            bucket: MockVtxoBucket::PendingBoard,
        });
        outpoint
    }

    /// Confirms all pending boards in `session_id`'s wallet into spendable vTXOs.
    pub fn confirm_pending_boards(&self, session_id: &SessionId) {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        for v in &mut guard.vtxos {
            if v.bucket == MockVtxoBucket::PendingBoard {
                v.bucket = MockVtxoBucket::Spendable;
            }
        }
    }

    /// Funds a vTXO that requires refresh before arkoor spend (`needs_refresh`).
    pub fn fund_needs_refresh(
        &self,
        session_id: &SessionId,
        amount_sats: u64,
        expiry_height: u32,
    ) -> OutPoint {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let outpoint = guard.next_outpoint("needs_refresh");
        let user_pubkey = guard.next_pubkey();
        guard.vtxos.push(MockVtxo {
            outpoint,
            amount_sats,
            expiry_height,
            exit_depth: 6,
            user_pubkey,
            bucket: MockVtxoBucket::NeedsRefresh,
        });
        outpoint
    }

    /// Simulates a pending delegated/interactive Bark refresh round locking all spendable
    /// and needs_refresh vTXOs of `session_id` into `pending_in_round`.
    pub fn start_pending_refresh_round(
        &self,
        session_id: &SessionId,
        flow_kind: &str,
        scheduled_height: Option<u32>,
        fee_sats: u64,
    ) -> String {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let mut inputs = Vec::new();
        for v in &mut guard.vtxos {
            if matches!(
                v.bucket,
                MockVtxoBucket::Spendable | MockVtxoBucket::NeedsRefresh
            ) {
                v.bucket = MockVtxoBucket::PendingInRound;
                inputs.push(v.outpoint);
            }
        }
        let round_id = format!("round-{}", guard.tx_counter + 1);
        guard.tx_counter += 1;
        guard.pending_rounds.push(MockPendingRound {
            round_id: round_id.clone(),
            flow_kind: flow_kind.to_string(),
            scheduled_height,
            inputs,
            fee_sats,
        });
        round_id
    }

    /// Completes all pending refresh rounds for `session_id`, consolidating inputs into ONE
    /// new vTXO under a brand-new synthetic/HD pubkey and extended expiry height.
    pub fn complete_pending_refresh_rounds(
        &self,
        session_id: &SessionId,
        new_expiry_height: u32,
    ) -> Option<(OutPoint, PublicKey)> {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let rounds = std::mem::take(&mut guard.pending_rounds);
        if rounds.is_empty() {
            return None;
        }
        let mut last = None;
        for round in rounds {
            let mut total_in = 0u64;
            for v in &mut guard.vtxos {
                if round.inputs.contains(&v.outpoint) {
                    total_in = total_in.saturating_add(v.amount_sats);
                    v.bucket = MockVtxoBucket::Spent;
                }
            }
            let out_sats = total_in.saturating_sub(round.fee_sats);
            if out_sats > 0 {
                let new_outpoint = guard.next_outpoint("refresh_out");
                let new_pubkey = guard.next_pubkey();
                guard.vtxos.push(MockVtxo {
                    outpoint: new_outpoint,
                    amount_sats: out_sats,
                    expiry_height: new_expiry_height,
                    exit_depth: 0,
                    user_pubkey: new_pubkey,
                    bucket: MockVtxoBucket::Spendable,
                });
                last = Some((new_outpoint, new_pubkey));
            }
        }
        last
    }

    /// Convenience: runs a full Bark-style refresh (consolidate + rotate pubkey) in one step.
    pub fn simulate_refresh_round(
        &self,
        session_id: &SessionId,
        fee_sats: u64,
        new_expiry_height: u32,
    ) -> Option<(OutPoint, PublicKey)> {
        self.start_pending_refresh_round(session_id, "delegated-pending", None, fee_sats);
        self.complete_pending_refresh_rounds(session_id, new_expiry_height)
    }

    pub fn set_fail_next_send(&self, session_id: &SessionId, fail: bool) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write().expect("wallet lock poisoned").fail_next_send = fail;
    }

    pub fn set_offboard_unavailable(&self, session_id: &SessionId, unavailable: bool) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write().expect("wallet lock poisoned").offboard_unavailable = unavailable;
    }

    pub fn set_fail_next_offboard(&self, session_id: &SessionId, fail: bool) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write().expect("wallet lock poisoned").fail_next_offboard = fail;
    }

    /// Simulates Bark parking an Offboard action checkpoint (locking vTXOs in `pending_offboard`)
    /// when PrepareOffboard times out transiently.
    pub fn set_park_next_offboard(&self, session_id: &SessionId, park: bool) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write().expect("wallet lock poisoned").park_next_offboard = park;
    }

    pub fn set_cpfp_required_for_exit(&self, session_id: &SessionId, required: bool) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write()
            .expect("wallet lock poisoned")
            .cpfp_required_for_exit = required;
    }

    pub fn set_unilateral_exit_delay_blocks(&self, session_id: &SessionId, blocks: u32) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write()
            .expect("wallet lock poisoned")
            .unilateral_exit_delay_blocks = blocks;
    }

    pub fn set_lightning_fee_sats(&self, session_id: &SessionId, fee_sats: u64) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write().expect("wallet lock poisoned").lightning_fee_sats = fee_sats;
    }

    pub fn set_next_lightning_outcome(
        &self,
        session_id: &SessionId,
        outcome: MockLightningOutcome,
    ) {
        let ws = self.ensure_wallet_state(session_id);
        ws.write()
            .expect("wallet lock poisoned")
            .next_lightning_outcome = outcome;
    }

    /// Settles a pending mock Lightning payment with a deterministic preimage (returns preimage_hex).
    pub fn settle_pending_lightning(
        &self,
        session_id: &SessionId,
        payment_hash_hex: &str,
        preimage_hex: String,
    ) {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let key = payment_hash_hex.to_ascii_lowercase();
        let Some(entry) = guard.lightning_payments.get_mut(&key) else {
            return;
        };
        let locked = entry.locked_outpoints.clone();
        let total_cost = entry.invoice_amount_sats.saturating_add(entry.fee_sats);
        entry.status = LightningPaymentStatus::Paid;
        entry.preimage_hex = Some(preimage_hex);

        let mut total_in = 0u64;
        let mut max_expiry = 900_000u32;
        for v in &mut guard.vtxos {
            if locked.contains(&v.outpoint) {
                total_in = total_in.saturating_add(v.amount_sats);
                max_expiry = max_expiry.max(v.expiry_height);
                v.bucket = MockVtxoBucket::Spent;
            }
        }
        let change_sats = total_in.saturating_sub(total_cost);
        if change_sats > 0 {
            let change_outpoint = guard.next_outpoint("ln_change");
            let change_pubkey = guard.next_pubkey();
            guard.vtxos.push(MockVtxo {
                outpoint: change_outpoint,
                amount_sats: change_sats,
                expiry_height: max_expiry,
                exit_depth: 1,
                user_pubkey: change_pubkey,
                bucket: MockVtxoBucket::Spendable,
            });
        }
    }

    /// Fails a pending mock Lightning payment and revokes its locked HTLC vTXOs back to spendable.
    pub fn fail_and_revoke_pending_lightning(
        &self,
        session_id: &SessionId,
        payment_hash_hex: &str,
    ) {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let key = payment_hash_hex.to_ascii_lowercase();
        if let Some(entry) = guard.lightning_payments.remove(&key) {
            for v in &mut guard.vtxos {
                if entry.locked_outpoints.contains(&v.outpoint) {
                    v.bucket = MockVtxoBucket::Spendable;
                }
            }
        }
    }

    /// Injects an already-paid Lightning invoice directly into the mock wallet (crash-recovery tests).
    pub fn inject_paid_lightning(
        &self,
        session_id: &SessionId,
        payment_hash_hex: &str,
        preimage_hex: String,
        invoice_amount_sats: u64,
        fee_sats: u64,
    ) {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        let total_cost = invoice_amount_sats.saturating_add(fee_sats);
        let mut remaining = total_cost;
        let mut change_sats = 0u64;
        let mut expiry = 900_000u32;
        for v in &mut guard.vtxos {
            if v.bucket == MockVtxoBucket::Spendable && remaining > 0 {
                v.bucket = MockVtxoBucket::Spent;
                expiry = v.expiry_height;
                if v.amount_sats >= remaining {
                    change_sats = v.amount_sats - remaining;
                    remaining = 0;
                } else {
                    remaining -= v.amount_sats;
                }
            }
        }
        if change_sats > 0 {
            let outpoint = guard.next_outpoint("ln_change");
            let pubkey = guard.next_pubkey();
            guard.vtxos.push(MockVtxo {
                outpoint,
                amount_sats: change_sats,
                expiry_height: expiry,
                exit_depth: 1,
                user_pubkey: pubkey,
                bucket: MockVtxoBucket::Spendable,
            });
        }
        guard.movement_counter += 1;
        let movement_id = format!("mock:movement:{}", guard.movement_counter);
        guard.lightning_payments.insert(
            payment_hash_hex.to_ascii_lowercase(),
            MockLightningEntry {
                payment_hash_hex: payment_hash_hex.to_ascii_lowercase(),
                preimage_hex: Some(preimage_hex),
                invoice_amount_sats,
                fee_sats,
                status: LightningPaymentStatus::Paid,
                movement_id,
                locked_outpoints: Vec::new(),
            },
        );
    }

    pub fn swept_txids(&self, session_id: &SessionId) -> Vec<String> {
        let ws = self.ensure_wallet_state(session_id);
        let txids = ws.read().expect("wallet lock poisoned").swept_txids.clone();
        txids
    }

    pub fn all_swept_txids(&self) -> Vec<String> {
        let guard = self.state.read().expect("mock lock poisoned");
        let mut all = Vec::new();
        for ws in guard.wallets.values() {
            all.extend(ws.read().expect("wallet lock poisoned").swept_txids.clone());
        }
        all
    }

    pub fn open_wallet_count(&self) -> usize {
        self.state
            .read()
            .expect("mock lock poisoned")
            .open_wallets
            .len()
    }

    /// Injects a completed outgoing arkoor movement directly into the mock wallet (for crash-recovery tests).
    pub fn inject_completed_arkoor_movement(
        &self,
        session_id: &SessionId,
        destination: &Destination,
        amount_sats: u64,
    ) -> WalletMovementSummary {
        let ws = self.ensure_wallet_state(session_id);
        let mut guard = ws.write().expect("wallet lock poisoned");
        // Deduct from spendable vTXOs.
        let mut remaining = amount_sats;
        let mut change_sats = 0u64;
        let mut expiry = 900_000u32;
        for v in &mut guard.vtxos {
            if v.bucket == MockVtxoBucket::Spendable && remaining > 0 {
                v.bucket = MockVtxoBucket::Spent;
                expiry = v.expiry_height;
                if v.amount_sats >= remaining {
                    change_sats = v.amount_sats - remaining;
                    remaining = 0;
                } else {
                    remaining -= v.amount_sats;
                }
            }
        }
        if change_sats > 0 {
            let outpoint = guard.next_outpoint("arkoor_change");
            let pubkey = guard.next_pubkey();
            guard.vtxos.push(MockVtxo {
                outpoint,
                amount_sats: change_sats,
                expiry_height: expiry,
                exit_depth: 1,
                user_pubkey: pubkey,
                bucket: MockVtxoBucket::Spendable,
            });
        }
        guard.movement_counter += 1;
        let mid = guard.movement_counter;
        let txid = guard.next_txid_hex("arkoor");
        let summary = WalletMovementSummary {
            movement_id: mid,
            kind: "arkoor-send".to_string(),
            status: "successful".to_string(),
            destination: Some(destination.0.clone()),
            sent_sats: amount_sats,
            txid: Some(txid),
            payment_hash_hex: None,
        };
        guard.movements.push(summary.clone());
        summary
    }
}

struct MockSessionWallet {
    global: Arc<RwLock<MockGlobalState>>,
    wallet: Arc<RwLock<MockSessionWalletState>>,
}

fn execute_mock_lightning_send(
    guard: &mut MockSessionWalletState,
    payment_hash_hex: String,
    invoice_amount_sats: u64,
    dest_label: &str,
) -> Result<LightningPayReceipt, BackendError> {
    if let Some(existing) = guard.lightning_payments.get(&payment_hash_hex) {
        return Ok(LightningPayReceipt {
            status: existing.status,
            payment_hash_hex: existing.payment_hash_hex.clone(),
            preimage_hex: existing.preimage_hex.clone(),
            invoice_amount_sats: existing.invoice_amount_sats,
            fee_sats: existing.fee_sats,
            movement_id: Some(existing.movement_id.clone()),
        });
    }

    let fee_sats = guard.lightning_fee_sats;
    let total_needed = invoice_amount_sats.saturating_add(fee_sats);
    let outcome = guard.next_lightning_outcome;
    if outcome == MockLightningOutcome::FailRevoked {
        guard.next_lightning_outcome = MockLightningOutcome::Paid;
        return Err(BackendError::TxRejected(
            "simulated Lightning route failed and HTLCs revoked".to_string(),
        ));
    }

    let mut candidate_indices: Vec<usize> = guard
        .vtxos
        .iter()
        .enumerate()
        .filter(|(_, v)| v.bucket == MockVtxoBucket::Spendable)
        .map(|(idx, _)| idx)
        .collect();
    candidate_indices
        .sort_by_key(|&idx| (guard.vtxos[idx].expiry_height, guard.vtxos[idx].amount_sats));

    let mut selected = Vec::new();
    let mut total_in = 0u64;
    for idx in candidate_indices {
        selected.push(idx);
        total_in = total_in.saturating_add(guard.vtxos[idx].amount_sats);
        if total_in >= total_needed {
            break;
        }
    }
    if total_in < total_needed {
        return Err(BackendError::TxRejected(format!(
            "insufficient spendable balance for lightning: have {total_in}, need {total_needed}"
        )));
    }

    guard.movement_counter += 1;
    let mid = guard.movement_counter;
    let movement_id = format!("mock:movement:{mid}");

    match outcome {
        MockLightningOutcome::Pending => {
            guard.next_lightning_outcome = MockLightningOutcome::Paid;
            let mut locked_outpoints = Vec::new();
            for &idx in &selected {
                guard.vtxos[idx].bucket = MockVtxoBucket::PendingLightning;
                locked_outpoints.push(guard.vtxos[idx].outpoint);
            }
            let entry = MockLightningEntry {
                payment_hash_hex: payment_hash_hex.clone(),
                preimage_hex: None,
                invoice_amount_sats,
                fee_sats,
                status: LightningPaymentStatus::Pending,
                movement_id: movement_id.clone(),
                locked_outpoints,
            };
            guard
                .lightning_payments
                .insert(payment_hash_hex.clone(), entry);
            guard.movements.push(WalletMovementSummary {
                movement_id: mid,
                kind: "lightning-send".to_string(),
                status: "pending".to_string(),
                destination: Some(dest_label.to_string()),
                sent_sats: invoice_amount_sats,
                txid: Some(movement_id.clone()),
                payment_hash_hex: Some(payment_hash_hex.clone()),
            });
            Ok(LightningPayReceipt {
                status: LightningPaymentStatus::Pending,
                payment_hash_hex,
                preimage_hex: None,
                invoice_amount_sats,
                fee_sats,
                movement_id: Some(movement_id),
            })
        }
        MockLightningOutcome::Paid => {
            let mut max_expiry = 0u32;
            let mut max_depth = 0u16;
            for &idx in &selected {
                guard.vtxos[idx].bucket = MockVtxoBucket::Spent;
                max_expiry = max_expiry.max(guard.vtxos[idx].expiry_height);
                max_depth = max_depth.max(guard.vtxos[idx].exit_depth);
            }
            let change_sats = total_in - total_needed;
            if change_sats > 0 {
                let change_outpoint = guard.next_outpoint("ln_change");
                let change_pubkey = guard.next_pubkey();
                guard.vtxos.push(MockVtxo {
                    outpoint: change_outpoint,
                    amount_sats: change_sats,
                    expiry_height: max_expiry,
                    exit_depth: max_depth.saturating_add(1),
                    user_pubkey: change_pubkey,
                    bucket: MockVtxoBucket::Spendable,
                });
            }
            let preimage_bytes: [u8; 32] =
                Sha256::digest(format!("mock-preimage:{payment_hash_hex}").as_bytes()).into();
            let preimage_hex = bytes_to_hex(&preimage_bytes);
            let entry = MockLightningEntry {
                payment_hash_hex: payment_hash_hex.clone(),
                preimage_hex: Some(preimage_hex.clone()),
                invoice_amount_sats,
                fee_sats,
                status: LightningPaymentStatus::Paid,
                movement_id: movement_id.clone(),
                locked_outpoints: Vec::new(),
            };
            guard
                .lightning_payments
                .insert(payment_hash_hex.clone(), entry);
            guard.movements.push(WalletMovementSummary {
                movement_id: mid,
                kind: "lightning-send".to_string(),
                status: "successful".to_string(),
                destination: Some(dest_label.to_string()),
                sent_sats: invoice_amount_sats,
                txid: Some(movement_id.clone()),
                payment_hash_hex: Some(payment_hash_hex.clone()),
            });
            Ok(LightningPayReceipt {
                status: LightningPaymentStatus::Paid,
                payment_hash_hex,
                preimage_hex: Some(preimage_hex),
                invoice_amount_sats,
                fee_sats,
                movement_id: Some(movement_id),
            })
        }
        MockLightningOutcome::FailRevoked => unreachable!("handled above"),
    }
}

#[async_trait]
impl SessionWallet for MockSessionWallet {
    async fn funding_address(&self) -> Result<String, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        Ok(guard.funding_address.clone())
    }

    async fn sync(&self) -> Result<(), BackendError> {
        Ok(())
    }

    async fn balance(&self) -> Result<WalletBalance, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        Ok(guard.balance())
    }

    async fn list_vtxos(&self) -> Result<Vec<WalletVtxoSummary>, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        Ok(guard
            .vtxos
            .iter()
            .filter(|v| v.bucket != MockVtxoBucket::Spent)
            .map(|v| {
                let (state, needs_refresh) = match v.bucket {
                    MockVtxoBucket::Spendable => ("SPENDABLE", false),
                    MockVtxoBucket::NeedsRefresh => ("SPENDABLE", true),
                    MockVtxoBucket::PendingBoard => ("PENDING_BOARD", false),
                    MockVtxoBucket::PendingInRound
                    | MockVtxoBucket::PendingOffboard
                    | MockVtxoBucket::PendingLightning => ("LOCKED", false),
                    MockVtxoBucket::Exiting { needs_cpfp, .. } => {
                        if needs_cpfp {
                            ("SPENDABLE", false)
                        } else {
                            ("EXITED", false)
                        }
                    }
                    MockVtxoBucket::Spent => ("SPENT", false),
                };
                WalletVtxoSummary {
                    outpoint: v.outpoint,
                    amount_sats: v.amount_sats,
                    state: state.to_string(),
                    expiry_height: v.expiry_height,
                    exit_depth: v.exit_depth,
                    user_pubkey_hex: v.user_pubkey.to_string(),
                    needs_refresh,
                }
            })
            .collect())
    }

    async fn list_pending_rounds(&self) -> Result<Vec<PendingRoundSummary>, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        Ok(guard
            .pending_rounds
            .iter()
            .map(|r| PendingRoundSummary {
                round_id: r.round_id.clone(),
                flow_kind: r.flow_kind.clone(),
                scheduled_height: r.scheduled_height,
                input_outpoints: r.inputs.clone(),
                movement_id: None,
            })
            .collect())
    }

    async fn exit_summary(&self) -> Result<WalletExitSummary, BackendError> {
        let tip = self.chain_tip().await?;
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        let mut summary = WalletExitSummary::default();
        for v in &guard.vtxos {
            if let MockVtxoBucket::Exiting {
                claimable_at_height,
                needs_cpfp,
            } = v.bucket
            {
                summary.active_exits += 1;
                if needs_cpfp {
                    summary.exits_needing_cpfp += 1;
                } else if tip.height >= claimable_at_height {
                    summary.claimable_exits += 1;
                }
            }
        }
        Ok(summary)
    }

    async fn chain_tip(&self) -> Result<ChainTip, BackendError> {
        let guard = self
            .global
            .read()
            .map_err(|_| BackendError::Internal("global lock poisoned".into()))?;
        Ok(guard.tip)
    }

    async fn estimate_l1_fee_rate(&self) -> Result<u64, BackendError> {
        let guard = self
            .global
            .read()
            .map_err(|_| BackendError::Internal("global lock poisoned".into()))?;
        Ok(guard.l1_fee_rate_sat_vb)
    }

    async fn send_arkoor(
        &self,
        destination: &Destination,
        amount_sats: u64,
    ) -> Result<ArkoorSendReceipt, BackendError> {
        let mut guard = self
            .wallet
            .write()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        if guard.fail_next_send {
            guard.fail_next_send = false;
            return Err(BackendError::Unavailable(
                "simulated arkoor backend failure".to_string(),
            ));
        }

        // Native multi-input coin selection (soonest-expiring spendable vTXOs first).
        let mut candidate_indices: Vec<usize> = guard
            .vtxos
            .iter()
            .enumerate()
            .filter(|(_, v)| v.bucket == MockVtxoBucket::Spendable)
            .map(|(idx, _)| idx)
            .collect();
        candidate_indices.sort_by_key(|&idx| (guard.vtxos[idx].expiry_height, guard.vtxos[idx].amount_sats));

        let mut selected = Vec::new();
        let mut total_in = 0u64;
        for idx in candidate_indices {
            selected.push(idx);
            total_in = total_in.saturating_add(guard.vtxos[idx].amount_sats);
            if total_in >= amount_sats {
                break;
            }
        }
        if total_in < amount_sats {
            return Err(BackendError::TxRejected(format!(
                "insufficient spendable balance: have {total_in} sats, need {amount_sats} sats"
            )));
        }

        let mut max_expiry = 0u32;
        let mut max_depth = 0u16;
        for &idx in &selected {
            guard.vtxos[idx].bucket = MockVtxoBucket::Spent;
            max_expiry = max_expiry.max(guard.vtxos[idx].expiry_height);
            max_depth = max_depth.max(guard.vtxos[idx].exit_depth);
        }

        let change_sats = total_in - amount_sats;
        if change_sats > 0 {
            let change_outpoint = guard.next_outpoint("arkoor_change");
            let change_pubkey = guard.next_pubkey();
            guard.vtxos.push(MockVtxo {
                outpoint: change_outpoint,
                amount_sats: change_sats,
                expiry_height: max_expiry,
                exit_depth: max_depth.saturating_add(1),
                user_pubkey: change_pubkey,
                bucket: MockVtxoBucket::Spendable,
            });
        }

        guard.movement_counter += 1;
        let movement_id = guard.movement_counter;
        let arkoor_txid = guard.next_txid_hex("arkoor");
        guard.movements.push(WalletMovementSummary {
            movement_id,
            kind: "arkoor-send".to_string(),
            status: "successful".to_string(),
            destination: Some(destination.0.clone()),
            sent_sats: amount_sats,
            txid: Some(arkoor_txid.clone()),
            payment_hash_hex: None,
        });

        Ok(ArkoorSendReceipt {
            movement_id: format!("mock:movement:{movement_id}"),
            arkoor_txid,
            amount_sats,
            change_sats,
            input_count: selected.len(),
        })
    }

    async fn estimate_lightning_send_fee(&self, _amount_sats: u64) -> Result<u64, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        Ok(guard.lightning_fee_sats)
    }

    async fn pay_lightning_invoice(
        &self,
        bolt11: &str,
        user_amount_sats: Option<u64>,
        _wait: bool,
        _retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError> {
        use std::str::FromStr;

        let invoice = lightning_invoice::Bolt11Invoice::from_str(bolt11.trim())
            .map_err(|e| BackendError::TxRejected(format!("invalid BOLT11 invoice: {e}")))?;
        let payment_hash_hex = bytes_to_hex(invoice.payment_hash().as_ref());
        let invoice_amount_sats = invoice
            .amount_milli_satoshis()
            .map(|msat| msat.div_ceil(1_000))
            .or(user_amount_sats)
            .ok_or_else(|| BackendError::TxRejected("amountless invoice missing amount".into()))?;

        let mut guard = self
            .wallet
            .write()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        execute_mock_lightning_send(
            &mut guard,
            payment_hash_hex,
            invoice_amount_sats,
            "lightning:bolt11",
        )
    }

    async fn pay_lightning_offer(
        &self,
        offer_raw: &str,
        user_amount_sats: Option<u64>,
        _wait: bool,
        _retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError> {
        let network = self
            .global
            .read()
            .map_err(|_| BackendError::Internal("global lock poisoned".into()))?
            .network;
        let parsed = crate::l402::parse_and_verify_bolt12_offer_ignoring_expiry(
            offer_raw,
            network,
            user_amount_sats,
        )
        .map_err(|e| BackendError::TxRejected(e.to_string()))?;

        let mut guard = self
            .wallet
            .write()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        let nonce = guard.movement_counter + 1;
        let payment_hash_bytes: [u8; 32] = Sha256::digest(
            format!(
                "mock-bolt12-invoice:{}:{}:{}",
                parsed.offer_id_hex, parsed.amount_sats, nonce
            )
            .as_bytes(),
        )
        .into();
        let payment_hash_hex = bytes_to_hex(&payment_hash_bytes);
        let dest_label = format!("ln:offer:{}", parsed.offer_id_hex);
        execute_mock_lightning_send(&mut guard, payment_hash_hex, parsed.amount_sats, &dest_label)
    }

    async fn pay_lightning_address(
        &self,
        address: &str,
        amount_sats: u64,
        comment: Option<&str>,
        _wait: bool,
        _retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError> {
        let parsed = crate::l402::parse_and_verify_lightning_address(
            address,
            Some(amount_sats),
            comment,
        )
        .map_err(|e| BackendError::TxRejected(e.to_string()))?;

        let mut guard = self
            .wallet
            .write()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        let nonce = guard.movement_counter + 1;
        let payment_hash_bytes: [u8; 32] = Sha256::digest(
            format!(
                "mock-lnaddr-invoice:{}:{}:{}:{}",
                parsed.normalized,
                parsed.amount_sats,
                parsed.comment.as_deref().unwrap_or(""),
                nonce
            )
            .as_bytes(),
        )
        .into();
        let payment_hash_hex = bytes_to_hex(&payment_hash_bytes);
        let dest_label = format!("ln:addr:{}", parsed.normalized);
        execute_mock_lightning_send(&mut guard, payment_hash_hex, parsed.amount_sats, &dest_label)
    }

    async fn check_lightning_payment(
        &self,
        payment_hash_hex: &str,
        _wait: bool,
    ) -> Result<Option<LightningPayReceipt>, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        let key = payment_hash_hex.to_ascii_lowercase();
        Ok(guard
            .lightning_payments
            .get(&key)
            .map(|entry| LightningPayReceipt {
                status: entry.status,
                payment_hash_hex: entry.payment_hash_hex.clone(),
                preimage_hex: entry.preimage_hex.clone(),
                invoice_amount_sats: entry.invoice_amount_sats,
                fee_sats: entry.fee_sats,
                movement_id: Some(entry.movement_id.clone()),
            }))
    }

    async fn offboard_all(
        &self,
        treasury_address: &str,
        _auth: &SessionRecoveryAuth,
    ) -> Result<RecoveryDrainReceipt, BackendError> {
        let tip = self.chain_tip().await?;
        let mut guard = self
            .wallet
            .write()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        if guard.offboard_unavailable {
            return Err(BackendError::Unavailable(
                "simulated ASP unavailable for cooperative offboard".to_string(),
            ));
        }
        if guard.fail_next_offboard {
            guard.fail_next_offboard = false;
            return Err(BackendError::Unavailable(
                "simulated transient offboard failure".to_string(),
            ));
        }

        if guard.park_next_offboard {
            guard.park_next_offboard = false;
            for v in &mut guard.vtxos {
                if matches!(
                    v.bucket,
                    MockVtxoBucket::Spendable | MockVtxoBucket::NeedsRefresh
                ) {
                    v.bucket = MockVtxoBucket::PendingOffboard;
                }
            }
            let remaining = guard.balance().total_sats();
            return Ok(RecoveryDrainReceipt {
                mode_used: RecoveryMode::CooperativeOffboard,
                status: RecoveryStatus::OffboardPending,
                sweep_txids: Vec::new(),
                swept_amount_sats: 0,
                remaining_balance_sats: remaining,
                broadcast_height: tip.height,
                exit_maturing: false,
                movement_id: None,
                exits_needing_cpfp: 0,
                cpfp_warning: None,
            });
        }

        let mut swept = 0u64;
        for v in &mut guard.vtxos {
            if matches!(
                v.bucket,
                MockVtxoBucket::Spendable
                    | MockVtxoBucket::NeedsRefresh
                    | MockVtxoBucket::PendingOffboard
            ) {
                swept = swept.saturating_add(v.amount_sats);
                v.bucket = MockVtxoBucket::Spent;
            }
        }
        let remaining = guard.balance().total_sats();
        if swept == 0 {
            if remaining > 0 {
                return Ok(RecoveryDrainReceipt {
                    mode_used: RecoveryMode::CooperativeOffboard,
                    status: RecoveryStatus::OffboardPending,
                    sweep_txids: Vec::new(),
                    swept_amount_sats: 0,
                    remaining_balance_sats: remaining,
                    broadcast_height: tip.height,
                    exit_maturing: false,
                    movement_id: None,
                    exits_needing_cpfp: 0,
                    cpfp_warning: None,
                });
            }
            return Err(BackendError::TxRejected(
                "no spendable vTXOs available to offboard".to_string(),
            ));
        }

        guard.movement_counter += 1;
        let movement_id = guard.movement_counter;
        let txid = guard.next_txid_hex("offboard");
        guard.swept_txids.push(txid.clone());
        guard.movements.push(WalletMovementSummary {
            movement_id,
            kind: "offboard".to_string(),
            status: "successful".to_string(),
            destination: Some(treasury_address.to_string()),
            sent_sats: swept,
            txid: Some(txid.clone()),
            payment_hash_hex: None,
        });

        let status = if remaining == 0 {
            RecoveryStatus::Settled
        } else {
            RecoveryStatus::OffboardPending
        };

        Ok(RecoveryDrainReceipt {
            mode_used: RecoveryMode::CooperativeOffboard,
            status,
            sweep_txids: vec![txid],
            swept_amount_sats: swept,
            remaining_balance_sats: remaining,
            broadcast_height: tip.height,
            exit_maturing: false,
            movement_id: Some(format!("mock:movement:{movement_id}")),
            exits_needing_cpfp: 0,
            cpfp_warning: None,
        })
    }

    async fn progress_unilateral_exit(
        &self,
        treasury_address: &str,
        _fee_rate_sat_vb: Option<u64>,
        _auth: &SessionRecoveryAuth,
    ) -> Result<RecoveryDrainReceipt, BackendError> {
        let tip = self.chain_tip().await?;
        let mut guard = self
            .wallet
            .write()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        let delay = guard.unilateral_exit_delay_blocks;
        let needs_cpfp = guard.cpfp_required_for_exit;

        // 1. Start exits for any spendable or needs_refresh vTXOs not yet exiting.
        for v in &mut guard.vtxos {
            if matches!(
                v.bucket,
                MockVtxoBucket::Spendable | MockVtxoBucket::NeedsRefresh
            ) {
                v.bucket = MockVtxoBucket::Exiting {
                    claimable_at_height: tip.height.saturating_add(delay),
                    needs_cpfp,
                };
            } else if let MockVtxoBucket::Exiting {
                needs_cpfp: ref mut flag,
                ..
            } = v.bucket
            {
                if !needs_cpfp {
                    *flag = false;
                }
            }
        }

        // 2. Claim any exits whose timelock height has been reached and do not need CPFP.
        let mut claimed_sats = 0u64;
        let mut still_maturing = false;
        let mut exits_needing_cpfp = 0usize;
        for v in &mut guard.vtxos {
            if let MockVtxoBucket::Exiting {
                claimable_at_height,
                needs_cpfp,
            } = v.bucket
            {
                if needs_cpfp {
                    exits_needing_cpfp += 1;
                    still_maturing = true;
                } else if tip.height >= claimable_at_height {
                    claimed_sats = claimed_sats.saturating_add(v.amount_sats);
                    v.bucket = MockVtxoBucket::Spent;
                } else {
                    still_maturing = true;
                }
            }
        }

        let remaining = guard.balance().total_sats();
        let mut sweep_txids = Vec::new();
        let mut movement_id_str = None;
        if claimed_sats > 0 {
            guard.movement_counter += 1;
            let movement_id = guard.movement_counter;
            let txid = guard.next_txid_hex("unilateral_claim");
            guard.swept_txids.push(txid.clone());
            guard.movements.push(WalletMovementSummary {
                movement_id,
                kind: "unilateral-exit-claim".to_string(),
                status: "successful".to_string(),
                destination: Some(treasury_address.to_string()),
                sent_sats: claimed_sats,
                txid: Some(txid.clone()),
                payment_hash_hex: None,
            });
            sweep_txids.push(txid);
            movement_id_str = Some(format!("mock:movement:{movement_id}"));
        }

        let (status, exit_maturing) = if remaining == 0 && claimed_sats > 0 {
            (RecoveryStatus::Settled, false)
        } else if still_maturing || remaining > 0 {
            (RecoveryStatus::Exiting, true)
        } else {
            return Err(BackendError::TxRejected(
                "no vTXOs available for unilateral exit".to_string(),
            ));
        };

        let cpfp_warning = if exits_needing_cpfp > 0 {
            Some(format!(
                "{exits_needing_cpfp} unilateral exit(s) awaiting CPFP anchor fee-bump; fund on-chain CPFP wallet"
            ))
        } else {
            None
        };

        Ok(RecoveryDrainReceipt {
            mode_used: RecoveryMode::UnilateralExit,
            status,
            sweep_txids,
            swept_amount_sats: claimed_sats,
            remaining_balance_sats: remaining,
            broadcast_height: tip.height,
            exit_maturing,
            movement_id: movement_id_str,
            exits_needing_cpfp,
            cpfp_warning,
        })
    }

    async fn last_movement_id(&self) -> Result<Option<u64>, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        Ok(if guard.movement_counter == 0 {
            None
        } else {
            Some(guard.movement_counter)
        })
    }

    async fn history_since(
        &self,
        after_movement_id: Option<u64>,
    ) -> Result<Vec<WalletMovementSummary>, BackendError> {
        let guard = self
            .wallet
            .read()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;
        let threshold = after_movement_id.unwrap_or(0);
        Ok(guard
            .movements
            .iter()
            .filter(|m| m.movement_id > threshold)
            .cloned()
            .collect())
    }

    async fn consolidate_vtxos(
        &self,
        min_vtxo_count: usize,
        max_exit_depth: u16,
        force: bool,
    ) -> Result<ConsolidationReceipt, BackendError> {
        let tip_height = self
            .global
            .read()
            .map_err(|_| BackendError::Internal("provider lock poisoned".into()))?
            .tip
            .height;
        let mut guard = self
            .wallet
            .write()
            .map_err(|_| BackendError::Internal("wallet lock poisoned".into()))?;

        let pending_in_round: u64 = guard
            .vtxos
            .iter()
            .filter(|v| v.bucket == MockVtxoBucket::PendingInRound)
            .map(|v| v.amount_sats)
            .sum();

        let spendable_indices: Vec<usize> = guard
            .vtxos
            .iter()
            .enumerate()
            .filter(|(_, v)| v.bucket == MockVtxoBucket::Spendable)
            .map(|(idx, _)| idx)
            .collect();
        let vtxo_count = spendable_indices.len();
        let total_sats: u64 = spendable_indices
            .iter()
            .map(|&idx| guard.vtxos[idx].amount_sats)
            .sum();
        let current_max_depth: u16 = spendable_indices
            .iter()
            .map(|&idx| guard.vtxos[idx].exit_depth)
            .max()
            .unwrap_or(0);

        if vtxo_count == 0 {
            return Ok(ConsolidationReceipt {
                triggered: false,
                vtxo_count: 0,
                total_sats: 0,
                max_exit_depth: 0,
                round_id: None,
                mode: "noop".to_string(),
                reason: Some("no spendable vTXOs to consolidate".to_string()),
            });
        }
        if pending_in_round > 0 {
            return Ok(ConsolidationReceipt {
                triggered: false,
                vtxo_count,
                total_sats,
                max_exit_depth: current_max_depth,
                round_id: None,
                mode: "noop".to_string(),
                reason: Some(format!(
                    "round already in flight ({pending_in_round} sats locked)"
                )),
            });
        }
        if let Some(round) = guard
            .pending_rounds
            .iter()
            .find(|r| r.scheduled_height.is_none())
        {
            return Ok(ConsolidationReceipt {
                triggered: false,
                vtxo_count,
                total_sats,
                max_exit_depth: current_max_depth,
                round_id: Some(round.round_id.clone()),
                mode: "noop".to_string(),
                reason: Some(format!(
                    "delegated/active round {} ({}) already scheduled or in flight",
                    round.round_id, round.flow_kind
                )),
            });
        }

        let meets_threshold = (min_vtxo_count > 0 && vtxo_count >= min_vtxo_count)
            || (max_exit_depth > 0 && current_max_depth >= max_exit_depth);
        if !force && !meets_threshold {
            return Ok(ConsolidationReceipt {
                triggered: false,
                vtxo_count,
                total_sats,
                max_exit_depth: current_max_depth,
                round_id: None,
                mode: "noop".to_string(),
                reason: Some("below consolidation thresholds".to_string()),
            });
        }
        if force && vtxo_count == 1 && current_max_depth <= 2 {
            return Ok(ConsolidationReceipt {
                triggered: false,
                vtxo_count,
                total_sats,
                max_exit_depth: current_max_depth,
                round_id: None,
                mode: "noop".to_string(),
                reason: Some("already consolidated into a single shallow vTXO".to_string()),
            });
        }

        for idx in spendable_indices {
            guard.vtxos[idx].bucket = MockVtxoBucket::Spent;
        }
        let fresh_outpoint = guard.next_outpoint("consolidate");
        let rotated_pk = guard.next_pubkey();
        guard.vtxos.push(MockVtxo {
            outpoint: fresh_outpoint,
            amount_sats: total_sats,
            expiry_height: tip_height.saturating_add(144),
            exit_depth: 2,
            user_pubkey: rotated_pk,
            bucket: MockVtxoBucket::Spendable,
        });
        guard.movement_counter += 1;
        let mid = guard.movement_counter;
        let round_id = format!("mock-consolidate-{mid}");
        Ok(ConsolidationReceipt {
            triggered: true,
            vtxo_count,
            total_sats,
            max_exit_depth: current_max_depth,
            round_id: Some(round_id),
            mode: "delegated".to_string(),
            reason: None,
        })
    }
}

#[async_trait]
impl SessionWalletProvider for MockWalletProvider {
    fn network(&self) -> Network {
        self.state
            .read()
            .expect("mock lock poisoned")
            .network
    }

    async fn chain_tip(&self) -> Result<ChainTip, BackendError> {
        let guard = self
            .state
            .read()
            .map_err(|_| BackendError::Internal("mock lock poisoned".into()))?;
        Ok(guard.tip)
    }

    async fn open_wallet(
        &self,
        session_id: &SessionId,
    ) -> Result<Arc<dyn SessionWallet>, BackendError> {
        validate_session_id_for_path(session_id)
            .map_err(|e| BackendError::TxRejected(e.to_string()))?;
        let wallet = self.ensure_wallet_state(session_id);
        {
            let mut guard = self
                .state
                .write()
                .map_err(|_| BackendError::Internal("mock lock poisoned".into()))?;
            guard.open_wallets.insert(session_id.clone());
        }
        Ok(Arc::new(MockSessionWallet {
            global: Arc::clone(&self.state),
            wallet,
        }))
    }

    fn wallet_dir(&self, session_id: &SessionId) -> Result<String, BackendError> {
        validate_session_id_for_path(session_id)
            .map_err(|e| BackendError::TxRejected(e.to_string()))?;
        Ok(format!("mock://sessions/{}", session_id.0))
    }

    async fn close_wallet(&self, session_id: &SessionId) -> Result<(), BackendError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| BackendError::Internal("mock lock poisoned".into()))?;
        guard.open_wallets.remove(session_id);
        Ok(())
    }

    fn is_wallet_open(&self, session_id: &SessionId) -> bool {
        self.state
            .read()
            .expect("mock lock poisoned")
            .open_wallets
            .contains(session_id)
    }

    async fn onchain_cpfp_info(&self) -> Result<Option<OnchainCpfpInfo>, BackendError> {
        let guard = self
            .state
            .read()
            .map_err(|_| BackendError::Internal("mock lock poisoned".into()))?;
        let prefix = match guard.network {
            Network::Bitcoin => "bc1p",
            Network::Regtest => "bcrt1p",
            _ => "tb1p",
        };
        Ok(Some(OnchainCpfpInfo {
            address: format!("{prefix}mockcpfpanchor0000000000000000000000000000000000000000"),
            balance_sats: 100_000,
        }))
    }
}
