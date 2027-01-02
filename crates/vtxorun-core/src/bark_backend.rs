use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ark::lightning::{Bolt11Invoice, Offer, PaymentHash};
use ark::Address as ArkAddress;
use async_trait::async_trait;
use bark::actions::lightning::pay::LightningSendState;
use bark::actions::offboard::Progress as OffboardProgress;
use bark::movement::MovementStatus;
use bark::onchain::{OnchainWallet, OnchainWalletTrait};
use bark::persist::sqlite::SqliteClient;
use bark::vtxo::{VtxoLockHolder, VtxoStateKind};
use bark::{
    AutoRefreshStrategy, Config, LightningSendOptions, OpenWalletArgs, Wallet, WalletSeed,
};
use bitcoin::{Address as BitcoinAddress, Amount, FeeRate, Network};
use lnurl::lightning_address::LightningAddress;
use secp256k1::schnorr::Signature as SchnorrSignature;
use secp256k1::{Message, Secp256k1};
use tokio::sync::{Mutex, OnceCell, RwLock};

use crate::backend::{
    ArkoorSendReceipt, ChainTip, ConsolidationReceipt, LightningPayReceipt, RecoveryDrainReceipt,
    SessionRecoveryAuth, SessionWallet, SessionWalletProvider, WalletMovementSummary,
};
use crate::error::BackendError;
use crate::kdf::{
    derive_onchain_cpfp_seed, derive_session_bark_seed, validate_session_id_for_path,
};
use crate::l402::{is_public_ip, parse_and_verify_lightning_address};
use crate::signer::compute_session_recovery_sweep_digest;
use crate::types::{
    bytes_to_hex, AutoRefreshMode, Destination, LightningPaymentStatus, OnchainCpfpInfo,
    PendingRoundSummary, RecoveryMode, RecoveryStatus, SessionId, WalletBalance, WalletExitSummary,
    WalletVtxoSummary,
};

/// Default maximum number of per-session Bark wallets kept open concurrently in memory.
pub const DEFAULT_MAX_OPEN_WALLETS: usize = 256;

/// Options controlling how each per-session [`BarkSessionWallet`] opens its underlying [`Wallet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarkOpenOptions {
    pub create_if_not_exists: bool,
    pub create_without_server: bool,
    pub skip_recovery: bool,
}

impl Default for BarkOpenOptions {
    fn default() -> Self {
        Self {
            create_if_not_exists: true,
            create_without_server: false,
            skip_recovery: false,
        }
    }
}

/// Configuration for [`BarkWalletProvider`], which manages isolated 1:1 per-session Bark wallets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarkWalletProviderConfig {
    /// Root directory under which per-session directories (`sessions/<session_id>/`) are created.
    pub root_dir: PathBuf,
    pub network: Network,
    /// 64-byte master seed from which per-session Bark seeds are deterministically derived via HKDF.
    pub master_seed: [u8; 64],
    /// Optional base `bark.toml` path applied when opening each session wallet.
    pub config_path: Option<PathBuf>,
    /// Auto-refresh strategy applied to each session wallet (`Delegated` default, `SelfSigned`, `Disabled`).
    pub auto_refresh_mode: AutoRefreshMode,
    /// Maximum number of session wallets retained open in memory before LRU eviction.
    pub max_open_wallets: usize,
    pub open_options: BarkOpenOptions,
}

impl BarkWalletProviderConfig {
    pub fn to_bark_auto_refresh_strategy(mode: AutoRefreshMode) -> AutoRefreshStrategy {
        match mode {
            AutoRefreshMode::Delegated => AutoRefreshStrategy::Delegated,
            AutoRefreshMode::SelfSigned => AutoRefreshStrategy::SelfSigned,
            AutoRefreshMode::Disabled => AutoRefreshStrategy::Disabled,
        }
    }

    fn should_run_daemon(&self) -> bool {
        // `SelfSigned` joins interactive rounds via Bark's round-event daemon; `Delegated` and
        // `Disabled` stay lightweight unless the operator connects to a server in SelfSigned mode.
        self.auto_refresh_mode == AutoRefreshMode::SelfSigned
            && !self.open_options.create_without_server
    }

    fn load_bark_config(&self, session_dir: &Path) -> Result<Config, BackendError> {
        let config_path = self
            .config_path
            .clone()
            .unwrap_or_else(|| session_dir.join("bark.toml"));
        let mut config = Config::load(self.network, config_path)
            .map_err(|e| BackendError::Internal(format!("failed to load bark config: {e:#}")))?;
        config.auto_refresh_strategy = Self::to_bark_auto_refresh_strategy(self.auto_refresh_mode);
        Ok(config)
    }
}

const WALLET_META_CACHE_TTL: Duration = Duration::from_secs(30);
const PASSIVE_META_REFRESH_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy)]
struct CachedWalletMeta {
    tip_height: Option<u32>,
    max_exit_depth: Option<u16>,
    updated_at: Instant,
}

/// Per-session [`SessionWallet`] backed by a dedicated, isolated `bark::Wallet`.
pub struct BarkSessionWallet {
    wallet: Arc<Wallet>,
    onchain_cpfp: Option<Arc<RwLock<OnchainWallet>>>,
    data_dir: PathBuf,
    network: Network,
    auto_refresh_mode: AutoRefreshMode,
    /// Cached primary funding address (index 0) once derived.
    cached_funding_address: Mutex<Option<String>>,
    /// Short-lived cache of `(tip_height, max_exit_depth)` so passive `GET /v1/sessions/:id`
    /// reads never stall on live Esplora/ASP network calls.
    cached_meta: Mutex<Option<CachedWalletMeta>>,
}

impl BarkSessionWallet {
    pub async fn open(
        data_dir: impl Into<PathBuf>,
        network: Network,
        seed: WalletSeed,
        mut config: Config,
        auto_refresh_mode: AutoRefreshMode,
        run_daemon: bool,
        onchain_cpfp: Option<Arc<RwLock<OnchainWallet>>>,
        options: BarkOpenOptions,
    ) -> Result<Self, BackendError> {
        let data_dir = data_dir.into();
        std::fs::create_dir_all(&data_dir).map_err(|e| {
            BackendError::Internal(format!(
                "failed to create bark session data directory {}: {e}",
                data_dir.display()
            ))
        })?;
        config.auto_refresh_strategy =
            BarkWalletProviderConfig::to_bark_auto_refresh_strategy(auto_refresh_mode);

        let onchain_trait: Option<Arc<RwLock<dyn OnchainWalletTrait>>> = onchain_cpfp
            .as_ref()
            .map(|w| Arc::clone(w) as Arc<RwLock<dyn OnchainWalletTrait>>);

        let wallet = Wallet::open(
            network,
            seed,
            config,
            OpenWalletArgs {
                datadir: Some(data_dir.clone()),
                run_daemon,
                onchain: onchain_trait,
                create_if_not_exists: options.create_if_not_exists,
                create_without_server: options.create_without_server,
                skip_recovery: options.skip_recovery,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| BackendError::Unavailable(format!("failed to open bark wallet: {e:#}")))?;

        Ok(Self {
            wallet: Arc::new(wallet),
            onchain_cpfp,
            data_dir,
            network,
            auto_refresh_mode,
            cached_funding_address: Mutex::new(None),
            cached_meta: Mutex::new(None),
        })
    }

    pub fn wallet(&self) -> &Wallet {
        &self.wallet
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn network(&self) -> Network {
        self.network
    }

    async fn chain_height(&self, operation: &str) -> Result<u32, BackendError> {
        let height = self
            .wallet
            .chain()
            .tip()
            .await
            .map(|height| height.to_u32())
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "bark chain tip lookup failed while {operation}: {e:#}"
                ))
            })?;
        let mut meta = self.cached_meta.lock().await;
        let existing_depth = meta.and_then(|m| m.max_exit_depth);
        *meta = Some(CachedWalletMeta {
            tip_height: Some(height),
            max_exit_depth: existing_depth,
            updated_at: Instant::now(),
        });
        Ok(height)
    }

    /// Returns cached `(tip_height, max_exit_depth)` for passive reads, refreshing opportunistically
    /// with a tight 2s timeout only when the 30s TTL has expired so `GET /v1/sessions/:id` never
    /// stalls waiting on Esplora or ASP gRPC.
    async fn cached_tip_and_max_depth(&self) -> (Option<u32>, Option<u16>) {
        let snapshot = *self.cached_meta.lock().await;
        if let Some(m) = snapshot {
            if m.updated_at.elapsed() < WALLET_META_CACHE_TTL {
                return (m.tip_height, m.max_exit_depth);
            }
        }

        let tip_fut = tokio::time::timeout(PASSIVE_META_REFRESH_TIMEOUT, self.wallet.chain().tip());
        let info_fut =
            tokio::time::timeout(PASSIVE_META_REFRESH_TIMEOUT, self.wallet.ark_info());
        let (tip_res, info_res) = tokio::join!(tip_fut, info_fut);

        let tip_height = tip_res
            .ok()
            .and_then(|r| r.ok())
            .map(|h| h.to_u32())
            .or_else(|| snapshot.and_then(|m| m.tip_height));
        let max_exit_depth = info_res
            .ok()
            .and_then(|r| r.ok())
            .flatten()
            .map(|info| info.max_vtxo_exit_depth)
            .or_else(|| snapshot.and_then(|m| m.max_exit_depth));

        let mut guard = self.cached_meta.lock().await;
        *guard = Some(CachedWalletMeta {
            tip_height,
            max_exit_depth,
            updated_at: Instant::now(),
        });
        (tip_height, max_exit_depth)
    }

    /// Returns the first pending round that is already actively locking inputs or scheduled
    /// for the immediate next round (`scheduled_height.is_none()` or `movement_id.is_some()`).
    ///
    /// Bark's future expiry-protection rounds carry `scheduled_height: Some(future_block)` with
    /// `movement_id: None` and therefore do NOT block immediate consolidation.
    async fn active_or_immediate_round(&self) -> Result<Option<PendingRoundSummary>, BackendError> {
        let rounds = self.list_pending_rounds().await?;
        Ok(rounds
            .into_iter()
            .find(|r| r.scheduled_height.is_none() || r.movement_id.is_some()))
    }
}

fn current_unix_time() -> Result<i64, BackendError> {
    let duration = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| {
        BackendError::Internal(format!("system clock is before UNIX_EPOCH: {e}"))
    })?;
    i64::try_from(duration.as_secs())
        .map_err(|e| BackendError::Internal(format!("unix time exceeds i64: {e}")))
}

fn checked_fee_rate_sat_vb(sat_per_kwu: u64) -> Result<u64, BackendError> {
    if sat_per_kwu == 0 {
        return Err(BackendError::Unavailable(
            "bark returned a zero L1 fee rate".to_string(),
        ));
    }
    let rounded = sat_per_kwu.checked_add(249).ok_or_else(|| {
        BackendError::Internal(format!(
            "bark fee rate {sat_per_kwu} sat/kwu overflows sat/vB conversion"
        ))
    })?;
    Ok(rounded / 250)
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, BackendError> {
    let bytes = hex.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(BackendError::TxRejected(format!(
            "recovery signature hex has odd length {}",
            bytes.len()
        )));
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0]).ok_or_else(|| {
            BackendError::TxRejected(format!(
                "invalid hex character '{}' in recovery signature",
                pair[0] as char
            ))
        })?;
        let lo = nibble(pair[1]).ok_or_else(|| {
            BackendError::TxRejected(format!(
                "invalid hex character '{}' in recovery signature",
                pair[1] as char
            ))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Verifies the `PolicySigner`'s Schnorr recovery authorization and strict treasury binding.
pub(crate) fn validate_session_recovery_auth(
    auth: &SessionRecoveryAuth,
    treasury_address: &str,
    network: Network,
) -> Result<BitcoinAddress, BackendError> {
    let parsed_treasury = BitcoinAddress::from_str(treasury_address)
        .map_err(|e| {
            BackendError::TxRejected(format!(
                "invalid recovery treasury address '{treasury_address}': {e}"
            ))
        })?
        .require_network(network)
        .map_err(|e| {
            BackendError::TxRejected(format!(
                "recovery treasury address '{treasury_address}' is invalid for network {network}: {e}"
            ))
        })?;

    let auth_destination = BitcoinAddress::from_str(&auth.destination.0)
        .map_err(|e| {
            BackendError::TxRejected(format!(
                "invalid recovery auth destination '{}': {e}",
                auth.destination.0
            ))
        })?
        .require_network(network)
        .map_err(|e| {
            BackendError::TxRejected(format!(
                "recovery auth destination '{}' is invalid for network {network}: {e}",
                auth.destination.0
            ))
        })?;

    if auth_destination != parsed_treasury
        || auth_destination.script_pubkey() != parsed_treasury.script_pubkey()
    {
        return Err(BackendError::TxRejected(format!(
            "recovery destination '{}' does not match policy-approved treasury '{}'",
            parsed_treasury, auth.destination.0
        )));
    }

    let expected_digest = compute_session_recovery_sweep_digest(
        &auth.session_id,
        &auth.destination,
        auth.mode,
        auth.fee_rate_sat_vb,
        &auth.idempotency_key,
    );
    let expected_digest_hex = bytes_to_hex(&expected_digest);
    if expected_digest_hex != auth.sweep_digest_hex {
        return Err(BackendError::TxRejected(format!(
            "recovery digest mismatch for session {}: expected {}, got {}",
            auth.session_id, expected_digest_hex, auth.sweep_digest_hex
        )));
    }

    let signature_bytes = decode_hex(&auth.recovery_signature_hex)?;
    let signature = SchnorrSignature::from_slice(&signature_bytes).map_err(|e| {
        BackendError::TxRejected(format!("invalid recovery signature encoding: {e}"))
    })?;
    let secp = Secp256k1::verification_only();
    let msg = Message::from_digest(expected_digest);
    let (xonly, _) = auth.recovery_pubkey.x_only_public_key();
    secp.verify_schnorr(&signature, &msg, &xonly).map_err(|e| {
        BackendError::TxRejected(format!("recovery signature verification failed: {e}"))
    })?;

    Ok(parsed_treasury)
}

fn map_bark_balance(bal: &bark::Balance) -> WalletBalance {
    WalletBalance {
        spendable_sats: bal.spendable.to_sat(),
        needs_refresh_sats: bal.needs_refresh.to_sat(),
        pending_in_round_sats: bal.pending_in_round.to_sat(),
        pending_board_sats: bal.pending_board.to_sat(),
        pending_arkoor_send_sats: bal.pending_arkoor_send.to_sat(),
        pending_offboard_sats: bal.pending_offboard.to_sat(),
        pending_exit_sats: bal.pending_exit.to_sat(),
        pending_lightning_sats: bal
            .pending_lightning_send
            .to_sat()
            .saturating_add(bal.claimable_lightning_receive.to_sat()),
    }
}

impl BarkSessionWallet {
    async fn build_lightning_receipt(
        &self,
        hash: PaymentHash,
        state: LightningSendState,
        fallback_amount_sats: Option<u64>,
    ) -> Result<Option<LightningPayReceipt>, BackendError> {
        let payment_hash_hex = bytes_to_hex(hash.as_ref());
        match state {
            LightningSendState::Paid(paid) => {
                let matching_mv = self.wallet.history().await.ok().and_then(|history| {
                    history
                        .into_iter()
                        .filter(|mv| mv.lightning_payment_hash() == Some(hash))
                        .max_by_key(|mv| mv.id.0)
                });
                let movement_id = matching_mv
                    .as_ref()
                    .map(|mv| format!("bark:movement:{}", mv.id.0));
                let fee_sats = matching_mv
                    .as_ref()
                    .map(|mv| mv.offchain_fee.to_sat())
                    .unwrap_or(0);
                let invoice_amount_sats = matching_mv
                    .as_ref()
                    .and_then(|mv| mv.sent_to.first().map(|d| d.amount.to_sat()))
                    .or(fallback_amount_sats)
                    .unwrap_or(0);
                Ok(Some(LightningPayReceipt {
                    status: LightningPaymentStatus::Paid,
                    payment_hash_hex,
                    preimage_hex: Some(bytes_to_hex(paid.preimage.as_ref())),
                    invoice_amount_sats,
                    fee_sats,
                    movement_id,
                }))
            }
            LightningSendState::InProgress(cp) => {
                let movement_id = cp
                    .movement_id
                    .map(|id| format!("bark:movement:{}", id.0))
                    .or_else(|| None);
                let movement_id = match movement_id {
                    Some(mid) => Some(mid),
                    None => self.wallet.history().await.ok().and_then(|history| {
                        history
                            .into_iter()
                            .filter(|mv| mv.lightning_payment_hash() == Some(hash))
                            .max_by_key(|mv| mv.id.0)
                            .map(|mv| format!("bark:movement:{}", mv.id.0))
                    }),
                };
                Ok(Some(LightningPayReceipt {
                    status: LightningPaymentStatus::Pending,
                    payment_hash_hex,
                    preimage_hex: None,
                    invoice_amount_sats: cp.payment_amount.to_sat(),
                    fee_sats: cp.fee.to_sat(),
                    movement_id,
                }))
            }
            LightningSendState::Unknown => Ok(None),
        }
    }
}

#[async_trait]
impl SessionWallet for BarkSessionWallet {
    async fn funding_address(&self) -> Result<String, BackendError> {
        let mut cached = self.cached_funding_address.lock().await;
        if let Some(addr) = cached.as_ref() {
            return Ok(addr.clone());
        }
        // Reuse key index 0 if already derived; otherwise derive once via new_address().
        let addr = match self.wallet.peek_address(0).await {
            Ok(address) => address.to_string(),
            Err(_) => self
                .wallet
                .new_address()
                .await
                .map(|address| address.to_string())
                .map_err(|e| {
                    BackendError::Unavailable(format!(
                        "bark failed to derive session funding address: {e:#}"
                    ))
                })?,
        };
        *cached = Some(addr.clone());
        Ok(addr)
    }

    async fn sync(&self) -> Result<(), BackendError> {
        // Native Bark sync: updates fees, mailbox, pending rounds, arkoor receives/sends,
        // boards, offboards, exits, and flushes scheduled delegated refreshes.
        self.wallet.sync().await;
        // Refresh cached tip/ark_info opportunistically so passive reads stay fast.
        let _ = self.cached_tip_and_max_depth().await;
        // When operating in Delegated mode without an interactive daemon, proactively trigger
        // early delegated refresh for any vTXOs in the must-refresh window (e.g., max exit depth)
        // ONLY if no immediate/active delegated round is already scheduled (avoiding cancel churn).
        if self.auto_refresh_mode == AutoRefreshMode::Delegated
            && self
                .active_or_immediate_round()
                .await
                .ok()
                .flatten()
                .is_none()
        {
            if let Ok(due) = self.wallet.get_vtxos_to_refresh().await {
                if !due.is_empty() {
                    let _ = self.wallet.maintenance_refresh().await;
                }
            }
        }
        Ok(())
    }

    async fn balance(&self) -> Result<WalletBalance, BackendError> {
        let bal = self
            .wallet
            .balance()
            .await
            .map_err(|e| BackendError::Internal(format!("bark balance lookup failed: {e:#}")))?;
        Ok(map_bark_balance(&bal))
    }

    async fn list_vtxos(&self) -> Result<Vec<WalletVtxoSummary>, BackendError> {
        let vtxos = self
            .wallet
            .vtxos()
            .await
            .map_err(|e| BackendError::Internal(format!("bark vtxo listing failed: {e:#}")))?;
        let (tip, max_exit_depth) = self.cached_tip_and_max_depth().await;

        let mut out = Vec::with_capacity(vtxos.len());
        for vtxo in vtxos {
            let state = match vtxo.state.kind() {
                VtxoStateKind::Spendable => "SPENDABLE",
                VtxoStateKind::Locked => "LOCKED",
                VtxoStateKind::Spent => "SPENT",
                VtxoStateKind::Exited => "EXITED",
            };
            let needs_refresh = match tip {
                Some(h) if vtxo.state.kind() == VtxoStateKind::Spendable => {
                    vtxo.expiry_height().to_u32() <= h
                        || max_exit_depth.is_some_and(|max| vtxo.exit_depth >= max)
                }
                _ => false,
            };
            let user_pubkey_hex = vtxo
                .policy()
                .user_pubkey()
                .map(|pk| pk.to_string())
                .unwrap_or_default();
            out.push(WalletVtxoSummary {
                outpoint: vtxo.point(),
                amount_sats: vtxo.amount().to_sat(),
                state: state.to_string(),
                expiry_height: vtxo.expiry_height().to_u32(),
                exit_depth: vtxo.exit_depth,
                user_pubkey_hex,
                needs_refresh,
            });
        }
        Ok(out)
    }

    async fn list_pending_rounds(&self) -> Result<Vec<PendingRoundSummary>, BackendError> {
        let states = self.wallet.pending_round_states().await.map_err(|e| {
            BackendError::Internal(format!("bark pending round lookup failed: {e:#}"))
        })?;
        let mut out = Vec::with_capacity(states.len());
        for stored in states {
            let state = stored.state();
            #[allow(deprecated)]
            let movement_id = match state.lock_holder() {
                Some(VtxoLockHolder::Movement { id }) => Some(id.0.to_string()),
                Some(VtxoLockHolder::Action { id }) => Some(id),
                None => None,
            };
            let input_outpoints = state
                .participation()
                .inputs
                .iter()
                .map(|v| v.point())
                .collect();
            out.push(PendingRoundSummary {
                round_id: stored.id().to_string(),
                flow_kind: state.flow_kind().to_string(),
                scheduled_height: state.scheduled_height().map(|h| h.to_u32()),
                input_outpoints,
                movement_id,
            });
        }
        Ok(out)
    }

    async fn exit_summary(&self) -> Result<WalletExitSummary, BackendError> {
        let exit_mgr = self.wallet.exit_mgr();
        let active_exits = exit_mgr.get_exit_vtxos().await.len();
        let claimable_exits = exit_mgr.list_claimable().await.len();
        let exits_needing_cpfp = exit_mgr.exits_needing_cpfp().await.len();
        Ok(WalletExitSummary {
            active_exits,
            claimable_exits,
            exits_needing_cpfp,
        })
    }

    async fn chain_tip(&self) -> Result<ChainTip, BackendError> {
        let height = self.chain_height("reading chain tip").await?;
        let unix_time = current_unix_time()?;
        Ok(ChainTip { height, unix_time })
    }

    async fn estimate_l1_fee_rate(&self) -> Result<u64, BackendError> {
        self.wallet
            .chain()
            .update_fee_rates(self.wallet.config().fallback_fee_rate)
            .await
            .map_err(|e| BackendError::Unavailable(format!("bark fee estimate failed: {e:#}")))?;
        let rates = self.wallet.chain().fee_rates().await;
        checked_fee_rate_sat_vb(rates.regular.to_sat_per_kwu())
    }

    async fn send_arkoor(
        &self,
        destination: &Destination,
        amount_sats: u64,
    ) -> Result<ArkoorSendReceipt, BackendError> {
        if amount_sats == 0 {
            return Err(BackendError::TxRejected(
                "arkoor amount_sats must be greater than zero".to_string(),
            ));
        }
        let address = ArkAddress::from_str(&destination.0).map_err(|e| {
            BackendError::TxRejected(format!(
                "invalid Ark destination '{}': {e}",
                destination.0
            ))
        })?;
        self.wallet
            .validate_arkoor_address(&address)
            .await
            .map_err(|e| BackendError::TxRejected(format!("invalid arkoor destination: {e}")))?;

        let movement_id = self
            .wallet
            .send_arkoor_payment(&address, Amount::from_sat(amount_sats))
            .await
            .map_err(|e| BackendError::TxRejected(format!("bark arkoor payment failed: {e:#}")))?;

        let (input_count, change_sats) = match self.wallet.history().await {
            Ok(history) => {
                if let Some(mv) = history.iter().find(|m| m.id == movement_id) {
                    let mut change = 0u64;
                    for out_id in &mv.output_vtxos {
                        if let Ok(v) = self.wallet.get_vtxo_by_id(*out_id).await {
                            change = change.saturating_add(v.amount().to_sat());
                        }
                    }
                    (mv.input_vtxos.len(), change)
                } else {
                    (0, 0)
                }
            }
            Err(_) => (0, 0),
        };

        Ok(ArkoorSendReceipt {
            movement_id: format!("bark:movement:{}", movement_id.0),
            arkoor_txid: format!("bark:movement:{}", movement_id.0),
            amount_sats,
            change_sats,
            input_count,
        })
    }

    async fn estimate_lightning_send_fee(&self, amount_sats: u64) -> Result<u64, BackendError> {
        let est = self
            .wallet
            .estimate_lightning_send_fee(Amount::from_sat(amount_sats))
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!("bark estimate_lightning_send_fee failed: {e:#}"))
            })?;
        Ok(est.fee.to_sat())
    }

    async fn pay_lightning_invoice(
        &self,
        bolt11: &str,
        user_amount_sats: Option<u64>,
        wait: bool,
        retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError> {
        let invoice = Bolt11Invoice::from_str(bolt11.trim()).map_err(|e| {
            BackendError::TxRejected(format!("invalid BOLT11 invoice for bark payment: {e}"))
        })?;
        let payment_hash = PaymentHash::from(&invoice);
        let fallback_amount = invoice
            .amount_milli_satoshis()
            .map(|msat| msat.div_ceil(1_000))
            .or(user_amount_sats);

        let opts = LightningSendOptions::default()
            .wait(wait)
            .retry_for(retry_for_secs.map(Duration::from_secs));

        let pay_res = self
            .wallet
            .pay_lightning_invoice_with(invoice, user_amount_sats.map(Amount::from_sat), opts)
            .await;

        // Always inspect Bark's persisted Lightning send state before deciding whether to return
        // Ok(Paid), Ok(Pending), or Err so we never release budget reservations while an HTLC
        // checkpoint is still live or already settled.
        let state = self
            .wallet
            .lightning_send_state(payment_hash)
            .await
            .map_err(|e| {
                BackendError::Internal(format!("bark lightning_send_state lookup failed: {e:#}"))
            })?;
        if let Some(receipt) = self
            .build_lightning_receipt(payment_hash, state, fallback_amount)
            .await?
        {
            return Ok(receipt);
        }

        match pay_res {
            Ok(_) => Err(BackendError::TxRejected(
                "bark lightning payment did not settle and HTLCs were revoked".to_string(),
            )),
            Err(err) => Err(BackendError::TxRejected(format!(
                "bark lightning payment failed: {err:#}"
            ))),
        }
    }

    async fn pay_lightning_offer(
        &self,
        offer_raw: &str,
        user_amount_sats: Option<u64>,
        wait: bool,
        retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError> {
        let offer = Offer::from_str(offer_raw.trim()).map_err(|e| {
            BackendError::TxRejected(format!("invalid BOLT12 offer for bark payment: {e:?}"))
        })?;
        let pre_cursor = self.last_movement_id().await.ok().flatten();
        let opts = LightningSendOptions::default()
            .wait(wait)
            .retry_for(retry_for_secs.map(Duration::from_secs));

        match self
            .wallet
            .pay_lightning_offer_with(offer, user_amount_sats.map(Amount::from_sat), opts)
            .await
        {
            Ok(invoice) => {
                let payment_hash = invoice.payment_hash();
                let state = self
                    .wallet
                    .lightning_send_state(payment_hash)
                    .await
                    .map_err(|e| {
                        BackendError::Internal(format!(
                            "bark lightning_send_state lookup failed: {e:#}"
                        ))
                    })?;
                if let Some(receipt) = self
                    .build_lightning_receipt(payment_hash, state, user_amount_sats)
                    .await?
                {
                    return Ok(receipt);
                }
                Err(BackendError::TxRejected(
                    "bark BOLT12 offer payment did not settle and HTLCs were revoked".to_string(),
                ))
            }
            Err(err) => {
                // Safety check: if Bark already locked an HTLC or settled before returning Err,
                // surface the live receipt so we never prematurely release budget reservations.
                if let Ok(new_mvs) = self.history_since(pre_cursor).await {
                    if let Some(hash_hex) = new_mvs
                        .into_iter()
                        .rev()
                        .find_map(|mv| mv.payment_hash_hex)
                    {
                        if let Ok(hash) = PaymentHash::from_str(&hash_hex) {
                            if let Ok(state) = self.wallet.lightning_send_state(hash).await {
                                if let Some(receipt) = self
                                    .build_lightning_receipt(hash, state, user_amount_sats)
                                    .await?
                                {
                                    return Ok(receipt);
                                }
                            }
                        }
                    }
                }
                Err(BackendError::TxRejected(format!(
                    "bark BOLT12 offer payment failed: {err:#}"
                )))
            }
        }
    }

    async fn validate_lightning_address_host(&self, domain: &str) -> Result<(), BackendError> {
        // Anti-SSRF DNS guard: resolve host before contacting the LNURL-pay endpoint and reject
        // any private, loopback, link-local (169.254.0.0/16), or non-routable address.
        let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((domain, 443))
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "failed to resolve lightning_address domain '{domain}': {e}"
                ))
            })?
            .collect();
        if addrs.is_empty() || addrs.iter().any(|sa| !is_public_ip(sa.ip())) {
            return Err(BackendError::UnsafeDestination(format!(
                "lightning_address domain '{domain}' resolved to a non-public IP address"
            )));
        }
        Ok(())
    }

    async fn pay_lightning_address(
        &self,
        address: &str,
        amount_sats: u64,
        comment: Option<&str>,
        wait: bool,
        retry_for_secs: Option<u64>,
    ) -> Result<LightningPayReceipt, BackendError> {
        let parsed = parse_and_verify_lightning_address(address, Some(amount_sats), comment)
            .map_err(|e| BackendError::UnsafeDestination(e.to_string()))?;

        self.validate_lightning_address_host(&parsed.domain).await?;

        let lnaddr = LightningAddress::from_str(&parsed.normalized).map_err(|e| {
            BackendError::TxRejected(format!("invalid lightning address '{}': {e}", parsed.normalized))
        })?;
        let pre_cursor = self.last_movement_id().await.ok().flatten();
        let opts = LightningSendOptions::default()
            .wait(wait)
            .retry_for(retry_for_secs.map(Duration::from_secs));

        match self
            .wallet
            .pay_lightning_address_with(&lnaddr, Amount::from_sat(amount_sats), comment, opts)
            .await
        {
            Ok(invoice) => {
                let payment_hash = invoice.payment_hash();
                let state = self
                    .wallet
                    .lightning_send_state(payment_hash)
                    .await
                    .map_err(|e| {
                        BackendError::Internal(format!(
                            "bark lightning_send_state lookup failed: {e:#}"
                        ))
                    })?;
                if let Some(receipt) = self
                    .build_lightning_receipt(payment_hash, state, Some(amount_sats))
                    .await?
                {
                    return Ok(receipt);
                }
                Err(BackendError::TxRejected(
                    "bark lightning address payment did not settle and HTLCs were revoked"
                        .to_string(),
                ))
            }
            Err(err) => {
                if let Ok(new_mvs) = self.history_since(pre_cursor).await {
                    if let Some(hash_hex) = new_mvs
                        .into_iter()
                        .rev()
                        .find_map(|mv| mv.payment_hash_hex)
                    {
                        if let Ok(hash) = PaymentHash::from_str(&hash_hex) {
                            if let Ok(state) = self.wallet.lightning_send_state(hash).await {
                                if let Some(receipt) = self
                                    .build_lightning_receipt(hash, state, Some(amount_sats))
                                    .await?
                                {
                                    return Ok(receipt);
                                }
                            }
                        }
                    }
                }
                Err(BackendError::TxRejected(format!(
                    "bark lightning address payment failed: {err:#}"
                )))
            }
        }
    }

    async fn check_lightning_payment(
        &self,
        payment_hash_hex: &str,
        wait: bool,
    ) -> Result<Option<LightningPayReceipt>, BackendError> {
        let hash = PaymentHash::from_str(payment_hash_hex.trim()).map_err(|e| {
            BackendError::TxRejected(format!(
                "invalid lightning payment_hash_hex '{payment_hash_hex}': {e}"
            ))
        })?;

        // Fast path: already recorded as paid with no remaining checkpoint to finish.
        let current = self
            .wallet
            .lightning_send_state(hash)
            .await
            .map_err(|e| {
                BackendError::Internal(format!("bark lightning_send_state lookup failed: {e:#}"))
            })?;
        if matches!(current, LightningSendState::Paid(_))
            && self
                .wallet
                .lightning_send_checkpoint(hash)
                .await
                .ok()
                .flatten()
                .is_none()
        {
            return self.build_lightning_receipt(hash, current, None).await;
        }

        match self.wallet.check_lightning_payment(hash, wait).await {
            Ok(state) => self.build_lightning_receipt(hash, state, None).await,
            Err(err) => {
                // Re-inspect persisted state in case a network timeout occurred while HTLCs remain
                // in progress or already settled.
                if let Ok(state) = self.wallet.lightning_send_state(hash).await {
                    if let Some(receipt) = self.build_lightning_receipt(hash, state, None).await? {
                        return Ok(Some(receipt));
                    }
                }
                Err(BackendError::Unavailable(format!(
                    "bark check_lightning_payment failed: {err:#}"
                )))
            }
        }
    }

    async fn offboard_all(
        &self,
        treasury_address: &str,
        auth: &SessionRecoveryAuth,
    ) -> Result<RecoveryDrainReceipt, BackendError> {
        let btc_addr = validate_session_recovery_auth(auth, treasury_address, self.network)?;
        let tip_height = self.chain_height("offboarding session wallet").await?;

        let pre_balance = self.balance().await?;

        // 1. If a Bark offboard checkpoint is already parked from an earlier attempt, re-drive it
        //    instead of creating a duplicate checkpoint or falling back to unilateral exit.
        let existing_pending = self.wallet.pending_offboards().await.unwrap_or_default();
        if !existing_pending.is_empty() {
            let _ = self.wallet.sync_pending_offboards().await;
            let after_pending = self.wallet.pending_offboards().await.unwrap_or_default();
            let post_balance = self.balance().await?;
            let remaining = post_balance.total_sats();
            let mut sweep_txids = Vec::new();
            let mut movement_id = None;
            for ob in &after_pending {
                if let OffboardProgress::AwaitingConfirmations {
                    offboard_txid,
                    movement_id: mid,
                    ..
                } = &ob.progress
                {
                    sweep_txids.push(offboard_txid.to_string());
                    movement_id = Some(format!("bark:movement:{}", mid.0));
                }
            }
            let status = if remaining == 0 && after_pending.is_empty() {
                RecoveryStatus::Settled
            } else {
                RecoveryStatus::OffboardPending
            };
            let swept = pre_balance.total_sats().saturating_sub(remaining);
            return Ok(RecoveryDrainReceipt {
                mode_used: RecoveryMode::CooperativeOffboard,
                status,
                sweep_txids,
                swept_amount_sats: swept,
                remaining_balance_sats: remaining,
                broadcast_height: tip_height,
                exit_maturing: false,
                movement_id,
                exits_needing_cpfp: 0,
                cpfp_warning: None,
            });
        }

        // 2. Start a fresh cooperative offboard.
        match self.wallet.offboard_all(btc_addr).await {
            Ok(offboard) => {
                let post_balance = self.balance().await?;
                let remaining = post_balance.total_sats();
                let swept = pre_balance.total_sats().saturating_sub(remaining);
                let status = if remaining == 0 {
                    RecoveryStatus::Settled
                } else {
                    RecoveryStatus::OffboardPending
                };
                Ok(RecoveryDrainReceipt {
                    mode_used: RecoveryMode::CooperativeOffboard,
                    status,
                    sweep_txids: vec![offboard.txid.to_string()],
                    swept_amount_sats: swept,
                    remaining_balance_sats: remaining,
                    broadcast_height: tip_height,
                    exit_maturing: false,
                    movement_id: Some(format!("bark:movement:{}", offboard.movement_id.0)),
                    exits_needing_cpfp: 0,
                    cpfp_warning: None,
                })
            }
            Err(err) => {
                // CRITICAL: If Bark persisted & parked an Offboard checkpoint (locking the vTXOs
                // in ReadyForOffboard / OffboardTxPrepared) before returning Err, return
                // OffboardPending cleanly instead of BackendError::Unavailable so AUTO never
                // creates a split-brain unilateral exit on top of a parked offboard!
                let pending_after = self.wallet.pending_offboards().await.unwrap_or_default();
                let post_balance = self.balance().await.unwrap_or(pre_balance);
                if !pending_after.is_empty() || post_balance.pending_offboard_sats > 0 {
                    return Ok(RecoveryDrainReceipt {
                        mode_used: RecoveryMode::CooperativeOffboard,
                        status: RecoveryStatus::OffboardPending,
                        sweep_txids: Vec::new(),
                        swept_amount_sats: 0,
                        remaining_balance_sats: post_balance.total_sats(),
                        broadcast_height: tip_height,
                        exit_maturing: false,
                        movement_id: None,
                        exits_needing_cpfp: 0,
                        cpfp_warning: None,
                    });
                }
                Err(BackendError::Unavailable(format!(
                    "bark offboard_all failed: {err:#}"
                )))
            }
        }
    }

    async fn progress_unilateral_exit(
        &self,
        treasury_address: &str,
        fee_rate_sat_vb: Option<u64>,
        auth: &SessionRecoveryAuth,
    ) -> Result<RecoveryDrainReceipt, BackendError> {
        let btc_addr = validate_session_recovery_auth(auth, treasury_address, self.network)?;
        let tip_height = self.chain_height("progressing unilateral exit").await?;

        self.wallet
            .exit_mgr()
            .start_exit_for_entire_wallet()
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "bark start_exit_for_entire_wallet failed: {e:#}"
                ))
            })?;

        self.wallet
            .exit_mgr()
            .progress_exits(self.wallet.as_ref())
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!("bark progress_exits failed: {e:#}"))
            })?;

        let fee_rate_override = fee_rate_sat_vb
            .map(|sat_vb| {
                FeeRate::from_sat_per_vb(sat_vb).ok_or_else(|| {
                    BackendError::TxRejected(format!("invalid fee_rate_sat_vb {sat_vb}"))
                })
            })
            .transpose()?;

        let mut cpfp_error_msg: Option<String> = None;
        if !self.wallet.exit_mgr().exits_needing_cpfp().await.is_empty() {
            // Sync the shared master on-chain CPFP anchor wallet before attempting CPFP bumping.
            if let Some(onchain) = &self.onchain_cpfp {
                let mut guard = onchain.write().await;
                if let Err(e) = guard.sync(self.wallet.chain()).await {
                    cpfp_error_msg = Some(format!("failed to sync on-chain CPFP wallet: {e:#}"));
                }
            }
            if let Err(e) = self
                .wallet
                .exit_mgr()
                .progress_exits_with_cpfp(self.wallet.as_ref(), fee_rate_override)
                .await
            {
                cpfp_error_msg = Some(format!("CPFP exit fee-bumping failed: {e:#}"));
            }
        }

        let claimable = self.wallet.exit_mgr().list_claimable().await;
        let mut sweep_txids = Vec::new();
        let mut swept_amount_sats = 0u64;

        if !claimable.is_empty() {
            let psbt = self
                .wallet
                .exit_mgr()
                .drain_exits(
                    &claimable,
                    self.wallet.as_ref(),
                    btc_addr.clone(),
                    fee_rate_override,
                )
                .await
                .map_err(|e| {
                    BackendError::TxRejected(format!("bark drain_exits failed: {e:#}"))
                })?;

            let tx = psbt.extract_tx().map_err(|e| {
                BackendError::Internal(format!(
                    "failed to extract signed claim tx from bark exit PSBT: {e}"
                ))
            })?;

            // Defense-in-depth: strictly verify the claim transaction pays ONLY the derived treasury.
            if tx.output.len() != 1 || tx.output[0].script_pubkey != btc_addr.script_pubkey() {
                return Err(BackendError::TxRejected(format!(
                    "bark exit claim tx output does not match derived treasury {btc_addr}"
                )));
            }

            swept_amount_sats = tx.output[0].value.to_sat();
            let txid = tx.compute_txid();
            self.wallet
                .chain()
                .broadcast_tx(&tx)
                .await
                .map_err(|e| {
                    BackendError::Unavailable(format!(
                        "bark exit claim tx {txid} broadcast failed: {e:#}"
                    ))
                })?;
            sweep_txids.push(txid.to_string());
        }

        let post_balance = self.balance().await?;
        let remaining = post_balance.total_sats();
        let exits_needing_cpfp = self.wallet.exit_mgr().exits_needing_cpfp().await.len();
        let cpfp_warning = if exits_needing_cpfp > 0 {
            let base = format!(
                "{exits_needing_cpfp} unilateral exit(s) awaiting CPFP anchor fee-bump; fund the shared on-chain CPFP wallet address"
            );
            Some(match cpfp_error_msg {
                Some(detail) => format!("{base} ({detail})"),
                None => base,
            })
        } else {
            cpfp_error_msg
        };
        let (status, exit_maturing) = if remaining == 0 && !sweep_txids.is_empty() {
            (RecoveryStatus::Settled, false)
        } else {
            (RecoveryStatus::Exiting, true)
        };

        Ok(RecoveryDrainReceipt {
            mode_used: RecoveryMode::UnilateralExit,
            status,
            sweep_txids,
            swept_amount_sats,
            remaining_balance_sats: remaining,
            broadcast_height: tip_height,
            exit_maturing,
            movement_id: None,
            exits_needing_cpfp,
            cpfp_warning,
        })
    }

    async fn last_movement_id(&self) -> Result<Option<u64>, BackendError> {
        let history = self
            .wallet
            .history()
            .await
            .map_err(|e| BackendError::Internal(format!("bark history lookup failed: {e:#}")))?;
        Ok(history.iter().map(|m| m.id.0 as u64).max())
    }

    async fn history_since(
        &self,
        after_movement_id: Option<u64>,
    ) -> Result<Vec<WalletMovementSummary>, BackendError> {
        let history = self
            .wallet
            .history()
            .await
            .map_err(|e| BackendError::Internal(format!("bark history lookup failed: {e:#}")))?;
        let threshold = after_movement_id.unwrap_or(0);
        let mut out = Vec::new();
        for mv in history {
            let mid = mv.id.0 as u64;
            if mid <= threshold {
                continue;
            }
            let status = match mv.status {
                MovementStatus::Pending => "pending",
                MovementStatus::Successful => "successful",
                MovementStatus::Failed => "failed",
                MovementStatus::Canceled => "canceled",
            };
            let destination = mv
                .sent_to
                .first()
                .map(|d| d.destination.to_string());
            let sent_sats = mv
                .sent_to
                .iter()
                .map(|d| d.amount.to_sat())
                .sum::<u64>();
            let payment_hash_hex = mv
                .lightning_payment_hash()
                .map(|h| bytes_to_hex(h.as_ref()));
            out.push(WalletMovementSummary {
                movement_id: mid,
                kind: format!("{}:{}", mv.subsystem.name, mv.subsystem.kind),
                status: status.to_string(),
                destination,
                sent_sats,
                txid: Some(format!("bark:movement:{}", mv.id.0)),
                payment_hash_hex,
            });
        }
        out.sort_by_key(|m| m.movement_id);
        Ok(out)
    }

    async fn consolidate_vtxos(
        &self,
        min_vtxo_count: usize,
        max_exit_depth: u16,
        force: bool,
    ) -> Result<ConsolidationReceipt, BackendError> {
        let spendable = self
            .wallet
            .spendable_vtxos()
            .await
            .map_err(|e| BackendError::Internal(format!("bark spendable_vtxos failed: {e:#}")))?;
        let vtxo_count = spendable.len();
        let total_sats: u64 = spendable.iter().map(|v| v.amount().to_sat()).sum();
        let current_max_depth: u16 = spendable.iter().map(|v| v.exit_depth).max().unwrap_or(0);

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

        // Never double-schedule if a round is already actively locking funds OR an immediate
        // delegated consolidation/refresh round is already pending in Bark (where inputs stay
        // Spendable for ~90s until the ASP locks them).
        let bal = self.balance().await?;
        if bal.pending_in_round_sats > 0 {
            return Ok(ConsolidationReceipt {
                triggered: false,
                vtxo_count,
                total_sats,
                max_exit_depth: current_max_depth,
                round_id: None,
                mode: "noop".to_string(),
                reason: Some(format!(
                    "round already in flight ({} sats locked)",
                    bal.pending_in_round_sats
                )),
            });
        }
        if let Some(round) = self.active_or_immediate_round().await? {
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

        let ids: Vec<_> = spendable.iter().map(|v| v.id()).collect();
        match self.auto_refresh_mode {
            AutoRefreshMode::Delegated => {
                let state = self
                    .wallet
                    .refresh_vtxos_delegated(ids)
                    .await
                    .map_err(|e| {
                        BackendError::Unavailable(format!(
                            "bark delegated consolidation failed: {e:#}"
                        ))
                    })?;
                Ok(ConsolidationReceipt {
                    triggered: state.is_some(),
                    vtxo_count,
                    total_sats,
                    max_exit_depth: current_max_depth,
                    round_id: state.as_ref().map(|s| s.id().to_string()),
                    mode: "delegated".to_string(),
                    reason: if state.is_none() {
                        Some("bark reported no vTXOs eligible for delegated refresh".to_string())
                    } else {
                        None
                    },
                })
            }
            AutoRefreshMode::SelfSigned => {
                let status = self.wallet.refresh_vtxos(ids).await.map_err(|e| {
                    BackendError::Unavailable(format!(
                        "bark self-signed consolidation failed: {e:#}"
                    ))
                })?;
                Ok(ConsolidationReceipt {
                    triggered: status.is_some(),
                    vtxo_count,
                    total_sats,
                    max_exit_depth: current_max_depth,
                    round_id: status.as_ref().map(|s| format!("{s:?}")),
                    mode: "self-signed".to_string(),
                    reason: if status.is_none() {
                        Some("bark reported no vTXOs eligible for interactive refresh".to_string())
                    } else {
                        None
                    },
                })
            }
            AutoRefreshMode::Disabled => {
                if !force {
                    return Ok(ConsolidationReceipt {
                        triggered: false,
                        vtxo_count,
                        total_sats,
                        max_exit_depth: current_max_depth,
                        round_id: None,
                        mode: "disabled".to_string(),
                        reason: Some(
                            "auto_refresh_mode is disabled; pass force=true for manual consolidation"
                                .to_string(),
                        ),
                    });
                }
                let state = self
                    .wallet
                    .refresh_vtxos_delegated(ids)
                    .await
                    .map_err(|e| {
                        BackendError::Unavailable(format!(
                            "bark manual consolidation failed: {e:#}"
                        ))
                    })?;
                Ok(ConsolidationReceipt {
                    triggered: state.is_some(),
                    vtxo_count,
                    total_sats,
                    max_exit_depth: current_max_depth,
                    round_id: state.as_ref().map(|s| s.id().to_string()),
                    mode: "delegated".to_string(),
                    reason: if state.is_none() {
                        Some("bark reported no vTXOs eligible for delegated refresh".to_string())
                    } else {
                        None
                    },
                })
            }
        }
    }

    async fn shutdown(&self) -> Result<(), BackendError> {
        // Flush scheduled delegated refreshes before releasing the wallet handle so offline
        // expiry protection remains registered with the ASP.
        let _ = self.wallet.shutdown_refresh_manager().await;
        Ok(())
    }
}

struct WalletPoolState {
    wallets: HashMap<SessionId, Arc<BarkSessionWallet>>,
    lru: VecDeque<SessionId>,
}

struct SharedOnchainCpfp {
    wallet: Arc<RwLock<OnchainWallet>>,
    address: String,
}

/// Manages a bounded LRU pool of isolated per-session [`BarkSessionWallet`] instances
/// derived deterministically from a single master `vtxorun` seed via HKDF-SHA256,
/// plus one shared master on-chain CPFP anchor wallet for unilateral exit fee-bumping.
pub struct BarkWalletProvider {
    config: BarkWalletProviderConfig,
    pool: Mutex<WalletPoolState>,
    shared_onchain_cpfp: OnceCell<SharedOnchainCpfp>,
}

impl BarkWalletProvider {
    pub fn new(config: BarkWalletProviderConfig) -> Result<Self, BackendError> {
        let sessions_dir = config.root_dir.join("sessions");
        std::fs::create_dir_all(&sessions_dir).map_err(|e| {
            BackendError::Internal(format!(
                "failed to create bark sessions root {}: {e}",
                sessions_dir.display()
            ))
        })?;
        Ok(Self {
            config,
            pool: Mutex::new(WalletPoolState {
                wallets: HashMap::new(),
                lru: VecDeque::new(),
            }),
            shared_onchain_cpfp: OnceCell::new(),
        })
    }

    async fn get_or_init_onchain_cpfp(&self) -> Result<&SharedOnchainCpfp, BackendError> {
        self.shared_onchain_cpfp
            .get_or_try_init(|| async {
                let db_path = self.config.root_dir.join("onchain-cpfp.sqlite");
                let db = SqliteClient::open(&db_path).map_err(|e| {
                    BackendError::Internal(format!(
                        "failed to open shared on-chain CPFP wallet db {}: {e:#}",
                        db_path.display()
                    ))
                })?;
                let seed =
                    derive_onchain_cpfp_seed(&self.config.master_seed, self.config.network);
                let mut wallet =
                    OnchainWallet::load_or_create(self.config.network, seed, Arc::new(db))
                        .await
                        .map_err(|e| {
                            BackendError::Internal(format!(
                                "failed to load shared on-chain CPFP wallet: {e:#}"
                            ))
                        })?;
                // Reuse index 0 deterministically across restarts so operators get one stable address.
                let keychain = bark::onchain::bdk_wallet::KeychainKind::External;
                let address = wallet.peek_address(keychain, 0).address.to_string();
                if wallet.derivation_index(keychain).is_none() {
                    let _ = OnchainWalletTrait::address(&mut wallet).await;
                }
                Ok(SharedOnchainCpfp {
                    wallet: Arc::new(RwLock::new(wallet)),
                    address,
                })
            })
            .await
    }

    pub fn config(&self) -> &BarkWalletProviderConfig {
        &self.config
    }

    pub fn session_dir(&self, session_id: &SessionId) -> Result<PathBuf, BackendError> {
        validate_session_id_for_path(session_id)
            .map_err(|e| BackendError::TxRejected(e.to_string()))?;
        Ok(self.config.root_dir.join("sessions").join(&session_id.0))
    }

    /// Opens and returns the concrete [`BarkSessionWallet`] (useful for tests/diagnostics).
    pub async fn open_bark_wallet(
        &self,
        session_id: &SessionId,
    ) -> Result<Arc<BarkSessionWallet>, BackendError> {
        let mut evicted: Option<Arc<BarkSessionWallet>> = None;
        {
            let mut pool = self.pool.lock().await;
            if let Some(existing) = pool.wallets.get(session_id).cloned() {
                pool.lru.retain(|id| id != session_id);
                pool.lru.push_back(session_id.clone());
                return Ok(existing);
            }
            let max_open = self.config.max_open_wallets.max(1);
            if pool.wallets.len() >= max_open {
                if let Some(oldest_id) = pool.lru.pop_front() {
                    evicted = pool.wallets.remove(&oldest_id);
                }
            }
        }

        if let Some(old_wallet) = evicted {
            let _ = old_wallet.shutdown().await;
        }

        let dir = self.session_dir(session_id)?;
        let derived_seed = derive_session_bark_seed(
            &self.config.master_seed,
            self.config.network,
            session_id,
        )
        .map_err(|e| BackendError::Internal(e.to_string()))?;
        let bark_seed = WalletSeed::new_from_seed(self.config.network, &derived_seed);
        let bark_config = self.config.load_bark_config(&dir)?;
        let run_daemon = self.config.should_run_daemon();
        let onchain_cpfp = Some(Arc::clone(&self.get_or_init_onchain_cpfp().await?.wallet));

        let opened = Arc::new(
            BarkSessionWallet::open(
                dir,
                self.config.network,
                bark_seed,
                bark_config,
                self.config.auto_refresh_mode,
                run_daemon,
                onchain_cpfp,
                self.config.open_options,
            )
            .await?,
        );

        let mut pool = self.pool.lock().await;
        if let Some(existing) = pool.wallets.get(session_id).cloned() {
            pool.lru.retain(|id| id != session_id);
            pool.lru.push_back(session_id.clone());
            return Ok(existing);
        }
        pool.wallets.insert(session_id.clone(), Arc::clone(&opened));
        pool.lru.push_back(session_id.clone());
        Ok(opened)
    }
}

#[async_trait]
impl SessionWalletProvider for BarkWalletProvider {
    fn network(&self) -> Network {
        self.config.network
    }

    async fn chain_tip(&self) -> Result<ChainTip, BackendError> {
        let existing = {
            let pool = self.pool.lock().await;
            pool.wallets.values().next().cloned()
        };
        if let Some(wallet) = existing {
            return wallet.chain_tip().await;
        }
        // Fallback when no session wallet is open yet: return wall-clock unix time with height 0
        // (individual session wallets query live Esplora/bitcoind tip once opened).
        Ok(ChainTip {
            height: 0,
            unix_time: current_unix_time()?,
        })
    }

    async fn open_wallet(
        &self,
        session_id: &SessionId,
    ) -> Result<Arc<dyn SessionWallet>, BackendError> {
        let wallet = self.open_bark_wallet(session_id).await?;
        Ok(wallet)
    }

    fn wallet_dir(&self, session_id: &SessionId) -> Result<String, BackendError> {
        let path = self.session_dir(session_id)?;
        Ok(path.to_string_lossy().into_owned())
    }

    async fn close_wallet(&self, session_id: &SessionId) -> Result<(), BackendError> {
        let removed = {
            let mut pool = self.pool.lock().await;
            pool.lru.retain(|id| id != session_id);
            pool.wallets.remove(session_id)
        };
        if let Some(wallet) = removed {
            wallet.shutdown().await?;
        }
        Ok(())
    }

    fn is_wallet_open(&self, session_id: &SessionId) -> bool {
        self.pool
            .try_lock()
            .map(|pool| pool.wallets.contains_key(session_id))
            .unwrap_or(false)
    }

    async fn onchain_cpfp_info(&self) -> Result<Option<OnchainCpfpInfo>, BackendError> {
        let shared = self.get_or_init_onchain_cpfp().await?;
        let balance_sats = {
            let guard = shared.wallet.read().await;
            OnchainWalletTrait::balance(&*guard).await.to_sat()
        };
        Ok(Some(OnchainCpfpInfo {
            address: shared.address.clone(),
            balance_sats,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::in_process_signer::InProcessPolicySigner;
    use crate::signer::{PolicySigner, SignSessionRecoveryRequest};
    use crate::treasury::derive_treasury;
    use crate::types::{PolicyLock, Session, SessionStatus};
    use secp256k1::{PublicKey, SecretKey};

    #[test]
    fn fee_rate_conversion_rounds_up_and_rejects_zero_or_overflow() {
        assert_eq!(checked_fee_rate_sat_vb(1).unwrap(), 1);
        assert_eq!(checked_fee_rate_sat_vb(250).unwrap(), 1);
        assert_eq!(checked_fee_rate_sat_vb(251).unwrap(), 2);
        assert!(matches!(
            checked_fee_rate_sat_vb(0),
            Err(BackendError::Unavailable(_))
        ));
        assert!(matches!(
            checked_fee_rate_sat_vb(u64::MAX),
            Err(BackendError::Internal(_))
        ));
    }

    #[test]
    fn auto_refresh_mode_maps_all_three_strategies() {
        assert_eq!(
            BarkWalletProviderConfig::to_bark_auto_refresh_strategy(AutoRefreshMode::Delegated),
            AutoRefreshStrategy::Delegated
        );
        assert_eq!(
            BarkWalletProviderConfig::to_bark_auto_refresh_strategy(AutoRefreshMode::SelfSigned),
            AutoRefreshStrategy::SelfSigned
        );
        assert_eq!(
            BarkWalletProviderConfig::to_bark_auto_refresh_strategy(AutoRefreshMode::Disabled),
            AutoRefreshStrategy::Disabled
        );
    }

    #[tokio::test]
    async fn validate_session_recovery_auth_verifies_signature_and_treasury_binding() {
        let secp = Secp256k1::new();
        let agent_pk =
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x01; 32]).unwrap());
        let policy_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let recovery_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();
        let agent_rec_pk =
            PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[0x04; 32]).unwrap());
        let signer = InProcessPolicySigner::new(policy_sk, recovery_sk);
        let treasury =
            derive_treasury(agent_rec_pk, signer.recovery_pubkey(), 144, Network::Regtest)
                .unwrap();

        let session = Session {
            session_id: SessionId("sess-rec-1".to_string()),
            status: SessionStatus::Closing,
            policy_lock: PolicyLock {
                agent_pubkey: agent_pk,
                policy_pubkey: signer.policy_pubkey(),
                recovery_pubkey: signer.recovery_pubkey(),
                csv_delay_blocks: 144,
            },
            agent_recovery_pubkey: agent_rec_pk,
            server_recovery_pubkey: signer.recovery_pubkey(),
            recovery_csv_blocks: 144,
            treasury_address: treasury.treasury_address.clone(),
            treasury_internal_key_hex: treasury.treasury_internal_key_hex,
            treasury_destination: Destination(treasury.treasury_address.clone()),
            cap_sats: 50_000,
            spent_sats: 0,
            reserved_sats: 0,
            allowlisted_destinations: vec![],
            expires_at: 2_000,
            created_at: 1_000,
            updated_at: 1_000,
        };

        let sig = signer
            .sign_session_recovery(&SignSessionRecoveryRequest {
                session: session.clone(),
                sweep_destination: Destination(treasury.treasury_address.clone()),
                mode: RecoveryMode::Auto,
                fee_rate_sat_vb: Some(2),
                total_balance_sats: 10_000,
                idempotency_key: "rec-1".to_string(),
                current_block_height: 850_144,
                current_time: 1_500,
            })
            .await
            .unwrap();

        let auth = SessionRecoveryAuth {
            session_id: session.session_id.clone(),
            destination: Destination(treasury.treasury_address.clone()),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-1".to_string(),
            sweep_digest_hex: sig.sweep_digest_hex,
            recovery_signature_hex: sig.recovery_signature_hex,
            recovery_pubkey: signer.recovery_pubkey(),
        };

        assert!(validate_session_recovery_auth(&auth, &treasury.treasury_address, Network::Regtest).is_ok());

        // Rejects wrong network.
        assert!(validate_session_recovery_auth(&auth, &treasury.treasury_address, Network::Signet).is_err());

        // Rejects tampered signature.
        let mut tampered = auth.clone();
        tampered.recovery_signature_hex = "00".repeat(64);
        assert!(validate_session_recovery_auth(&tampered, &treasury.treasury_address, Network::Regtest).is_err());
    }
}
