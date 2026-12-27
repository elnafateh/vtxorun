use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ark::vtxo::policy::signing::VtxoSigner;
use ark::Address as ArkAddress;
use async_trait::async_trait;
use bark::movement::MovementId;
use bark::vtxo::{VtxoLockHolder, VtxoStateKind};
use bark::{AutoRefreshStrategy, Config, OpenWalletArgs, Wallet, WalletSeed};
use bitcoin::absolute::LockTime;
use bitcoin::sighash::{self, SighashCache};
use bitcoin::{
    Address as BitcoinAddress, Amount, Network, Sequence, Transaction, TxIn, TxOut, Witness,
};
use secp256k1::schnorr::Signature as SchnorrSignature;
use secp256k1::{Message, Secp256k1};

use crate::backend::{
    ArkBackend, ArkoorReceipt, ArkoorSubmission, ChainTip, DiscoveredVtxo, FundingAddress,
    RecoverySweepReceipt, RecoverySweepSubmission,
};
use crate::error::BackendError;
use crate::signer::compute_recovery_sweep_digest;
use crate::types::{bytes_to_hex, RefreshConflict, SessionId};

/// Hook for driving a Bark unilateral exit and final sweep to the session treasury.
///
/// [`BarkBackend`] installs [`DefaultBarkRecoverySweepDriver`] by default; callers can override
/// it with [`BarkBackend::with_recovery_sweep_driver`]. Bark 0.9.1 does not expose one
/// synchronous "broadcast signed sweep" call, so the driver composes:
///
/// 1. `Wallet::get_full_vtxo` and `ark::Vtxo::transactions()` for the pre-signed exit chain.
/// 2. `Wallet::exit_mgr().start_exit_for_vtxos(...)` plus `Exit::progress_exits(&wallet)`
///    (with `Exit::exits_needing_cpfp` / `Exit::provide_cpfp_tx` or
///    `Exit::progress_exits_with_cpfp` when fee-bumping is required).
/// 3. Once `Exit::list_claimable()` reports the vTXO claimable after the CSV delta,
///    `Exit::drain_exits(&exits, wallet, destination, fee_rate)` builds and signs the claim
///    PSBT through `bark::Wallet`'s `ark::vtxo::policy::signing::VtxoSigner` implementation.
/// 4. `ChainSource::broadcast_tx` (or `broadcast_package`) to publish the claim transaction.
///
/// A policy-signed sweep must replace Bark's implicit `VtxoPolicy::Pubkey` signing with the
/// session recovery policy, for example by implementing
/// `ark::vtxo::policy::signing::VtxoSigner` for the recovery key and signing the claim
/// inputs with `VtxoSigner::sign_input`, then returning the broadcast txid and tip height.
#[async_trait]
pub trait BarkRecoverySweepDriver: Send + Sync {
    async fn broadcast_recovery_sweep(
        &self,
        wallet: &Wallet,
        submission: &RecoverySweepSubmission,
        destination: &BitcoinAddress,
    ) -> Result<RecoverySweepReceipt, BackendError>;
}

/// Default live [`BarkRecoverySweepDriver`] implementing a policy-authorized unilateral exit.
///
/// The driver verifies the recovery signature and digest produced by [`crate::PolicySigner`],
/// drives the Bark exit state machine (`start_exit_for_vtxos`, `progress_exits`,
/// `list_claimable`), validates the exact sweep output before signing, signs the claim input via
/// [`ark::vtxo::policy::signing::VtxoSigner::sign_input`], and broadcasts the claim transaction
/// through Bark's chain source.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultBarkRecoverySweepDriver;

impl DefaultBarkRecoverySweepDriver {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl BarkRecoverySweepDriver for DefaultBarkRecoverySweepDriver {
    async fn broadcast_recovery_sweep(
        &self,
        wallet: &Wallet,
        submission: &RecoverySweepSubmission,
        destination: &BitcoinAddress,
    ) -> Result<RecoverySweepReceipt, BackendError> {
        let ops = WalletSweepOps { wallet };
        execute_bark_recovery_sweep(&ops, submission, destination).await
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SweepVtxoInfo {
    amount_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SweepExitStatus {
    claimable: bool,
    state: String,
    claimable_height: Option<u32>,
}

#[derive(Debug, Clone)]
struct SweepInput {
    outpoint: bitcoin::OutPoint,
    amount_sats: u64,
    sweep_amount_sats: u64,
    fee_sats: u64,
}

#[async_trait]
trait BarkSweepOps: Send + Sync {
    async fn sweep_vtxo(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> Result<SweepVtxoInfo, BackendError>;

    async fn start_exit(&self, outpoint: bitcoin::OutPoint) -> Result<(), BackendError>;

    async fn progress_exits(&self, outpoint: bitcoin::OutPoint) -> Result<(), BackendError>;

    async fn exit_status(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> Result<SweepExitStatus, BackendError>;

    async fn build_unsigned_sweep_tx(
        &self,
        input: &SweepInput,
        destination: &BitcoinAddress,
    ) -> Result<Transaction, BackendError>;

    async fn sign_sweep_tx(
        &self,
        tx: &mut Transaction,
        input: &SweepInput,
    ) -> Result<(), BackendError>;

    async fn broadcast_sweep_tx(
        &self,
        tx: &Transaction,
        outpoint: bitcoin::OutPoint,
    ) -> Result<u32, BackendError>;
}

struct WalletSweepOps<'a> {
    wallet: &'a Wallet,
}

#[async_trait]
impl<'a> BarkSweepOps for WalletSweepOps<'a> {
    async fn sweep_vtxo(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> Result<SweepVtxoInfo, BackendError> {
        let vtxo_id: ark::VtxoId = outpoint.into();
        let vtxo = self
            .wallet
            .get_vtxo_by_id(vtxo_id)
            .await
            .map_err(|e| {
                BackendError::VtxoNotFound(format!("bark recovery sweep vtxo {outpoint}: {e:#}"))
            })?;
        ensure_recovery_exit_wallet_vtxo(&vtxo)?;
        if vtxo.point() != outpoint {
            return Err(BackendError::TxRejected(format!(
                "bark recovery sweep vtxo id {outpoint} resolved to outpoint {}",
                vtxo.point()
            )));
        }
        Ok(SweepVtxoInfo {
            amount_sats: vtxo.amount().to_sat(),
        })
    }

    async fn start_exit(&self, outpoint: bitcoin::OutPoint) -> Result<(), BackendError> {
        let vtxo_id: ark::VtxoId = outpoint.into();
        let full = self
            .wallet
            .get_full_vtxo(vtxo_id)
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "failed to load full bark vtxo {outpoint} for recovery exit: {e:#}"
                ))
            })?;
        if full.point() != outpoint {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo id {outpoint} resolved to outpoint {} while starting recovery exit",
                full.point()
            )));
        }
        let bare = full.to_bare();
        self.wallet
            .exit_mgr()
            .start_exit_for_vtxos(std::slice::from_ref(&bare))
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "failed to start bark unilateral exit for vtxo {outpoint}: {e:#}"
                ))
            })
    }

    async fn progress_exits(&self, outpoint: bitcoin::OutPoint) -> Result<(), BackendError> {
        let vtxo_id: ark::VtxoId = outpoint.into();
        let statuses = self
            .wallet
            .exit_mgr()
            .progress_exits(self.wallet)
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "failed to progress bark unilateral exit for vtxo {outpoint}: {e:#}"
                ))
            })?;

        if let Some(statuses) = statuses {
            if let Some(status) = statuses.iter().find(|s| s.vtxo_id == vtxo_id) {
                if let Some(error) = &status.error {
                    return Err(BackendError::Unavailable(format!(
                        "bark unilateral exit for vtxo {outpoint} failed in state {}: {error}",
                        status.state.kind()
                    )));
                }
            }
        }

        if !self.wallet.exit_mgr().exits_needing_cpfp().await.is_empty() {
            self.wallet
                .exit_mgr()
                .progress_exits_with_cpfp(self.wallet, None)
                .await
                .map_err(|e| {
                    BackendError::Unavailable(format!(
                        "bark unilateral exit fee-bumping for vtxo {outpoint} failed: {e:#}"
                    ))
                })?;
        }
        Ok(())
    }

    async fn exit_status(
        &self,
        outpoint: bitcoin::OutPoint,
    ) -> Result<SweepExitStatus, BackendError> {
        let vtxo_id: ark::VtxoId = outpoint.into();
        let listed_claimable = self
            .wallet
            .exit_mgr()
            .list_claimable()
            .await
            .iter()
            .any(|exit| exit.id() == vtxo_id);
        let status = self
            .wallet
            .exit_mgr()
            .get_exit_status(vtxo_id, false, false)
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "failed to read bark unilateral exit status for vtxo {outpoint}: {e:#}"
                ))
            })?;
        match status {
            Some(status) => Ok(SweepExitStatus {
                claimable: listed_claimable && status.state.is_claimable(),
                state: status.state.kind().to_string(),
                claimable_height: status.state.claimable_height().map(|h| h.to_u32()),
            }),
            None => Ok(SweepExitStatus {
                claimable: listed_claimable,
                state: if listed_claimable {
                    "claimable".to_string()
                } else {
                    "not-started".to_string()
                },
                claimable_height: None,
            }),
        }
    }

    async fn build_unsigned_sweep_tx(
        &self,
        input: &SweepInput,
        destination: &BitcoinAddress,
    ) -> Result<Transaction, BackendError> {
        let vtxo_id: ark::VtxoId = input.outpoint.into();
        let full = self
            .wallet
            .get_full_vtxo(vtxo_id)
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "failed to load full bark vtxo {} while building recovery sweep: {e:#}",
                    input.outpoint
                ))
            })?;
        if full.point() != input.outpoint || full.amount().to_sat() != input.amount_sats {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo {} changed during recovery sweep construction (outpoint {}, amount {} sats)",
                input.outpoint,
                full.point(),
                full.amount().to_sat()
            )));
        }
        let clause = VtxoSigner::find_signable_clause(self.wallet, &full)
            .await
            .ok_or_else(|| {
                BackendError::TxRejected(format!(
                    "bark vtxo {} has no clause signable by this wallet for recovery sweep",
                    input.outpoint
                ))
            })?;
        let tip = self.wallet.chain().tip().await.map_err(|e| {
            BackendError::Unavailable(format!(
                "bark chain tip lookup failed while building recovery sweep for vtxo {}: {e:#}",
                input.outpoint
            ))
        })?;
        let lock_time = LockTime::from_height(tip.to_u32()).map_err(|e| {
            BackendError::Internal(format!(
                "bark tip height {} cannot be used as recovery sweep locktime: {e}",
                tip.to_u32()
            ))
        })?;

        Ok(Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time,
            input: vec![TxIn {
                previous_output: full.point(),
                script_sig: Default::default(),
                sequence: clause.sequence().unwrap_or(Sequence::ZERO),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(input.sweep_amount_sats),
                script_pubkey: destination.script_pubkey(),
            }],
        })
    }

    async fn sign_sweep_tx(
        &self,
        tx: &mut Transaction,
        input: &SweepInput,
    ) -> Result<(), BackendError> {
        let vtxo_id: ark::VtxoId = input.outpoint.into();
        let full = self
            .wallet
            .get_full_vtxo(vtxo_id)
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "failed to load full bark vtxo {} while signing recovery sweep: {e:#}",
                    input.outpoint
                ))
            })?;
        if full.point() != input.outpoint || full.amount().to_sat() != input.amount_sats {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo {} changed before recovery sweep signing",
                input.outpoint
            )));
        }
        if tx.input.len() != 1 || tx.input[0].previous_output != input.outpoint {
            return Err(BackendError::TxRejected(format!(
                "recovery sweep tx inputs do not match vtxo {}",
                input.outpoint
            )));
        }

        let prevouts_vec = vec![full.txout()];
        let prevouts = sighash::Prevouts::All(&prevouts_vec);
        let witness = {
            let mut sighash_cache = SighashCache::new(&*tx);
            VtxoSigner::sign_input(self.wallet, &full, 0, &mut sighash_cache, &prevouts)
                .await
                .map_err(|e| {
                    BackendError::TxRejected(format!(
                        "bark recovery sweep signing failed for vtxo {}: {e}",
                        input.outpoint
                    ))
                })?
        };
        tx.input[0].witness = witness;
        Ok(())
    }

    async fn broadcast_sweep_tx(
        &self,
        tx: &Transaction,
        outpoint: bitcoin::OutPoint,
    ) -> Result<u32, BackendError> {
        let txid = tx.compute_txid();
        self.wallet
            .chain()
            .broadcast_tx(tx)
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "bark recovery sweep broadcast failed for vtxo {outpoint} txid {txid}: {e:#}"
                ))
            })?;
        let tip = self.wallet.chain().tip().await.map_err(|e| {
            BackendError::Unavailable(format!(
                "bark chain tip lookup failed after broadcasting recovery sweep for vtxo {outpoint} txid {txid}: {e:#}"
            ))
        })?;
        Ok(tip.to_u32())
    }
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

fn validate_policy_authorization(
    submission: &RecoverySweepSubmission,
    destination: &BitcoinAddress,
) -> Result<(), BackendError> {
    let submitted_destination = BitcoinAddress::from_str(&submission.destination.0)
        .map_err(|e| {
            BackendError::TxRejected(format!(
                "invalid recovery sweep destination '{}': {e}",
                submission.destination.0
            ))
        })?
        .assume_checked();
    if submitted_destination != *destination
        || submitted_destination.script_pubkey() != destination.script_pubkey()
    {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep destination '{}' does not match policy-approved output destination '{}'",
            destination, submission.destination.0
        )));
    }

    let expected_digest = compute_recovery_sweep_digest(
        &submission.session_id,
        &submission.input_outpoint,
        &submission.destination,
        submission.sweep_amount_sats,
        submission.fee_sats,
    );
    let expected_digest_hex = bytes_to_hex(&expected_digest);
    if expected_digest_hex != submission.sweep_digest_hex {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep digest mismatch for vtxo {}: policy signed {}, request carries {}",
            submission.input_outpoint, expected_digest_hex, submission.sweep_digest_hex
        )));
    }

    let signature_bytes = decode_hex(&submission.recovery_signature_hex).map_err(|e| {
        BackendError::TxRejected(format!(
            "invalid recovery sweep signature encoding for vtxo {}: {e}",
            submission.input_outpoint
        ))
    })?;
    let signature = SchnorrSignature::from_slice(&signature_bytes).map_err(|e| {
        BackendError::TxRejected(format!(
            "invalid recovery sweep signature for vtxo {}: {e}",
            submission.input_outpoint
        ))
    })?;
    let secp = Secp256k1::new();
    let message = Message::from_digest(expected_digest);
    let (xonly, _) = submission.recovery_pubkey.x_only_public_key();
    secp.verify_schnorr(&signature, &message, &xonly)
        .map_err(|e| {
            BackendError::TxRejected(format!(
                "recovery sweep signature verification failed for vtxo {}: {e}",
                submission.input_outpoint
            ))
        })
}

fn validate_sweep_tx(
    tx: &Transaction,
    input: &SweepInput,
    destination: &BitcoinAddress,
) -> Result<(), BackendError> {
    if tx.input.len() != 1 || tx.input[0].previous_output != input.outpoint {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep tx must spend exactly input vtxo {}",
            input.outpoint
        )));
    }
    if tx.output.len() != 1 {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep tx must contain exactly one output, got {}",
            tx.output.len()
        )));
    }
    let output = &tx.output[0];
    if output.script_pubkey != destination.script_pubkey() {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep output script does not match policy-approved destination {}",
            destination
        )));
    }
    let output_sats = output.value.to_sat();
    if output_sats != input.sweep_amount_sats {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep output amount mismatch: expected policy-approved {} sats, got {} sats",
            input.sweep_amount_sats, output_sats
        )));
    }
    let actual_fee = input
        .amount_sats
        .checked_sub(output_sats)
        .ok_or_else(|| {
            BackendError::TxRejected(format!(
                "recovery sweep output {} sats exceeds input vtxo amount {} sats",
                output_sats, input.amount_sats
            ))
        })?;
    if actual_fee != input.fee_sats {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep fee mismatch: policy approved {} sats, transaction pays {} sats",
            input.fee_sats, actual_fee
        )));
    }
    Ok(())
}

fn unclaimable_exit_error(
    outpoint: bitcoin::OutPoint,
    status: &SweepExitStatus,
) -> BackendError {
    match status.state.as_str() {
        "claimed" | "vtxo-already-spent" | "vtxo-swept" | "canceled" => {
            BackendError::TxRejected(format!(
                "bark unilateral exit for vtxo {outpoint} is no longer claimable (state: {})",
                status.state
            ))
        }
        state => {
            let mut message = format!(
                "bark recovery sweep for vtxo {outpoint} is not claimable yet (exit state: {state})"
            );
            if let Some(height) = status.claimable_height {
                message.push_str(&format!(
                    "; claimable at block height {height}, current progress is still maturing"
                ));
            }
            message.push_str("; retry after the unilateral exit confirms and satisfies the CSV timelock");
            BackendError::Unavailable(message)
        }
    }
}

async fn execute_bark_recovery_sweep<O: BarkSweepOps>(
    ops: &O,
    submission: &RecoverySweepSubmission,
    destination: &BitcoinAddress,
) -> Result<RecoverySweepReceipt, BackendError> {
    validate_policy_authorization(submission, destination)?;

    let info = ops.sweep_vtxo(submission.input_outpoint).await?;
    validate_sweep_amounts(
        info.amount_sats,
        submission.sweep_amount_sats,
        submission.fee_sats,
    )?;

    ops.start_exit(submission.input_outpoint).await?;
    ops.progress_exits(submission.input_outpoint).await?;

    let status = ops.exit_status(submission.input_outpoint).await?;
    if !status.claimable {
        return Err(unclaimable_exit_error(submission.input_outpoint, &status));
    }

    let input = SweepInput {
        outpoint: submission.input_outpoint,
        amount_sats: info.amount_sats,
        sweep_amount_sats: submission.sweep_amount_sats,
        fee_sats: submission.fee_sats,
    };
    let mut tx = ops.build_unsigned_sweep_tx(&input, destination).await?;
    validate_sweep_tx(&tx, &input, destination)?;
    ops.sign_sweep_tx(&mut tx, &input).await?;
    if tx.input.iter().any(|tx_in| tx_in.witness.is_empty()) {
        return Err(BackendError::Internal(format!(
            "signed recovery sweep for vtxo {} is missing an input witness",
            submission.input_outpoint
        )));
    }
    let broadcast_height = ops
        .broadcast_sweep_tx(&tx, submission.input_outpoint)
        .await?;
    Ok(RecoverySweepReceipt {
        sweep_txid: tx.compute_txid().to_string(),
        broadcast_height,
    })
}

/// [`ArkBackend`] backed by a dedicated `bark::Wallet`.
///
/// Each backend instance is expected to map to one wallet/session and must use a `data_dir`
/// separate from the `vtxorun-store` SQLite database. Bark state is confined to that directory.
pub struct BarkBackend {
    wallet: Arc<Wallet>,
    data_dir: PathBuf,
    network: Network,
    recovery_sweep_driver: Option<Arc<dyn BarkRecoverySweepDriver>>,
    /// Serializes the isolate-lock/send/verify/unlock critical section for arkoor spends.
    spend_guard: tokio::sync::Mutex<()>,
}

/// Options controlling how [`BarkBackend`] opens its underlying [`Wallet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarkOpenOptions {
    pub run_daemon: bool,
    pub create_if_not_exists: bool,
    pub create_without_server: bool,
    pub skip_recovery: bool,
}

impl Default for BarkOpenOptions {
    fn default() -> Self {
        Self {
            run_daemon: false,
            create_if_not_exists: true,
            create_without_server: false,
            skip_recovery: false,
        }
    }
}

impl BarkBackend {
    /// Opens (or creates) a Bark wallet in `data_dir`.
    ///
    /// Bark's change split factor is pinned to 1 because [`ArkBackend::submit_arkoor_tx`]
    /// returns a single optional change vTXO.
    pub async fn open(
        data_dir: impl Into<PathBuf>,
        network: Network,
        seed: WalletSeed,
        config: Config,
        run_daemon: bool,
    ) -> Result<Self, BackendError> {
        Self::open_with_options(
            data_dir,
            network,
            seed,
            config,
            BarkOpenOptions {
                run_daemon,
                ..Default::default()
            },
        )
        .await
    }

    /// Opens (or creates) a Bark wallet with explicit [`OpenWalletArgs`] behavior.
    pub async fn open_with_options(
        data_dir: impl Into<PathBuf>,
        network: Network,
        seed: WalletSeed,
        mut config: Config,
        options: BarkOpenOptions,
    ) -> Result<Self, BackendError> {
        let data_dir = data_dir.into();
        std::fs::create_dir_all(&data_dir).map_err(|e| {
            BackendError::Internal(format!(
                "failed to create bark data directory {}: {e}",
                data_dir.display()
            ))
        })?;
        config.change_vtxo_split_factor = 1;
        // Session-bound funding vTXOs must never be automatically refreshed/replaced by Bark.
        // Bark still documents a scheduled delegated refresh path when reachable; detection in
        // `SessionManager::sync_session` rejects any outpoint replacement.
        config.auto_refresh_strategy = AutoRefreshStrategy::Disabled;

        let wallet = Wallet::open(
            network,
            seed,
            config,
            OpenWalletArgs {
                datadir: Some(data_dir.clone()),
                run_daemon: options.run_daemon,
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
            data_dir,
            network,
            recovery_sweep_driver: None,
            spend_guard: tokio::sync::Mutex::new(()),
        })
    }

    pub fn with_recovery_sweep_driver(
        mut self,
        driver: Arc<dyn BarkRecoverySweepDriver>,
    ) -> Self {
        self.recovery_sweep_driver = Some(driver);
        self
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

    /// Allocates a fresh session-bound Ark funding address using `new_address_with_index()`.
    pub async fn allocate_session_funding_address(&self) -> Result<FundingAddress, BackendError> {
        let (address, key_index) = self.wallet.new_address_with_index().await.map_err(|e| {
            BackendError::Unavailable(format!(
                "bark failed to derive indexed Ark receive address: {e:#}"
            ))
        })?;
        let user_pubkey = address.policy().user_pubkey().ok_or_else(|| {
            BackendError::Internal(
                "bark Ark address policy does not expose a single user pubkey".to_string(),
            )
        })?;
        Ok(FundingAddress {
            address: address.to_string(),
            key_index,
            user_pubkey,
        })
    }

    /// Deprecated: mints an unbound Ark receive address. Funding addresses must be allocated per
    /// session through [`ArkBackend::allocate_funding_address`].
    #[deprecated(note = "use allocate_funding_address for session-bound funding addresses")]
    pub async fn funding_address(&self) -> Result<String, BackendError> {
        self.wallet
            .new_address()
            .await
            .map(|address| address.to_string())
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "bark failed to derive Ark receive address: {e:#}"
                ))
            })
    }

    /// Syncs the Bark wallet so new incoming vTXOs become discoverable without flushing or
    /// progressing refresh schedules/rounds.
    ///
    /// Serialized with arkoor spend guard locks so a sync cannot promote a new
    /// spendable vTXO between the guard snapshot and `send_arkoor_payment`.
    pub async fn sync_wallet(&self) -> Result<(), BackendError> {
        let _guard = self.spend_guard.lock().await;
        let ops = WalletSyncOps {
            wallet: self.wallet.as_ref(),
        };
        sync_wallet_without_refresh(&ops).await
    }

    async fn chain_height(&self, operation: &str) -> Result<u32, BackendError> {
        self.wallet
            .chain()
            .tip()
            .await
            .map(|height| height.to_u32())
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "bark chain tip lookup failed while {operation}: {e:#}"
                ))
            })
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

fn validate_arkoor_amounts(
    input_sats: u64,
    requested_sats: u64,
    fee_sats: u64,
    change_sats: u64,
) -> Result<(), BackendError> {
    if requested_sats == 0 {
        return Err(BackendError::TxRejected(
            "arkoor requested_sats must be greater than zero".to_string(),
        ));
    }
    let required_sats = requested_sats.checked_add(fee_sats).ok_or_else(|| {
        BackendError::TxRejected(format!(
            "arkoor amount overflow: requested_sats {requested_sats} + fee_sats {fee_sats}"
        ))
    })?;
    if fee_sats != 0 {
        return Err(BackendError::TxRejected(format!(
            "bark arkoor backend does not support non-zero fee_sats ({fee_sats})"
        )));
    }
    if required_sats > input_sats {
        return Err(BackendError::TxRejected(format!(
            "bark vtxo amount {input_sats} sats is below requested {requested_sats} + fee {fee_sats} sats"
        )));
    }
    let expected_change_sats = input_sats - required_sats;
    if change_sats != expected_change_sats {
        return Err(BackendError::TxRejected(format!(
            "arkoor change mismatch: expected {expected_change_sats} sats, submitted {change_sats} sats"
        )));
    }
    Ok(())
}

fn validate_sweep_amounts(
    vtxo_sats: u64,
    sweep_sats: u64,
    fee_sats: u64,
) -> Result<(), BackendError> {
    if sweep_sats == 0 {
        return Err(BackendError::TxRejected(
            "recovery sweep amount must be greater than zero".to_string(),
        ));
    }
    let total_sats = sweep_sats.checked_add(fee_sats).ok_or_else(|| {
        BackendError::TxRejected(format!(
            "recovery sweep amount overflow: sweep {sweep_sats} + fee {fee_sats}"
        ))
    })?;
    if total_sats != vtxo_sats {
        return Err(BackendError::TxRejected(format!(
            "recovery sweep total {total_sats} sats does not match vtxo amount {vtxo_sats} sats"
        )));
    }
    Ok(())
}

fn ensure_spendable_wallet_vtxo(
    vtxo: &bark::WalletVtxo,
    operation: &str,
) -> Result<(), BackendError> {
    match vtxo.state.kind() {
        VtxoStateKind::Spendable => Ok(()),
        VtxoStateKind::Locked => Err(BackendError::TxRejected(format!(
            "{operation}: bark vtxo {} is locked by another wallet action",
            vtxo.id()
        ))),
        VtxoStateKind::Spent => Err(BackendError::TxRejected(format!(
            "{operation}: bark vtxo {} is already spent",
            vtxo.id()
        ))),
        VtxoStateKind::Exited => Err(BackendError::TxRejected(format!(
            "{operation}: bark vtxo {} has already exited",
            vtxo.id()
        ))),
    }
}

fn ensure_recovery_exit_wallet_vtxo(vtxo: &bark::WalletVtxo) -> Result<(), BackendError> {
    match vtxo.state.kind() {
        VtxoStateKind::Spendable | VtxoStateKind::Exited => Ok(()),
        VtxoStateKind::Locked => Err(BackendError::TxRejected(format!(
            "recovery sweep: bark vtxo {} is locked by another wallet action",
            vtxo.id()
        ))),
        VtxoStateKind::Spent => Err(BackendError::TxRejected(format!(
            "recovery sweep: bark vtxo {} is already spent",
            vtxo.id()
        ))),
    }
}

fn discovered_from_wallet_vtxo(
    vtxo: &bark::WalletVtxo,
    policy_lock_hex: &str,
    anchor_height: u32,
) -> Result<DiscoveredVtxo, BackendError> {
    if !vtxo.policy().is_arkoor_compatible() {
        return Err(BackendError::Internal(format!(
            "bark vtxo {} has policy {:?} which is not arkoor-compatible",
            vtxo.id(),
            vtxo.policy_type(),
        )));
    }

    let user_pubkey = vtxo.policy().user_pubkey().ok_or_else(|| {
        BackendError::Internal(format!(
            "bark vtxo {} has no single policy user pubkey",
            vtxo.id()
        ))
    })?;

    Ok(DiscoveredVtxo {
        outpoint: vtxo.point(),
        amount_sats: vtxo.amount().to_sat(),
        policy_lock_hex: policy_lock_hex.to_string(),
        anchor_height,
        expiry_height: vtxo.expiry_height().to_u32(),
        exit_depth: vtxo.exit_depth,
        user_pubkey,
    })
}

#[async_trait]
trait BarkSyncOps: Send + Sync {
    async fn has_pending_rounds(&self) -> Result<bool, BackendError>;
    async fn invalidate_caches(&self);
    async fn sync_mailbox(&self) -> Result<(), BackendError>;
    async fn sync_pending_arkoor_receives(&self) -> Result<(), BackendError>;
    async fn sync_pending_arkoor_sends(&self) -> Result<(), BackendError>;
    async fn sync_pending_boards(&self) -> Result<(), BackendError>;
    async fn sync_pending_offboards(&self) -> Result<(), BackendError>;
}

struct WalletSyncOps<'a> {
    wallet: &'a Wallet,
}

#[async_trait]
impl<'a> BarkSyncOps for WalletSyncOps<'a> {
    async fn has_pending_rounds(&self) -> Result<bool, BackendError> {
        let states = self.wallet.pending_round_states().await.map_err(|e| {
            BackendError::Internal(format!("bark pending round lookup failed: {e:#}"))
        })?;
        Ok(!states.is_empty())
    }

    async fn invalidate_caches(&self) {
        self.wallet.chain().invalidate_caches().await;
    }

    async fn sync_mailbox(&self) -> Result<(), BackendError> {
        self.wallet
            .sync_mailbox()
            .await
            .map_err(|e| BackendError::Unavailable(format!("bark mailbox sync failed: {e:#}")))
    }

    async fn sync_pending_arkoor_receives(&self) -> Result<(), BackendError> {
        self.wallet
            .sync_pending_arkoor_receives()
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!("bark arkoor receive sync failed: {e:#}"))
            })
    }

    async fn sync_pending_arkoor_sends(&self) -> Result<(), BackendError> {
        self.wallet
            .sync_pending_arkoor_sends()
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!("bark arkoor send sync failed: {e:#}"))
            })
    }

    async fn sync_pending_boards(&self) -> Result<(), BackendError> {
        self.wallet
            .sync_pending_boards()
            .await
            .map_err(|e| BackendError::Unavailable(format!("bark board sync failed: {e:#}")))
    }

    async fn sync_pending_offboards(&self) -> Result<(), BackendError> {
        self.wallet
            .sync_pending_offboards()
            .await
            .map_err(|e| BackendError::Unavailable(format!("bark offboard sync failed: {e:#}")))
    }
}

/// Narrow wallet sync used by the server: never calls `Wallet::sync()` (which flushes the
/// refresh schedule), `sync_pending_rounds()`/`progress_pending_rounds()` (which can progress
/// delegated refresh rounds), or any refresh request API. If any round is already pending, it
/// skips mailbox/round work entirely so a pending refresh round is neither resumed nor mutated.
async fn sync_wallet_without_refresh<O: BarkSyncOps>(ops: &O) -> Result<(), BackendError> {
    if ops.has_pending_rounds().await? {
        return Ok(());
    }
    ops.invalidate_caches().await;
    // Best-effort receive/discovery paths that do not flush or progress refresh rounds.
    let _ = ops.sync_mailbox().await;
    let _ = ops.sync_pending_arkoor_receives().await;
    let _ = ops.sync_pending_arkoor_sends().await;
    let _ = ops.sync_pending_boards().await;
    let _ = ops.sync_pending_offboards().await;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GuardedArkoorOutcome {
    change_anchor_height: Option<u32>,
    movement_id: MovementId,
    output_vtxo_ids: Vec<ark::VtxoId>,
}

#[async_trait]
trait BarkArkoorOps: Send + Sync {
    async fn spendable_vtxo_ids(&self) -> Result<Vec<ark::VtxoId>, BackendError>;

    async fn lock_vtxos(
        &self,
        ids: &[ark::VtxoId],
        holder: &VtxoLockHolder,
    ) -> Result<(), BackendError>;

    async fn unlock_vtxos(
        &self,
        ids: &[ark::VtxoId],
        holder: &VtxoLockHolder,
    ) -> Result<(), BackendError>;

    async fn chain_height(&self) -> Result<u32, BackendError>;

    async fn send_arkoor_payment(
        &self,
        address: &ArkAddress,
        amount: Amount,
    ) -> Result<MovementId, BackendError>;

    async fn movement_details(
        &self,
        movement_id: MovementId,
    ) -> Result<(Vec<ark::VtxoId>, Vec<ark::VtxoId>), BackendError>;
}

struct WalletArkoorOps<'a> {
    wallet: &'a Wallet,
}

#[async_trait]
impl<'a> BarkArkoorOps for WalletArkoorOps<'a> {
    async fn spendable_vtxo_ids(&self) -> Result<Vec<ark::VtxoId>, BackendError> {
        let spendable = self.wallet.spendable_vtxos().await.map_err(|e| {
            BackendError::Internal(format!("bark spendable vtxo lookup failed: {e:#}"))
        })?;
        Ok(spendable.into_iter().map(|vtxo| vtxo.id()).collect())
    }

    async fn lock_vtxos(
        &self,
        ids: &[ark::VtxoId],
        holder: &VtxoLockHolder,
    ) -> Result<(), BackendError> {
        self.wallet
            .lock_vtxos(ids.iter(), Some(holder.clone()))
            .await
            .map_err(|e| {
                BackendError::TxRejected(format!("failed to lock guard vtxos: {e:#}"))
            })
    }

    async fn unlock_vtxos(
        &self,
        ids: &[ark::VtxoId],
        holder: &VtxoLockHolder,
    ) -> Result<(), BackendError> {
        self.wallet
            .unlock_vtxos(ids.iter(), Some(holder.clone()))
            .await
            .map_err(|e| {
                BackendError::Unavailable(format!("failed to unlock guard vtxos: {e:#}"))
            })
    }

    async fn chain_height(&self) -> Result<u32, BackendError> {
        self.wallet
            .chain()
            .tip()
            .await
            .map(|height| height.to_u32())
            .map_err(|e| {
                BackendError::Unavailable(format!(
                    "bark chain tip lookup failed while recording arkoor change vtxo: {e:#}"
                ))
            })
    }

    async fn send_arkoor_payment(
        &self,
        address: &ArkAddress,
        amount: Amount,
    ) -> Result<MovementId, BackendError> {
        self.wallet
            .send_arkoor_payment(address, amount)
            .await
            .map_err(|e| BackendError::TxRejected(format!("bark arkoor payment failed: {e:#}")))
    }

    async fn movement_details(
        &self,
        movement_id: MovementId,
    ) -> Result<(Vec<ark::VtxoId>, Vec<ark::VtxoId>), BackendError> {
        let history = self.wallet.history().await.map_err(|e| {
            BackendError::Internal(format!("bark history lookup failed: {e:#}"))
        })?;
        let movement = history
            .iter()
            .find(|movement| movement.id == movement_id)
            .ok_or_else(|| {
                BackendError::Internal(format!(
                    "bark movement {} missing after arkoor payment",
                    movement_id.0
                ))
            })?;
        Ok((movement.input_vtxos.clone(), movement.output_vtxos.clone()))
    }
}

/// Acquires guard locks on every spendable vTXO except `target`, re-reading spendable state
/// until no new candidates appear, then executes the send and verifies the consumed input.
/// Guard locks are released on every exit path after a successful lock (and partial-lock
/// failures are defensively unlocked).
async fn send_guarded_arkoor_payment<O: BarkArkoorOps>(
    ops: &O,
    target: ark::VtxoId,
    target_outpoint: bitcoin::OutPoint,
    address: &ArkAddress,
    requested_sats: u64,
    change_sats: u64,
    holder: VtxoLockHolder,
) -> Result<GuardedArkoorOutcome, BackendError> {
    let mut guarded_ids: Vec<ark::VtxoId> = Vec::new();
    let mut setup_error: Option<BackendError> = None;

    loop {
        match ops.spendable_vtxo_ids().await {
            Err(err) => {
                setup_error = Some(err);
                break;
            }
            Ok(spendable) => {
                if !spendable.contains(&target) {
                    setup_error = Some(BackendError::TxRejected(format!(
                        "bark vtxo {target_outpoint} is not spendable for arkoor payment"
                    )));
                    break;
                }
                let new_ids: Vec<ark::VtxoId> = spendable
                    .into_iter()
                    .filter(|id| *id != target && !guarded_ids.contains(id))
                    .collect();
                if new_ids.is_empty() {
                    break;
                }
                if let Err(err) = ops.lock_vtxos(&new_ids, &holder).await {
                    // Wallet::lock_vtxos is documented atomic, but defensively release anything
                    // that may have been locked before returning the error.
                    let _ = ops.unlock_vtxos(&new_ids, &holder).await;
                    setup_error = Some(BackendError::TxRejected(format!(
                        "failed to isolate arkoor input {target_outpoint}: {err}"
                    )));
                    break;
                }
                guarded_ids.extend(new_ids);
            }
        }
    }

    let inner_result: Result<GuardedArkoorOutcome, BackendError> =
        if let Some(err) = setup_error {
            Err(err)
        } else {
            async {
                let change_anchor_height = if change_sats > 0 {
                    Some(ops.chain_height().await?)
                } else {
                    None
                };
                let movement_id = ops
                    .send_arkoor_payment(address, Amount::from_sat(requested_sats))
                    .await?;
                let (input_ids, output_ids) = ops.movement_details(movement_id).await?;
                if input_ids.len() != 1 || input_ids[0] != target {
                    return Err(BackendError::TxRejected(format!(
                        "bark arkoor payment consumed inputs {:?}, expected only {}",
                        input_ids, target_outpoint
                    )));
                }
                if change_sats > 0 && output_ids.is_empty() {
                    return Err(BackendError::Internal(format!(
                        "bark movement {} produced no change vtxo for expected {} sats",
                        movement_id.0, change_sats
                    )));
                }
                Ok(GuardedArkoorOutcome {
                    change_anchor_height,
                    movement_id,
                    output_vtxo_ids: output_ids,
                })
            }
            .await
        };

    let unlock_result = if guarded_ids.is_empty() {
        Ok(())
    } else {
        ops.unlock_vtxos(&guarded_ids, &holder).await
    };
    match inner_result {
        Ok(outcome) => {
            if let Err(_unlock_err) = unlock_result {
                // Best effort release; the spend outcome is already committed.
            }
            Ok(outcome)
        }
        Err(err) => {
            if let Err(_unlock_err) = unlock_result {
                // Best effort release on the error path as well.
            }
            Err(err)
        }
    }
}

#[async_trait]
impl ArkBackend for BarkBackend {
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

    fn network(&self) -> Network {
        self.network
    }

    #[allow(deprecated)]
    async fn funding_address(&self) -> Result<String, BackendError> {
        BarkBackend::funding_address(self).await
    }

    async fn allocate_funding_address(
        &self,
        _session_id: &SessionId,
    ) -> Result<FundingAddress, BackendError> {
        self.allocate_session_funding_address().await
    }

    async fn sync_wallet(&self) -> Result<(), BackendError> {
        BarkBackend::sync_wallet(self).await
    }

    async fn list_wallet_outpoints(&self) -> Result<Option<Vec<bitcoin::OutPoint>>, BackendError> {
        let vtxos = self
            .wallet
            .vtxos()
            .await
            .map_err(|e| BackendError::Internal(format!("bark vtxo listing failed: {e:#}")))?;
        Ok(Some(vtxos.into_iter().map(|vtxo| vtxo.point()).collect()))
    }

    async fn list_pending_refresh_inputs(&self) -> Result<Vec<RefreshConflict>, BackendError> {
        let states = self.wallet.pending_round_states().await.map_err(|e| {
            BackendError::Internal(format!("bark pending round lookup failed: {e:#}"))
        })?;
        let mut conflicts = Vec::new();
        for stored in states {
            let state = stored.state();
            let flow = state.flow_kind().to_string();
            #[allow(deprecated)]
            let movement_id = match state.lock_holder() {
                Some(VtxoLockHolder::Movement { id }) => Some(id.0.to_string()),
                Some(VtxoLockHolder::Action { id }) => Some(id),
                None => None,
            };
            let round_id = Some(stored.id().to_string());
            for input in state.participation().inputs.iter() {
                conflicts.push(RefreshConflict {
                    outpoint: input.point(),
                    reason: "PENDING_REFRESH_ROUND".to_string(),
                    round_id: round_id.clone(),
                    movement_id: movement_id.clone(),
                    state: Some(flow.clone()),
                });
            }
        }
        Ok(conflicts)
    }

    /// Lists spendable Bark vTXOs under the wallet's configured policy lock.
    ///
    /// Bark's bare `Vtxo` does not expose an anchor block height, so `anchor_height` is
    /// conservatively reported as the current chain tip. Unconfirmed or locked vTXOs are not
    /// returned by `Wallet::spendable_vtxos`. An empty wallet returns `Ok(vec![])` without
    /// requiring a chain tip lookup.
    async fn list_session_vtxos(
        &self,
        _session_id: &SessionId,
        policy_lock_hex: &str,
    ) -> Result<Vec<DiscoveredVtxo>, BackendError> {
        let spendable = self
            .wallet
            .spendable_vtxos()
            .await
            .map_err(|e| BackendError::Internal(format!("bark vtxo listing failed: {e:#}")))?;
        let compatible: Vec<&bark::WalletVtxo> = spendable
            .iter()
            .filter(|vtxo| vtxo.policy().is_arkoor_compatible())
            .collect();
        if compatible.is_empty() {
            return Ok(Vec::new());
        }

        let anchor_height = self
            .chain_height("listing session vtxos")
            .await?;
        let mut discovered = Vec::with_capacity(compatible.len());
        for vtxo in compatible {
            discovered.push(discovered_from_wallet_vtxo(
                vtxo,
                policy_lock_hex,
                anchor_height,
            )?);
        }
        Ok(discovered)
    }

    async fn submit_arkoor_tx(
        &self,
        submission: ArkoorSubmission,
    ) -> Result<ArkoorReceipt, BackendError> {
        let address = ArkAddress::from_str(&submission.destination.0).map_err(|e| {
            BackendError::TxRejected(format!(
                "invalid Ark destination '{}': {e}",
                submission.destination.0
            ))
        })?;

        let input_vtxo_id: ark::VtxoId = submission.input_outpoint.into();
        let input_vtxo = self
            .wallet
            .get_vtxo_by_id(input_vtxo_id)
            .await
            .map_err(|e| {
                BackendError::VtxoNotFound(format!(
                    "bark vtxo {}: {e:#}",
                    submission.input_outpoint
                ))
            })?;

        ensure_spendable_wallet_vtxo(&input_vtxo, "arkoor spend")?;
        if !input_vtxo.policy().is_arkoor_compatible() {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo {} uses non-arkoor policy {:?}",
                submission.input_outpoint,
                input_vtxo.policy_type()
            )));
        }
        validate_arkoor_amounts(
            input_vtxo.amount().to_sat(),
            submission.requested_sats,
            submission.fee_sats,
            submission.change_sats,
        )?;

        self.wallet
            .validate_arkoor_address(&address)
            .await
            .map_err(|e| BackendError::TxRejected(format!("invalid arkoor destination: {e}")))?;

        // Serialize the isolate-lock/send/verify/unlock critical section across all spends and
        // syncs so two spends cannot guard each other's target or interleave fresh vTXOs.
        let _spend_guard = self.spend_guard.lock().await;

        // Re-check spendability under the critical section before snapshotting guard locks.
        let input_vtxo = self
            .wallet
            .get_vtxo_by_id(input_vtxo_id)
            .await
            .map_err(|e| {
                BackendError::VtxoNotFound(format!(
                    "bark vtxo {}: {e:#}",
                    submission.input_outpoint
                ))
            })?;
        ensure_spendable_wallet_vtxo(&input_vtxo, "arkoor spend")?;

        let guard_holder = VtxoLockHolder::Action {
            id: format!(
                "vtxorun-arkoor-guard-{}-{}",
                submission.session_id, submission.input_outpoint
            ),
        };
        let ops = WalletArkoorOps {
            wallet: self.wallet.as_ref(),
        };
        let outcome = send_guarded_arkoor_payment(
            &ops,
            input_vtxo_id,
            submission.input_outpoint,
            &address,
            submission.requested_sats,
            submission.change_sats,
            guard_holder,
        )
        .await?;

        let change_vtxo = if let Some(anchor_height) = outcome.change_anchor_height {
            let change_id = outcome.output_vtxo_ids.first().copied().ok_or_else(|| {
                BackendError::Internal(format!(
                    "bark movement {} produced no change vtxo for expected {} sats",
                    outcome.movement_id.0, submission.change_sats
                ))
            })?;
            let wallet_vtxo = self
                .wallet
                .get_vtxo_by_id(change_id)
                .await
                .map_err(|e| {
                    BackendError::Internal(format!(
                        "bark change vtxo {change_id} lookup failed: {e:#}"
                    ))
                })?;
            let discovered = discovered_from_wallet_vtxo(
                &wallet_vtxo,
                &submission.policy_lock_hex,
                anchor_height,
            )?;
            if discovered.amount_sats != submission.change_sats {
                return Err(BackendError::Internal(format!(
                    "bark change vtxo {change_id} amount {} sats does not match expected {} sats",
                    discovered.amount_sats, submission.change_sats
                )));
            }
            Some(discovered)
        } else {
            None
        };

        Ok(ArkoorReceipt {
            arkoor_txid: format!("bark:movement:{}", outcome.movement_id.0),
            change_vtxo,
        })
    }

    async fn broadcast_recovery_sweep(
        &self,
        submission: RecoverySweepSubmission,
    ) -> Result<RecoverySweepReceipt, BackendError> {
        let vtxo_id: ark::VtxoId = submission.input_outpoint.into();
        let vtxo = self
            .wallet
            .get_vtxo_by_id(vtxo_id)
            .await
            .map_err(|e| {
                BackendError::VtxoNotFound(format!(
                    "bark vtxo {}: {e:#}",
                    submission.input_outpoint
                ))
            })?;
        ensure_recovery_exit_wallet_vtxo(&vtxo)?;
        if !vtxo.policy().is_arkoor_compatible() {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo {} uses non-exitable policy {:?}",
                submission.input_outpoint,
                vtxo.policy_type()
            )));
        }
        validate_sweep_amounts(
            vtxo.amount().to_sat(),
            submission.sweep_amount_sats,
            submission.fee_sats,
        )?;

        let destination = BitcoinAddress::from_str(&submission.destination.0)
            .map_err(|e| {
                BackendError::TxRejected(format!(
                    "invalid recovery sweep destination '{}': {e}",
                    submission.destination.0
                ))
            })?
            .require_network(self.network)
            .map_err(|e| {
                BackendError::TxRejected(format!(
                    "recovery sweep destination '{}' is invalid for network {}: {e}",
                    submission.destination.0, self.network
                ))
            })?;

        let driver: Arc<dyn BarkRecoverySweepDriver> = match &self.recovery_sweep_driver {
            Some(driver) => Arc::clone(driver),
            None => Arc::new(DefaultBarkRecoverySweepDriver::new()),
        };
        driver
            .broadcast_recovery_sweep(self.wallet.as_ref(), &submission, &destination)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use secp256k1::{PublicKey, SecretKey};

    use super::*;
    use crate::in_process_signer::InProcessPolicySigner;
    use crate::signer::PolicySigner;
    use crate::types::{
        Destination, PolicyLock, Session, SessionStatus, VtxoId, VtxoRecord, VtxoStatus,
    };
    use crate::signer::SignRecoverySweepRequest;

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
    fn arkoor_amount_validation_checks_math() {
        assert!(validate_arkoor_amounts(1_000, 400, 0, 600).is_ok());
        assert!(matches!(
            validate_arkoor_amounts(1_000, 0, 0, 1_000),
            Err(BackendError::TxRejected(_))
        ));
        assert!(matches!(
            validate_arkoor_amounts(1_000, u64::MAX, 1, 0),
            Err(BackendError::TxRejected(_))
        ));
        assert!(matches!(
            validate_arkoor_amounts(1_000, 400, 1, 600),
            Err(BackendError::TxRejected(_))
        ));
        assert!(matches!(
            validate_arkoor_amounts(1_000, 1_001, 0, 0),
            Err(BackendError::TxRejected(_))
        ));
        assert!(matches!(
            validate_arkoor_amounts(1_000, 400, 0, 599),
            Err(BackendError::TxRejected(_))
        ));
    }

    #[test]
    fn sweep_amount_validation_checks_math() {
        assert!(validate_sweep_amounts(10_000, 9_500, 500).is_ok());
        assert!(matches!(
            validate_sweep_amounts(10_000, 0, 10_000),
            Err(BackendError::TxRejected(_))
        ));
        assert!(matches!(
            validate_sweep_amounts(10_000, 9_000, 500),
            Err(BackendError::TxRejected(_))
        ));
        assert!(matches!(
            validate_sweep_amounts(10_000, u64::MAX, 1),
            Err(BackendError::TxRejected(_))
        ));
    }

    #[tokio::test]
    async fn bark_regtest_opt_in_smoke() {
        if std::env::var("VTXORUN_BARK_REGTEST").as_deref() != Ok("1") {
            return;
        }

        let env_data_dir = std::env::var("VTXORUN_BARK_DATA_DIR").ok();
        let data_dir = env_data_dir
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let nonce = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                std::env::temp_dir()
                    .join(format!("vtxorun-bark-regtest-{}-{nonce}", std::process::id()))
            });

        let network = Network::Regtest;
        let config = Config::load(network, data_dir.join("bark.toml"))
            .expect("load bark regtest config");
        let seed = WalletSeed::new_from_seed(network, &[0x42; 64]);
        let backend = BarkBackend::open(&data_dir, network, seed, config, false)
            .await
            .expect("open bark wallet");

        assert_eq!(backend.data_dir(), data_dir.as_path());
        assert_eq!(backend.network(), network);

        let tip = backend.chain_tip().await.expect("bark chain tip");
        assert!(tip.height > 0);
        let fee_rate = backend
            .estimate_l1_fee_rate()
            .await
            .expect("bark fee estimate");
        assert!(fee_rate > 0);
        let vtxos = backend
            .list_session_vtxos(&SessionId("bark-regtest".to_string()), &"00".repeat(32))
            .await
            .expect("bark vtxo listing");
        println!(
            "bark regtest tip={} fee_rate={} vtxos={}",
            tip.height,
            fee_rate,
            vtxos.len()
        );

        drop(backend);
        if env_data_dir.is_none() {
            let _ = std::fs::remove_dir_all(&data_dir);
        }
    }

    struct AuthorizedSweepFixture {
        submission: RecoverySweepSubmission,
        destination: BitcoinAddress,
    }

    async fn authorized_sweep_fixture(
        amount_sats: u64,
        fee_sats: u64,
    ) -> AuthorizedSweepFixture {
        let secp = Secp256k1::new();
        let agent_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let policy_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
        let recovery_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();

        let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
        let signer = InProcessPolicySigner::new(policy_sk, recovery_sk);
        let policy_pk = signer.policy_pubkey();
        let recovery_pk = signer.recovery_pubkey();

        let destination = BitcoinAddress::p2tr(
            &secp,
            agent_pk.x_only_public_key().0,
            None,
            Network::Regtest,
        );
        let destination_str = destination.to_string();

        let session_id = SessionId("m2-sweep-session".to_string());
        let policy_lock = PolicyLock {
            agent_pubkey: agent_pk,
            policy_pubkey: policy_pk,
            recovery_pubkey: recovery_pk,
            csv_delay_blocks: 144,
        };
        let outpoint: bitcoin::OutPoint =
            format!("{}:0", "aa".repeat(32)).parse().unwrap();

        let session = Session {
            session_id: session_id.clone(),
            status: SessionStatus::ExpiredRecovery,
            policy_lock,
            agent_recovery_pubkey: recovery_pk,
            server_recovery_pubkey: recovery_pk,
            recovery_csv_blocks: 144,
            treasury_address: destination_str.clone(),
            treasury_internal_key_hex: crate::treasury::derive_treasury(
                recovery_pk,
                recovery_pk,
                144,
                Network::Regtest,
            )
            .unwrap()
            .treasury_internal_key_hex,
            treasury_destination: Destination(destination_str.clone()),
            cap_sats: 50_000,
            spent_sats: 0,
            reserved_sats: 0,
            allowlisted_destinations: vec![],
            expires_at: 900,
            created_at: 100,
            updated_at: 100,
        };
        let vtxo = VtxoRecord {
            vtxo_id: VtxoId("m2-vtxo".to_string()),
            session_id: session_id.clone(),
            outpoint,
            amount_sats,
            status: VtxoStatus::Available,
            policy_lock_hex: session.policy_lock.canonical_lock_hex(),
            anchor_height: 850_000,
            expiry_height: 900_000,
            exit_depth: 0,
            reserved_by_decision_id: None,
            spent_by_txid: None,
            created_at: 100,
            updated_at: 100,
        };
        let signature = signer
            .sign_recovery_sweep(&SignRecoverySweepRequest {
                session,
                vtxo,
                sweep_destination: Destination(destination_str.clone()),
                sweep_fee_sats: fee_sats,
                current_block_height: 850_144,
                current_time: 1_000,
            })
            .await
            .unwrap();

        AuthorizedSweepFixture {
            submission: RecoverySweepSubmission {
                session_id,
                input_outpoint: outpoint,
                destination: Destination(destination_str),
                sweep_amount_sats: signature.sweep_amount_sats,
                fee_sats,
                sweep_digest_hex: signature.sweep_digest_hex,
                recovery_signature_hex: signature.recovery_signature_hex,
                recovery_pubkey: recovery_pk,
            },
            destination,
        }
    }

    fn alternative_destination() -> BitcoinAddress {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        BitcoinAddress::p2tr(&secp, pk.x_only_public_key().0, None, Network::Regtest)
    }

    struct MockSweepOps {
        vtxo_amount_sats: u64,
        claimable: bool,
        exit_state: String,
        claimable_height: Option<u32>,
        broadcast_height: u32,
        broadcast_error: Option<String>,
        sign_error: Option<String>,
        build_output_sats: Option<u64>,
        build_output_script: Option<bitcoin::ScriptBuf>,
        start_calls: AtomicUsize,
        progress_calls: AtomicUsize,
        build_calls: AtomicUsize,
        sign_calls: AtomicUsize,
        broadcast_calls: AtomicUsize,
        recorded_tx: Mutex<Option<Transaction>>,
    }

    impl MockSweepOps {
        fn new(vtxo_amount_sats: u64) -> Self {
            Self {
                vtxo_amount_sats,
                claimable: true,
                exit_state: "claimable".to_string(),
                claimable_height: Some(850_144),
                broadcast_height: 850_150,
                broadcast_error: None,
                sign_error: None,
                build_output_sats: None,
                build_output_script: None,
                start_calls: AtomicUsize::new(0),
                progress_calls: AtomicUsize::new(0),
                build_calls: AtomicUsize::new(0),
                sign_calls: AtomicUsize::new(0),
                broadcast_calls: AtomicUsize::new(0),
                recorded_tx: Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl BarkSweepOps for MockSweepOps {
        async fn sweep_vtxo(
            &self,
            _outpoint: bitcoin::OutPoint,
        ) -> Result<SweepVtxoInfo, BackendError> {
            Ok(SweepVtxoInfo {
                amount_sats: self.vtxo_amount_sats,
            })
        }

        async fn start_exit(&self, _outpoint: bitcoin::OutPoint) -> Result<(), BackendError> {
            self.start_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn progress_exits(&self, _outpoint: bitcoin::OutPoint) -> Result<(), BackendError> {
            self.progress_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        async fn exit_status(
            &self,
            _outpoint: bitcoin::OutPoint,
        ) -> Result<SweepExitStatus, BackendError> {
            Ok(SweepExitStatus {
                claimable: self.claimable,
                state: self.exit_state.clone(),
                claimable_height: self.claimable_height,
            })
        }

        async fn build_unsigned_sweep_tx(
            &self,
            input: &SweepInput,
            destination: &BitcoinAddress,
        ) -> Result<Transaction, BackendError> {
            self.build_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: input.outpoint,
                    script_sig: Default::default(),
                    sequence: Sequence::ZERO,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(
                        self.build_output_sats.unwrap_or(input.sweep_amount_sats),
                    ),
                    script_pubkey: self
                        .build_output_script
                        .clone()
                        .unwrap_or_else(|| destination.script_pubkey()),
                }],
            })
        }

        async fn sign_sweep_tx(
            &self,
            tx: &mut Transaction,
            _input: &SweepInput,
        ) -> Result<(), BackendError> {
            self.sign_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(error) = &self.sign_error {
                return Err(BackendError::Unavailable(error.clone()));
            }
            let sig = [0x42u8; 64];
            tx.input[0].witness = Witness::from_slice(&[&sig[..]]);
            Ok(())
        }

        async fn broadcast_sweep_tx(
            &self,
            tx: &Transaction,
            _outpoint: bitcoin::OutPoint,
        ) -> Result<u32, BackendError> {
            self.broadcast_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(error) = &self.broadcast_error {
                return Err(BackendError::Unavailable(error.clone()));
            }
            *self.recorded_tx.lock().unwrap() = Some(tx.clone());
            Ok(self.broadcast_height)
        }
    }

    fn assert_tx_rejected(err: BackendError, needle: &str) {
        match err {
            BackendError::TxRejected(message) => {
                assert!(
                    message.contains(needle),
                    "expected rejection containing '{needle}', got: {message}"
                );
            }
            other => panic!("expected TxRejected containing '{needle}', got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn default_driver_executes_policy_authorized_sweep_lifecycle() {
        let fixture = authorized_sweep_fixture(10_000, 500).await;
        let ops = MockSweepOps::new(10_000);

        let receipt = execute_bark_recovery_sweep(&ops, &fixture.submission, &fixture.destination)
            .await
            .unwrap();

        assert_eq!(ops.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ops.progress_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ops.build_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ops.sign_calls.load(Ordering::SeqCst), 1);
        assert_eq!(ops.broadcast_calls.load(Ordering::SeqCst), 1);

        let tx = ops.recorded_tx.lock().unwrap().clone().unwrap();
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output, fixture.submission.input_outpoint);
        assert!(!tx.input[0].witness.is_empty());
        assert_eq!(tx.output.len(), 1);
        assert_eq!(
            tx.output[0].script_pubkey,
            fixture.destination.script_pubkey()
        );
        assert_eq!(tx.output[0].value.to_sat(), 9_500);
        assert_eq!(
            10_000 - tx.output[0].value.to_sat(),
            fixture.submission.fee_sats
        );
        assert_eq!(receipt.sweep_txid, tx.compute_txid().to_string());
        assert_eq!(receipt.broadcast_height, 850_150);
    }

    #[tokio::test]
    async fn driver_rejects_destination_amount_and_policy_mismatches() {
        let fixture = authorized_sweep_fixture(10_000, 500).await;
        let other_destination = alternative_destination();

        // Destination argument does not match the policy-approved destination.
        let ops = MockSweepOps::new(10_000);
        let err =
            execute_bark_recovery_sweep(&ops, &fixture.submission, &other_destination)
                .await
                .unwrap_err();
        assert_tx_rejected(err, "destination");
        assert_eq!(ops.start_calls.load(Ordering::SeqCst), 0);

        // Tampered recovery signature.
        let mut bad_sig = fixture.submission.clone();
        bad_sig.recovery_signature_hex = "00".repeat(64);
        let ops = MockSweepOps::new(10_000);
        let err =
            execute_bark_recovery_sweep(&ops, &bad_sig, &fixture.destination)
                .await
                .unwrap_err();
        assert_tx_rejected(err, "signature");
        assert_eq!(ops.start_calls.load(Ordering::SeqCst), 0);

        // Tampered signed digest.
        let mut bad_digest = fixture.submission.clone();
        bad_digest.sweep_digest_hex = "00".repeat(32);
        let ops = MockSweepOps::new(10_000);
        let err =
            execute_bark_recovery_sweep(&ops, &bad_digest, &fixture.destination)
                .await
                .unwrap_err();
        assert_tx_rejected(err, "digest");
        assert_eq!(ops.start_calls.load(Ordering::SeqCst), 0);

        // Policy-approved amount does not match the vtxo being exited.
        let ops = MockSweepOps::new(10_001);
        let err = execute_bark_recovery_sweep(&ops, &fixture.submission, &fixture.destination)
            .await
            .unwrap_err();
        assert_tx_rejected(err, "does not match vtxo amount");
        assert_eq!(ops.start_calls.load(Ordering::SeqCst), 0);

        // Sweep transaction output amount differs from the policy-approved amount.
        let mut ops = MockSweepOps::new(10_000);
        ops.build_output_sats = Some(9_400);
        let err = execute_bark_recovery_sweep(&ops, &fixture.submission, &fixture.destination)
            .await
            .unwrap_err();
        assert_tx_rejected(err, "amount mismatch");
        assert_eq!(ops.sign_calls.load(Ordering::SeqCst), 0);
        assert_eq!(ops.broadcast_calls.load(Ordering::SeqCst), 0);

        // Sweep transaction output script differs from the policy-approved destination.
        let mut ops = MockSweepOps::new(10_000);
        ops.build_output_script = Some(other_destination.script_pubkey());
        let err = execute_bark_recovery_sweep(&ops, &fixture.submission, &fixture.destination)
            .await
            .unwrap_err();
        assert_tx_rejected(err, "destination");
        assert_eq!(ops.sign_calls.load(Ordering::SeqCst), 0);
        assert_eq!(ops.broadcast_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn driver_reports_maturing_exit_and_broadcast_errors_without_signing() {
        let fixture = authorized_sweep_fixture(10_000, 500).await;

        // Exit is still waiting out the CSV delta: actionable error, no signing or broadcast.
        let mut maturing = MockSweepOps::new(10_000);
        maturing.claimable = false;
        maturing.exit_state = "awaiting-delta".to_string();
        maturing.claimable_height = Some(850_144);
        let err = execute_bark_recovery_sweep(&maturing, &fixture.submission, &fixture.destination)
            .await
            .unwrap_err();
        match err {
            BackendError::Unavailable(message) => {
                assert!(message.contains("not claimable"), "{message}");
                assert!(message.contains("awaiting-delta"), "{message}");
                assert!(message.contains("850144"), "{message}");
                assert!(message.contains("retry"), "{message}");
            }
            other => panic!("expected Unavailable maturing error, got: {other:?}"),
        }
        assert_eq!(maturing.start_calls.load(Ordering::SeqCst), 1);
        assert_eq!(maturing.progress_calls.load(Ordering::SeqCst), 1);
        assert_eq!(maturing.build_calls.load(Ordering::SeqCst), 0);
        assert_eq!(maturing.sign_calls.load(Ordering::SeqCst), 0);
        assert_eq!(maturing.broadcast_calls.load(Ordering::SeqCst), 0);

        // Terminal exit state is rejected rather than retried forever.
        let mut terminal = MockSweepOps::new(10_000);
        terminal.claimable = false;
        terminal.exit_state = "vtxo-already-spent".to_string();
        let err = execute_bark_recovery_sweep(&terminal, &fixture.submission, &fixture.destination)
            .await
            .unwrap_err();
        assert_tx_rejected(err, "no longer claimable");

        // Signing failure returns contextual error and never broadcasts.
        let mut sign_fail = MockSweepOps::new(10_000);
        sign_fail.sign_error = Some("simulated signing failure".to_string());
        let err = execute_bark_recovery_sweep(&sign_fail, &fixture.submission, &fixture.destination)
            .await
            .unwrap_err();
        match err {
            BackendError::Unavailable(message) => {
                assert!(message.contains("simulated signing failure"), "{message}");
            }
            other => panic!("expected Unavailable signing error, got: {other:?}"),
        }
        assert_eq!(sign_fail.sign_calls.load(Ordering::SeqCst), 1);
        assert_eq!(sign_fail.broadcast_calls.load(Ordering::SeqCst), 0);

        // Broadcast failure propagates and leaves no recorded broadcast.
        let mut broadcast_fail = MockSweepOps::new(10_000);
        broadcast_fail.broadcast_error = Some("simulated broadcast failure".to_string());
        let err = execute_bark_recovery_sweep(
            &broadcast_fail,
            &fixture.submission,
            &fixture.destination,
        )
        .await
        .unwrap_err();
        match err {
            BackendError::Unavailable(message) => {
                assert!(message.contains("simulated broadcast failure"), "{message}");
            }
            other => panic!("expected Unavailable broadcast error, got: {other:?}"),
        }
        assert_eq!(broadcast_fail.sign_calls.load(Ordering::SeqCst), 1);
        assert_eq!(broadcast_fail.broadcast_calls.load(Ordering::SeqCst), 1);
        assert!(broadcast_fail.recorded_tx.lock().unwrap().is_none());
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    fn mock_vtxo_id(byte: u8) -> (ark::VtxoId, bitcoin::OutPoint) {
        let outpoint: bitcoin::OutPoint =
            format!("{}:0", format!("{byte:02x}").repeat(32))
                .parse()
                .unwrap();
        (outpoint.into(), outpoint)
    }

    fn test_address() -> ArkAddress {
        ArkAddress::from_str(
            "tark1pwh9vsmezqqpharv69q4z8m6x364d5m5prnmcalcalq9pdmzw0y7mpveck4pcfhezqypczkrrj3lkx5ue4qrf4jc7ztpt9htdttmh2judhqnu7aue8p0y9mq47jn9z",
        )
        .unwrap()
    }

    #[derive(Default)]
    struct MockState {
        spendable: Vec<ark::VtxoId>,
        locked: HashSet<ark::VtxoId>,
        lock_holders: HashMap<ark::VtxoId, VtxoLockHolder>,
        next_movement: u32,
        movements: HashMap<u32, (Vec<ark::VtxoId>, Vec<ark::VtxoId>)>,
        fail_chain_height: bool,
        fail_send: bool,
        fail_movement_lookup: bool,
        fail_wrong_input: bool,
        lock_partial_failure: bool,
        send_delay_ms: u64,
        send_calls: usize,
        active_sends: usize,
        max_active_sends: usize,
    }

    #[derive(Default)]
    struct MockArkoorOps {
        state: StdMutex<MockState>,
    }

    impl MockArkoorOps {
        fn new(ids: &[ark::VtxoId]) -> Self {
            Self {
                state: StdMutex::new(MockState {
                    spendable: ids.to_vec(),
                    ..Default::default()
                }),
            }
        }

        fn with_state(ids: &[ark::VtxoId], f: impl FnOnce(&mut MockState)) -> Self {
            let ops = Self::new(ids);
            f(&mut ops.state.lock().unwrap());
            ops
        }

        fn locked_ids(&self) -> Vec<ark::VtxoId> {
            let mut ids: Vec<_> = self.state.lock().unwrap().locked.iter().copied().collect();
            ids.sort_by_key(|id| id.to_string());
            ids
        }

        fn send_calls(&self) -> usize {
            self.state.lock().unwrap().send_calls
        }
    }

    #[async_trait]
    impl BarkArkoorOps for MockArkoorOps {
        async fn spendable_vtxo_ids(&self) -> Result<Vec<ark::VtxoId>, BackendError> {
            let guard = self.state.lock().unwrap();
            Ok(guard
                .spendable
                .iter()
                .filter(|id| !guard.locked.contains(id))
                .copied()
                .collect())
        }

        async fn lock_vtxos(
            &self,
            ids: &[ark::VtxoId],
            holder: &VtxoLockHolder,
        ) -> Result<(), BackendError> {
            let mut guard = self.state.lock().unwrap();
            if guard.lock_partial_failure {
                if let Some(first) = ids.first() {
                    guard.locked.insert(*first);
                    guard.lock_holders.insert(*first, holder.clone());
                }
                return Err(BackendError::TxRejected(
                    "simulated partial lock failure".to_string(),
                ));
            }
            if ids.iter().any(|id| guard.locked.contains(id)) {
                return Err(BackendError::TxRejected(
                    "simulated atomic lock conflict".to_string(),
                ));
            }
            for id in ids {
                guard.locked.insert(*id);
                guard.lock_holders.insert(*id, holder.clone());
            }
            Ok(())
        }

        async fn unlock_vtxos(
            &self,
            ids: &[ark::VtxoId],
            holder: &VtxoLockHolder,
        ) -> Result<(), BackendError> {
            let mut guard = self.state.lock().unwrap();
            for id in ids {
                if guard.lock_holders.get(id) == Some(holder) {
                    guard.lock_holders.remove(id);
                    guard.locked.remove(id);
                }
            }
            Ok(())
        }

        async fn chain_height(&self) -> Result<u32, BackendError> {
            let guard = self.state.lock().unwrap();
            if guard.fail_chain_height {
                Err(BackendError::Unavailable(
                    "simulated chain-height failure".to_string(),
                ))
            } else {
                Ok(850_000)
            }
        }

        async fn send_arkoor_payment(
            &self,
            _address: &ArkAddress,
            _amount: Amount,
        ) -> Result<MovementId, BackendError> {
            let delay_ms = {
                let mut guard = self.state.lock().unwrap();
                guard.send_calls += 1;
                guard.active_sends += 1;
                guard.max_active_sends = guard.max_active_sends.max(guard.active_sends);
                if guard.fail_send {
                    guard.active_sends -= 1;
                    return Err(BackendError::TxRejected(
                        "simulated payment submission failure".to_string(),
                    ));
                }
                guard.send_delay_ms
            };

            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }

            let mut guard = self.state.lock().unwrap();
            guard.active_sends -= 1;
            let unlocked: Vec<ark::VtxoId> = guard
                .spendable
                .iter()
                .filter(|id| !guard.locked.contains(id))
                .copied()
                .collect();
            if unlocked.len() != 1 {
                return Err(BackendError::TxRejected(format!(
                    "simulated selector saw {} spendable inputs",
                    unlocked.len()
                )));
            }
            let consumed = if guard.fail_wrong_input {
                vec![*guard.spendable.last().unwrap()]
            } else {
                unlocked
            };
            guard.next_movement += 1;
            let movement_seq = guard.next_movement;
            let movement_id = MovementId(movement_seq);
            guard.movements.insert(movement_seq, (consumed, Vec::new()));
            Ok(movement_id)
        }

        async fn movement_details(
            &self,
            movement_id: MovementId,
        ) -> Result<(Vec<ark::VtxoId>, Vec<ark::VtxoId>), BackendError> {
            let guard = self.state.lock().unwrap();
            if guard.fail_movement_lookup {
                return Err(BackendError::Internal(
                    "simulated movement history lookup failure".to_string(),
                ));
            }
            guard.movements.get(&movement_id.0).cloned().ok_or_else(|| {
                BackendError::Internal("simulated missing movement".to_string())
            })
        }
    }

    fn holder(label: &str) -> VtxoLockHolder {
        VtxoLockHolder::Action {
            id: format!("test-{label}"),
        }
    }

    #[tokio::test]
    async fn guard_locks_are_released_on_chain_height_failure_before_send() {
        let (target, target_outpoint) = mock_vtxo_id(0x01);
        let (other_a, _) = mock_vtxo_id(0x02);
        let (other_b, _) = mock_vtxo_id(0x03);
        let ops = MockArkoorOps::with_state(&[target, other_a, other_b], |state| {
            state.fail_chain_height = true;
        });
        let err = send_guarded_arkoor_payment(
            &ops,
            target,
            target_outpoint,
            &test_address(),
            1_000,
            500,
            holder("pre-send"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, BackendError::Unavailable(_)), "{err:?}");
        assert_eq!(ops.send_calls(), 0);
        assert!(ops.locked_ids().is_empty(), "guard locks leaked: {:?}", ops.locked_ids());
    }

    #[tokio::test]
    async fn guard_locks_are_released_on_send_and_post_send_validation_errors() {
        let (target, target_outpoint) = mock_vtxo_id(0x11);
        let (other, _) = mock_vtxo_id(0x12);

        for configure in [
            (|state: &mut MockState| state.fail_send = true) as fn(&mut MockState),
            |state: &mut MockState| state.fail_movement_lookup = true,
            |state: &mut MockState| state.fail_wrong_input = true,
        ] {
            let ops = MockArkoorOps::with_state(&[target, other], configure);
            let err = send_guarded_arkoor_payment(
                &ops,
                target,
                target_outpoint,
                &test_address(),
                1_000,
                0,
                holder("post-send"),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, BackendError::TxRejected(_) | BackendError::Internal(_)),
                "{err:?}"
            );
            assert!(
                ops.locked_ids().is_empty(),
                "guard locks leaked after error: {:?}",
                ops.locked_ids()
            );
        }
    }

    #[tokio::test]
    async fn guard_locks_cleanup_after_partial_lock_failure() {
        let (target, target_outpoint) = mock_vtxo_id(0x21);
        let (other, _) = mock_vtxo_id(0x22);
        let ops = MockArkoorOps::with_state(&[target, other], |state| {
            state.lock_partial_failure = true;
        });
        let err = send_guarded_arkoor_payment(
            &ops,
            target,
            target_outpoint,
            &test_address(),
            1_000,
            0,
            holder("partial"),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, BackendError::TxRejected(_)), "{err:?}");
        assert_eq!(ops.send_calls(), 0);
        assert!(ops.locked_ids().is_empty());
    }

    #[tokio::test]
    async fn concurrent_guarded_spends_are_serialized_and_preserve_lock_state() {
        let (target_a, outpoint_a) = mock_vtxo_id(0x31);
        let (target_b, outpoint_b) = mock_vtxo_id(0x32);
        let (other, _) = mock_vtxo_id(0x33);
        let ops = Arc::new(MockArkoorOps::with_state(
            &[target_a, target_b, other],
            |state| {
                state.send_delay_ms = 25;
            },
        ));
        let guard = Arc::new(tokio::sync::Mutex::new(()));
        let address = test_address();

        let spawn_spend = |target, target_outpoint, label: &'static str| {
            let ops = Arc::clone(&ops);
            let guard = Arc::clone(&guard);
            let address = address.clone();
            tokio::spawn(async move {
                let _guard = guard.lock().await;
                send_guarded_arkoor_payment(
                    ops.as_ref(),
                    target,
                    target_outpoint,
                    &address,
                    1_000,
                    0,
                    holder(label),
                )
                .await
            })
        };
        let task_a = spawn_spend(target_a, outpoint_a, "a");
        let task_b = spawn_spend(target_b, outpoint_b, "b");
        let (res_a, res_b) = tokio::time::timeout(Duration::from_secs(5), async {
            (task_a.await.unwrap(), task_b.await.unwrap())
        })
        .await
        .expect("concurrent guarded spends must not deadlock");
        res_a.unwrap();
        res_b.unwrap();

        let state = ops.state.lock().unwrap();
        assert_eq!(state.send_calls, 2);
        assert_eq!(state.max_active_sends, 1, "spends interleaved outside mutex");
        assert!(state.locked.is_empty(), "locks leaked: {:?}", state.locked);
    }
}

#[cfg(test)]
mod sync_tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    struct MockSyncOps {
        pending: bool,
        calls: StdMutex<Vec<&'static str>>,
    }

    impl MockSyncOps {
        fn new(pending: bool) -> Self {
            Self {
                pending,
                calls: StdMutex::new(Vec::new()),
            }
        }

        fn record(&self, call: &'static str) {
            self.calls.lock().unwrap().push(call);
        }

        fn calls(&self) -> Vec<&'static str> {
            self.calls.lock().unwrap().clone()
        }
    }

    #[async_trait]
    impl BarkSyncOps for MockSyncOps {
        async fn has_pending_rounds(&self) -> Result<bool, BackendError> {
            self.record("has_pending_rounds");
            Ok(self.pending)
        }

        async fn invalidate_caches(&self) {
            self.record("invalidate_caches");
        }

        async fn sync_mailbox(&self) -> Result<(), BackendError> {
            self.record("sync_mailbox");
            Ok(())
        }

        async fn sync_pending_arkoor_receives(&self) -> Result<(), BackendError> {
            self.record("sync_pending_arkoor_receives");
            Ok(())
        }

        async fn sync_pending_arkoor_sends(&self) -> Result<(), BackendError> {
            self.record("sync_pending_arkoor_sends");
            Ok(())
        }

        async fn sync_pending_boards(&self) -> Result<(), BackendError> {
            self.record("sync_pending_boards");
            Ok(())
        }

        async fn sync_pending_offboards(&self) -> Result<(), BackendError> {
            self.record("sync_pending_offboards");
            Ok(())
        }
    }

    #[tokio::test]
    async fn server_sync_skips_all_round_and_refresh_work_when_refresh_round_pending() {
        let ops = MockSyncOps::new(true);
        sync_wallet_without_refresh(&ops).await.unwrap();
        assert_eq!(ops.calls(), vec!["has_pending_rounds"]);
    }

    #[tokio::test]
    async fn server_sync_uses_narrow_path_without_flush_or_progress() {
        let ops = MockSyncOps::new(false);
        sync_wallet_without_refresh(&ops).await.unwrap();
        let calls = ops.calls();
        assert_eq!(
            calls,
            vec![
                "has_pending_rounds",
                "invalidate_caches",
                "sync_mailbox",
                "sync_pending_arkoor_receives",
                "sync_pending_arkoor_sends",
                "sync_pending_boards",
                "sync_pending_offboards",
            ]
        );
        assert!(calls.iter().all(|call| *call != "sync_pending_rounds"
            && *call != "progress_pending_rounds"
            && !call.contains("flush")
            && !call.contains("refresh")));
    }
}
