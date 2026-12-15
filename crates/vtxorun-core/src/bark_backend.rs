use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ark::Address as ArkAddress;
use async_trait::async_trait;
use bark::vtxo::VtxoStateKind;
use bark::{Config, OpenWalletArgs, Wallet, WalletSeed};
use bitcoin::Address as BitcoinAddress;
use bitcoin::{Amount, Network};

use crate::backend::{
    ArkBackend, ArkoorReceipt, ArkoorSubmission, ChainTip, DiscoveredVtxo, RecoverySweepReceipt,
    RecoverySweepSubmission,
};
use crate::error::BackendError;
use crate::types::SessionId;

/// Hook for driving a Bark unilateral exit and final sweep to the session treasury.
///
/// [`BarkBackend`] returns [`BackendError::Unavailable`] for recovery sweeps unless this
/// driver is installed with [`BarkBackend::with_recovery_sweep_driver`]. Bark 0.9.1 does not
/// expose one synchronous "broadcast signed sweep" call; the hook is expected to compose:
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

/// [`ArkBackend`] backed by a dedicated `bark::Wallet`.
///
/// Each backend instance is expected to map to one wallet/session and must use a `data_dir`
/// separate from the `vtxorun-store` SQLite database. Bark state is confined to that directory.
pub struct BarkBackend {
    wallet: Arc<Wallet>,
    data_dir: PathBuf,
    network: Network,
    recovery_sweep_driver: Option<Arc<dyn BarkRecoverySweepDriver>>,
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
        mut config: Config,
        run_daemon: bool,
    ) -> Result<Self, BackendError> {
        let data_dir = data_dir.into();
        std::fs::create_dir_all(&data_dir).map_err(|e| {
            BackendError::Internal(format!(
                "failed to create bark data directory {}: {e}",
                data_dir.display()
            ))
        })?;
        config.change_vtxo_split_factor = 1;

        let wallet = Wallet::open(
            network,
            seed,
            config,
            OpenWalletArgs {
                datadir: Some(data_dir.clone()),
                run_daemon,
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

    Ok(DiscoveredVtxo {
        outpoint: vtxo.point(),
        amount_sats: vtxo.amount().to_sat(),
        policy_lock_hex: policy_lock_hex.to_string(),
        anchor_height,
        expiry_height: vtxo.expiry_height().to_u32(),
    })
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

        let change_anchor_height = if submission.change_sats > 0 {
            Some(self.chain_height("recording arkoor change vtxo").await?)
        } else {
            None
        };

        let movement_id = self
            .wallet
            .send_arkoor_payment(&address, Amount::from_sat(submission.requested_sats))
            .await
            .map_err(|e| BackendError::TxRejected(format!("bark arkoor payment failed: {e:#}")))?;

        let change_vtxo = if let Some(anchor_height) = change_anchor_height {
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
            let change_id = movement.output_vtxos.first().copied().ok_or_else(|| {
                BackendError::Internal(format!(
                    "bark movement {} produced no change vtxo for expected {} sats",
                    movement_id.0, submission.change_sats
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
            arkoor_txid: format!("bark:movement:{}", movement_id.0),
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
        ensure_spendable_wallet_vtxo(&vtxo, "recovery sweep")?;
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

        let driver = self.recovery_sweep_driver.as_ref().ok_or_else(|| {
            BackendError::Unavailable(format!(
                "bark recovery sweep for vtxo {} to '{}' requires a BarkRecoverySweepDriver hook",
                submission.input_outpoint, submission.destination.0
            ))
        })?;
        driver
            .broadcast_recovery_sweep(self.wallet.as_ref(), &submission, &destination)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
