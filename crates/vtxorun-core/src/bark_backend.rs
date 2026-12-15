use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ark::Address;
use async_trait::async_trait;
use bark::{Config, OpenWalletArgs, Wallet, WalletSeed};
use bitcoin::{Amount, Network};

use crate::backend::{
    ArkBackend, ArkoorReceipt, ArkoorSubmission, ChainTip, DiscoveredVtxo, RecoverySweepReceipt,
    RecoverySweepSubmission,
};
use crate::error::BackendError;
use crate::types::SessionId;

pub struct BarkBackend {
    wallet: Arc<Wallet>,
    data_dir: PathBuf,
    network: Network,
}

impl BarkBackend {
    pub async fn open(
        data_dir: impl Into<PathBuf>,
        network: Network,
        seed: WalletSeed,
        config: Config,
        run_daemon: bool,
    ) -> Result<Self, BackendError> {
        let data_dir = data_dir.into();
        std::fs::create_dir_all(&data_dir).map_err(|e| {
            BackendError::Internal(format!(
                "failed to create bark data directory {}: {e}",
                data_dir.display()
            ))
        })?;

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
}

fn current_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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
        let height = self
            .wallet
            .chain()
            .tip()
            .await
            .map_err(|e| BackendError::Unavailable(format!("bark chain tip failed: {e:#}")))?;

        Ok(ChainTip {
            height: height.to_u32(),
            unix_time: current_unix_time(),
        })
    }

    async fn estimate_l1_fee_rate(&self) -> Result<u64, BackendError> {
        self.wallet
            .chain()
            .update_fee_rates(self.wallet.config().fallback_fee_rate)
            .await
            .map_err(|e| BackendError::Unavailable(format!("bark fee estimate failed: {e:#}")))?;
        let rates = self.wallet.chain().fee_rates().await;
        Ok(rates.regular.to_sat_per_vb_ceil())
    }

    async fn list_session_vtxos(
        &self,
        _session_id: &SessionId,
        policy_lock_hex: &str,
    ) -> Result<Vec<DiscoveredVtxo>, BackendError> {
        let anchor_height = self
            .wallet
            .chain()
            .tip()
            .await
            .map_err(|e| BackendError::Unavailable(format!("bark chain tip failed: {e:#}")))?
            .to_u32();
        let vtxos = self
            .wallet
            .spendable_vtxos()
            .await
            .map_err(|e| BackendError::Internal(format!("bark vtxo listing failed: {e:#}")))?;

        let mut discovered = Vec::with_capacity(vtxos.len());
        for vtxo in &vtxos {
            if !vtxo.policy().is_arkoor_compatible() {
                continue;
            }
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
        let address = Address::from_str(&submission.destination.0).map_err(|e| {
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

        if !input_vtxo.policy().is_arkoor_compatible() {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo {} uses non-arkoor policy {:?}",
                submission.input_outpoint,
                input_vtxo.policy_type()
            )));
        }
        if input_vtxo.amount().to_sat() < submission.requested_sats {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo {} amount {} is below requested {}",
                submission.input_outpoint,
                input_vtxo.amount().to_sat(),
                submission.requested_sats
            )));
        }

        self.wallet
            .validate_arkoor_address(&address)
            .await
            .map_err(|e| BackendError::TxRejected(format!("invalid arkoor destination: {e}")))?;

        let movement_id = self
            .wallet
            .send_arkoor_payment(&address, Amount::from_sat(submission.requested_sats))
            .await
            .map_err(|e| BackendError::TxRejected(format!("bark arkoor payment failed: {e:#}")))?;

        let history = self
            .wallet
            .history()
            .await
            .map_err(|e| BackendError::Internal(format!("bark history lookup failed: {e:#}")))?;
        let change_vtxo = match history
            .iter()
            .find(|movement| movement.id == movement_id)
            .and_then(|movement| movement.output_vtxos.first().copied())
        {
            Some(vtxo_id) if submission.change_sats > 0 => {
                let wallet_vtxo = self
                    .wallet
                    .get_vtxo_by_id(vtxo_id)
                    .await
                    .map_err(|e| {
                        BackendError::Internal(format!(
                            "bark change vtxo {vtxo_id} lookup failed: {e:#}"
                        ))
                    })?;
                let anchor_height = self
                    .wallet
                    .chain()
                    .tip()
                    .await
                    .map_err(|e| {
                        BackendError::Unavailable(format!("bark chain tip failed: {e:#}"))
                    })?
                    .to_u32();
                Some(discovered_from_wallet_vtxo(
                    &wallet_vtxo,
                    &submission.policy_lock_hex,
                    anchor_height,
                )?)
            }
            _ => None,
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

        if !vtxo.policy().is_arkoor_compatible() {
            return Err(BackendError::TxRejected(format!(
                "bark vtxo {} uses non-exitable policy {:?}",
                submission.input_outpoint,
                vtxo.policy_type()
            )));
        }

        Err(BackendError::Unavailable(format!(
            "bark recovery sweep for vtxo {} to '{}' is not wired to a policy-signed exit yet",
            submission.input_outpoint, submission.destination.0
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
