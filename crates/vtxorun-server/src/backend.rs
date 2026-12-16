use std::sync::Arc;

use vtxorun_core::{ArkBackend, ArkgateError, MockArkBackend};

#[cfg(feature = "bark")]
use std::path::PathBuf;
#[cfg(feature = "bark")]
use bitcoin::Network;
#[cfg(feature = "bark")]
use vtxorun_core::{BarkBackend, BarkConfig, BarkOpenOptions, BarkWalletSeed};

/// Configuration for the deterministic in-memory [`MockArkBackend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockBackendConfig {
    pub initial_height: u32,
    pub initial_unix_time: i64,
    pub l1_fee_rate_sat_vb: u64,
}

impl Default for MockBackendConfig {
    fn default() -> Self {
        Self {
            initial_height: 850_000,
            initial_unix_time: 1_700_000_000,
            l1_fee_rate_sat_vb: 2,
        }
    }
}

impl MockBackendConfig {
    pub fn build(&self) -> Arc<dyn ArkBackend> {
        Arc::new(MockArkBackend::new(
            self.initial_height,
            self.initial_unix_time,
            self.l1_fee_rate_sat_vb,
        ))
    }
}

/// Configuration for the live [`BarkBackend`] and its default unilateral-exit sweep driver.
#[cfg(feature = "bark")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarkBackendConfig {
    pub data_dir: PathBuf,
    pub network: Network,
    pub seed: [u8; 64],
    pub config_path: Option<PathBuf>,
    pub run_daemon: bool,
    pub create_without_server: bool,
    pub skip_recovery: bool,
}

#[cfg(feature = "bark")]
impl BarkBackendConfig {
    pub async fn open(&self) -> Result<BarkBackend, ArkgateError> {
        let config_path = self
            .config_path
            .clone()
            .unwrap_or_else(|| self.data_dir.join("bark.toml"));
        let config = BarkConfig::load(self.network, config_path).map_err(|e| {
            ArkgateError::InvalidRequest(format!("failed to load bark config: {e:#}"))
        })?;
        let seed = BarkWalletSeed::new_from_seed(self.network, &self.seed);
        let backend = BarkBackend::open_with_options(
            &self.data_dir,
            self.network,
            seed,
            config,
            BarkOpenOptions {
                run_daemon: self.run_daemon,
                create_if_not_exists: true,
                create_without_server: self.create_without_server,
                skip_recovery: self.skip_recovery,
            },
        )
        .await?;
        Ok(backend)
    }
}

/// Selects which [`ArkBackend`] implementation the server daemon should run with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendConfig {
    Mock(MockBackendConfig),
    #[cfg(feature = "bark")]
    Bark(BarkBackendConfig),
}

impl Default for BackendConfig {
    fn default() -> Self {
        Self::Mock(MockBackendConfig::default())
    }
}

impl BackendConfig {
    pub async fn build(&self) -> Result<Arc<dyn ArkBackend>, ArkgateError> {
        match self {
            Self::Mock(config) => Ok(config.build()),
            #[cfg(feature = "bark")]
            Self::Bark(config) => Ok(Arc::new(config.open().await?)),
        }
    }
}
