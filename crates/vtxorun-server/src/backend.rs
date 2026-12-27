use std::sync::Arc;

use vtxorun_core::{MockWalletProvider, SessionWalletProvider, VtxorunError};

#[cfg(feature = "bark")]
use std::path::PathBuf;
#[cfg(feature = "bark")]
use bitcoin::Network;
#[cfg(feature = "bark")]
use vtxorun_core::{
    AutoRefreshMode, BarkOpenOptions, BarkWalletProvider, BarkWalletProviderConfig,
};

/// Configuration for the deterministic per-session [`MockWalletProvider`].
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
    pub fn build(&self) -> Arc<dyn SessionWalletProvider> {
        Arc::new(MockWalletProvider::new(
            self.initial_height,
            self.initial_unix_time,
            self.l1_fee_rate_sat_vb,
        ))
    }
}

/// Configuration for the live per-session [`BarkWalletProvider`].
#[cfg(feature = "bark")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BarkBackendConfig {
    pub root_dir: PathBuf,
    pub network: Network,
    pub master_seed: [u8; 64],
    pub config_path: Option<PathBuf>,
    pub auto_refresh_mode: AutoRefreshMode,
    pub max_open_wallets: usize,
    pub create_without_server: bool,
    pub skip_recovery: bool,
}

#[cfg(feature = "bark")]
impl BarkBackendConfig {
    pub fn build_provider(&self) -> Result<BarkWalletProvider, VtxorunError> {
        let provider = BarkWalletProvider::new(BarkWalletProviderConfig {
            root_dir: self.root_dir.clone(),
            network: self.network,
            master_seed: self.master_seed,
            config_path: self.config_path.clone(),
            auto_refresh_mode: self.auto_refresh_mode,
            max_open_wallets: self.max_open_wallets,
            open_options: BarkOpenOptions {
                create_if_not_exists: true,
                create_without_server: self.create_without_server,
                skip_recovery: self.skip_recovery,
            },
        })?;
        Ok(provider)
    }
}

/// Selects which [`SessionWalletProvider`] implementation the server daemon should run with.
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
    pub async fn build(&self) -> Result<Arc<dyn SessionWalletProvider>, VtxorunError> {
        match self {
            Self::Mock(config) => Ok(config.build()),
            #[cfg(feature = "bark")]
            Self::Bark(config) => Ok(Arc::new(config.build_provider()?)),
        }
    }
}
