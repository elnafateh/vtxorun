use std::sync::Arc;

#[cfg(feature = "bark")]
use bitcoin::Network;
use vtxorun_core::InProcessPolicySigner;
use vtxorun_server::{
    router, BackendConfig, MockBackendConfig, SessionManager,
};
#[cfg(feature = "bark")]
use vtxorun_server::BarkBackendConfig;
use vtxorun_store::{SessionStore, SqliteStore};
use secp256k1::SecretKey;

#[cfg(feature = "bark")]
fn parse_network(value: &str) -> Result<Network, Box<dyn std::error::Error>> {
    match value {
        "bitcoin" | "mainnet" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unsupported VTXORUN_BARK_NETWORK '{other}'").into()),
    }
}

fn backend_config_from_env() -> Result<BackendConfig, Box<dyn std::error::Error>> {
    match std::env::var("VTXORUN_BACKEND").as_deref() {
        Ok("bark") => {
            #[cfg(feature = "bark")]
            {
                let network =
                    parse_network(&std::env::var("VTXORUN_BARK_NETWORK").unwrap_or_else(|_| {
                        "regtest".to_string()
                    }))?;
                let data_dir = std::path::PathBuf::from(
                    std::env::var("VTXORUN_BARK_DATA_DIR")
                        .unwrap_or_else(|_| "bark-data".to_string()),
                );
                let config_path = std::env::var("VTXORUN_BARK_CONFIG")
                    .ok()
                    .map(std::path::PathBuf::from);
                Ok(BackendConfig::Bark(BarkBackendConfig {
                    data_dir,
                    network,
                    seed: [0x42; 64],
                    config_path,
                    run_daemon: false,
                    create_without_server: false,
                    skip_recovery: false,
                }))
            }
            #[cfg(not(feature = "bark"))]
            {
                Err("VTXORUN_BACKEND=bark requires building with --features bark".into())
            }
        }
        Ok("mock") | Err(_) => Ok(BackendConfig::Mock(MockBackendConfig::default())),
        Ok(other) => Err(format!("unsupported VTXORUN_BACKEND '{other}'").into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(SqliteStore::open("vtxorun.db")?);
    store.migrate().await?;

    // Ephemeral dev keys for local daemon startup; production loads keys from KMS/HSM.
    let policy_sk = SecretKey::from_slice(&[0x11; 32])?;
    let recovery_sk = SecretKey::from_slice(&[0x22; 32])?;
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));

    let backend = backend_config_from_env()?.build().await?;

    let manager = Arc::new(SessionManager::new(store, signer, backend));
    let app = router(manager);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("vtxorun-server listening on http://127.0.0.1:8080");
    axum::serve(listener, app).await?;
    Ok(())
}
