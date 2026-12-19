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
use std::io::Write;
#[cfg(feature = "bark")]
use std::path::Path;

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

#[cfg(feature = "bark")]
fn write_private_file(path: &Path, contents: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(feature = "bark")]
fn load_or_create_bark_seed(data_dir: &Path) -> Result<[u8; 64], Box<dyn std::error::Error>> {
    use std::str::FromStr;

    use bip39::Mnemonic;

    std::fs::create_dir_all(data_dir)?;
    let mnemonic_path = data_dir.join("mnemonic");
    let mnemonic = if mnemonic_path.exists() {
        let contents = std::fs::read_to_string(&mnemonic_path).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!(
                    "failed to read bark mnemonic {}: {e}",
                    mnemonic_path.display()
                ),
            )
        })?;
        Mnemonic::from_str(contents.trim()).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "invalid bark mnemonic in {}: {e}",
                    mnemonic_path.display()
                ),
            )
        })?
    } else {
        let mnemonic = Mnemonic::generate(24).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("failed to generate bark mnemonic: {e}"),
            )
        })?;
        write_private_file(&mnemonic_path, &format!("{mnemonic}\n")).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!(
                    "failed to persist bark mnemonic {}: {e}",
                    mnemonic_path.display()
                ),
            )
        })?;
        mnemonic
    };
    Ok(mnemonic.to_seed(""))
}

fn backend_config_from_env() -> Result<BackendConfig, Box<dyn std::error::Error>> {
    match std::env::var("VTXORUN_BACKEND").as_deref() {
        Ok("bark") => {
            #[cfg(feature = "bark")]
            {
                let network =
                    parse_network(&std::env::var("VTXORUN_BARK_NETWORK").unwrap_or_else(|_| {
                        "signet".to_string()
                    }))?;
                let data_dir = std::path::PathBuf::from(
                    std::env::var("VTXORUN_BARK_DATA_DIR")
                        .unwrap_or_else(|_| "bark-data".to_string()),
                );
                let config_path = std::env::var("VTXORUN_BARK_CONFIG")
                    .ok()
                    .map(std::path::PathBuf::from);
                let seed = load_or_create_bark_seed(&data_dir)?;
                Ok(BackendConfig::Bark(BarkBackendConfig {
                    data_dir,
                    network,
                    seed,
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
    let store_path = std::env::var("VTXORUN_STORE_PATH")
        .unwrap_or_else(|_| "vtxorun-store.sqlite".to_string());
    let store = Arc::new(SqliteStore::open(store_path.as_str())?);
    store.migrate().await?;

    // Ephemeral dev keys for local daemon startup; production loads keys from KMS/HSM.
    let policy_sk = SecretKey::from_slice(&[0x11; 32])?;
    let recovery_sk = SecretKey::from_slice(&[0x22; 32])?;
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));

    let backend = backend_config_from_env()?.build().await?;

    let manager = Arc::new(SessionManager::new(store, signer, backend));

    #[cfg(all(feature = "grpc-uds", unix))]
    if let Ok(socket_path) = std::env::var("VTXORUN_UDS_SOCKET") {
        let uds = vtxorun_server::grpc_uds::UdsServer::bind(&socket_path)?;
        let uds_manager = manager.clone();
        tokio::spawn(async move {
            if let Err(err) = uds
                .serve(uds_manager, async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
            {
                eprintln!("vtxorun grpc-uds server error: {err}");
            }
        });
    }

    let app = router(manager);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("vtxorun-server listening on http://127.0.0.1:8080");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(all(test, feature = "bark"))]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn bark_seed_is_persisted_and_reloaded_from_data_dir() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let data_dir = std::env::temp_dir().join(format!(
            "vtxorun-bark-seed-test-{}-{nonce}",
            std::process::id()
        ));

        let first = load_or_create_bark_seed(&data_dir).unwrap();
        let mnemonic_path = data_dir.join("mnemonic");
        assert!(mnemonic_path.exists());
        let persisted = std::fs::read_to_string(&mnemonic_path).unwrap();
        assert_eq!(persisted.lines().count(), 1);
        assert_eq!(persisted.split_whitespace().count(), 24);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&mnemonic_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let second = load_or_create_bark_seed(&data_dir).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            std::fs::read_to_string(&mnemonic_path).unwrap(),
            persisted
        );

        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn parse_network_supports_signet() {
        assert_eq!(parse_network("signet").unwrap(), Network::Signet);
    }
}
