use std::path::{Path, PathBuf};
use std::sync::Arc;

use bitcoin::Network;
use secp256k1::SecretKey;
#[cfg(feature = "bark")]
use std::str::FromStr;
#[cfg(feature = "bark")]
use vtxorun_core::{write_private_file_atomic, AutoRefreshMode, MasterMnemonicMaterial};
use vtxorun_core::{InProcessPolicySigner, KeyProtection, PolicySigner, SignerKeyMaterial};
#[cfg(feature = "bark")]
use vtxorun_server::BarkBackendConfig;
use vtxorun_server::{
    router_with_config_and_metrics, spawn_maintenance_worker, BackendConfig, MaintenanceConfig,
    MockBackendConfig, ServerMetrics, ServerSecurityConfig, SessionManager,
    MIN_MAINNET_OPERATOR_TOKEN_BYTES,
};
use vtxorun_signer::{RemotePolicySigner, SignerEndpointConfig};
use vtxorun_store::{SessionStore, SqliteStore};

type StartupError = Box<dyn std::error::Error + Send + Sync>;

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_network(value: &str) -> Result<Network, StartupError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "bitcoin" | "mainnet" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "testnet4" => Ok(Network::Testnet4),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unsupported VTXORUN_BARK_NETWORK / VTXORUN_NETWORK '{other}'").into()),
    }
}

fn network_from_env() -> Result<Network, StartupError> {
    let raw = env_opt("VTXORUN_BARK_NETWORK")
        .or_else(|| env_opt("VTXORUN_NETWORK"))
        .unwrap_or_else(|| "signet".to_string());
    parse_network(&raw)
}

#[derive(Debug, Clone)]
struct SignerStartupConfig {
    endpoint: Option<String>,
    tls_ca: Option<PathBuf>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_domain: Option<String>,
    keystore_path: Option<PathBuf>,
}

impl SignerStartupConfig {
    fn from_env() -> Self {
        Self {
            endpoint: env_opt("VTXORUN_SIGNER_ENDPOINT"),
            tls_ca: env_opt("VTXORUN_SIGNER_TLS_CA").map(PathBuf::from),
            tls_cert: env_opt("VTXORUN_SIGNER_TLS_CERT").map(PathBuf::from),
            tls_key: env_opt("VTXORUN_SIGNER_TLS_KEY").map(PathBuf::from),
            tls_domain: env_opt("VTXORUN_SIGNER_TLS_DOMAIN"),
            keystore_path: env_opt("VTXORUN_SIGNER_KEYSTORE_PATH").map(PathBuf::from),
        }
    }
}

async fn build_policy_signer(
    network: Network,
    cfg: &SignerStartupConfig,
    protection: Option<&KeyProtection>,
) -> Result<Arc<dyn PolicySigner>, StartupError> {
    if let Some(endpoint) = &cfg.endpoint {
        let ep_cfg = SignerEndpointConfig::from_endpoint_and_tls_files(
            endpoint,
            cfg.tls_ca.as_deref(),
            cfg.tls_cert.as_deref(),
            cfg.tls_key.as_deref(),
            cfg.tls_domain.clone(),
        )?;
        let remote = RemotePolicySigner::connect(ep_cfg).await?;
        return Ok(Arc::new(remote));
    }

    if let Some(ks_path) = &cfg.keystore_path {
        let prot = protection.ok_or(
            "VTXORUN_SIGNER_KEYSTORE_PATH is set but no key protection is configured \
             (set VTXORUN_KEY_ENCRYPTION_KEY_*, VTXORUN_KMS_UNWRAP_CMD, or VTXORUN_KEY_PASSPHRASE*)",
        )?;
        let keys = SignerKeyMaterial::load_encrypted(ks_path, prot)?;
        return Ok(Arc::new(InProcessPolicySigner::new(
            keys.policy_sk(),
            keys.recovery_sk(),
        )));
    }

    if network == Network::Bitcoin {
        return Err(
            "MAINNET SAFETY GUARD: refusing to start with hardcoded development signing keys on \
             bitcoin mainnet; configure VTXORUN_SIGNER_ENDPOINT (recommended isolated vtxorun-signer) \
             or VTXORUN_SIGNER_KEYSTORE_PATH with key encryption"
                .into(),
        );
    }

    eprintln!(
        "WARNING: vtxorun-server is using hardcoded development signing keys (network={network:?}); \
         DO NOT USE ON MAINNET"
    );
    let policy_sk = SecretKey::from_slice(&[0x11; 32])?;
    let recovery_sk = SecretKey::from_slice(&[0x22; 32])?;
    Ok(Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk)))
}

#[cfg(feature = "bark")]
fn load_or_create_master_seed(
    root_dir: &Path,
    network: Network,
    master_keystore_path: Option<&Path>,
    protection: Option<&KeyProtection>,
) -> Result<[u8; 64], StartupError> {
    use bip39::Mnemonic;

    std::fs::create_dir_all(root_dir)?;
    let plaintext_path = root_dir.join("master_mnemonic");

    if network == Network::Bitcoin {
        if plaintext_path.exists() {
            return Err(format!(
                "MAINNET SAFETY GUARD: refusing to run while plaintext master seed '{}' exists; \
                 migrate to an encrypted keystore (master_mnemonic.enc.json) and securely delete the plaintext file",
                plaintext_path.display()
            )
            .into());
        }
        if protection.is_none() {
            return Err(
                "MAINNET SAFETY GUARD: refusing to store or load an unencrypted master_mnemonic on \
                 bitcoin mainnet; configure VTXORUN_KEY_ENCRYPTION_KEY_*, VTXORUN_KMS_UNWRAP_CMD, \
                 or VTXORUN_KEY_PASSPHRASE*"
                    .into(),
            );
        }
    }

    let use_encrypted = master_keystore_path.is_some() || protection.is_some();
    let mnemonic = if use_encrypted {
        let prot = protection.ok_or(
            "VTXORUN_MASTER_KEYSTORE_PATH is set but no key protection is configured \
             (set VTXORUN_KEY_ENCRYPTION_KEY_*, VTXORUN_KMS_UNWRAP_CMD, or VTXORUN_KEY_PASSPHRASE*)",
        )?;
        let enc_path = master_keystore_path
            .map(PathBuf::from)
            .unwrap_or_else(|| root_dir.join("master_mnemonic.enc.json"));
        if enc_path.exists() {
            let mat = MasterMnemonicMaterial::load_encrypted(&enc_path, prot)?;
            Mnemonic::from_str(mat.as_str()).map_err(|e| {
                format!(
                    "invalid encrypted master mnemonic in {}: {e}",
                    enc_path.display()
                )
            })?
        } else {
            let mnemonic = Mnemonic::generate(24)
                .map_err(|e| format!("failed to generate master mnemonic: {e}"))?;
            let mat = MasterMnemonicMaterial::new(mnemonic.to_string())?;
            mat.save_encrypted(&enc_path, prot)?;
            mnemonic
        }
    } else if plaintext_path.exists() {
        let contents = std::fs::read_to_string(&plaintext_path).map_err(|e| {
            format!(
                "failed to read master mnemonic {}: {e}",
                plaintext_path.display()
            )
        })?;
        Mnemonic::from_str(contents.trim()).map_err(|e| {
            format!(
                "invalid master mnemonic in {}: {e}",
                plaintext_path.display()
            )
        })?
    } else {
        let mnemonic = Mnemonic::generate(24)
            .map_err(|e| format!("failed to generate master mnemonic: {e}"))?;
        write_private_file_atomic(&plaintext_path, &format!("{mnemonic}\n")).map_err(|e| {
            format!(
                "failed to persist master mnemonic {}: {e}",
                plaintext_path.display()
            )
        })?;
        mnemonic
    };

    Ok(mnemonic.to_seed(""))
}

fn backend_config_from_env(
    network: Network,
    protection: Option<&KeyProtection>,
) -> Result<BackendConfig, StartupError> {
    let _ = (network, protection);
    match std::env::var("VTXORUN_BACKEND").as_deref() {
        Ok("bark") => {
            #[cfg(feature = "bark")]
            {
                let root_dir = PathBuf::from(
                    env_opt("VTXORUN_BARK_ROOT_DIR")
                        .or_else(|| env_opt("VTXORUN_BARK_DATA_DIR"))
                        .unwrap_or_else(|| "bark-data".to_string()),
                );
                let config_path = env_opt("VTXORUN_BARK_CONFIG").map(PathBuf::from);
                let auto_refresh_mode = match env_opt("VTXORUN_BARK_AUTO_REFRESH") {
                    Some(raw) => AutoRefreshMode::from_str(&raw)?,
                    None => AutoRefreshMode::Delegated,
                };
                let max_open_wallets = env_opt("VTXORUN_MAX_OPEN_WALLETS")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(vtxorun_core::bark_backend::DEFAULT_MAX_OPEN_WALLETS);
                let master_keystore_path = env_opt("VTXORUN_MASTER_KEYSTORE_PATH").map(PathBuf::from);
                let master_seed = load_or_create_master_seed(
                    &root_dir,
                    network,
                    master_keystore_path.as_deref(),
                    protection,
                )?;
                Ok(BackendConfig::Bark(BarkBackendConfig {
                    root_dir,
                    network,
                    master_seed,
                    config_path,
                    auto_refresh_mode,
                    max_open_wallets,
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

fn validate_security_config_for_network(
    network: Network,
    cfg: &ServerSecurityConfig,
) -> Result<(), StartupError> {
    match &cfg.operator_token {
        Some(token) => {
            if network == Network::Bitcoin && token.raw_len() < MIN_MAINNET_OPERATOR_TOKEN_BYTES {
                return Err(format!(
                    "MAINNET SAFETY GUARD: VTXORUN_OPERATOR_TOKEN must be at least \
                     {MIN_MAINNET_OPERATOR_TOKEN_BYTES} bytes on bitcoin mainnet (got {} bytes)",
                    token.raw_len()
                )
                .into());
            }
        }
        None => {
            if network == Network::Bitcoin {
                return Err(format!(
                    "MAINNET SAFETY GUARD: refusing to start without operator authentication on \
                     bitcoin mainnet; set VTXORUN_OPERATOR_TOKEN or VTXORUN_OPERATOR_TOKEN_FILE \
                     (min {MIN_MAINNET_OPERATOR_TOKEN_BYTES} bytes)"
                )
                .into());
            }
            eprintln!(
                "WARNING: vtxorun-server starting without VTXORUN_OPERATOR_TOKEN (network={network:?}); \
                 operator endpoints are unauthenticated (DO NOT USE ON MAINNET)"
            );
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), StartupError> {
    let network = network_from_env()?;
    let security_cfg = ServerSecurityConfig::from_env()
        .map_err(|e| -> StartupError { e.into() })?;
    validate_security_config_for_network(network, &security_cfg)?;
    let maintenance_cfg = MaintenanceConfig::from_env()
        .map_err(|e| -> StartupError { e.into() })?;

    let protection = KeyProtection::from_env()?;
    let signer_cfg = SignerStartupConfig::from_env();
    let signer = build_policy_signer(network, &signer_cfg, protection.as_ref()).await?;

    let store_path = env_opt("VTXORUN_STORE_PATH")
        .unwrap_or_else(|| "vtxorun-store.sqlite".to_string());
    let store = Arc::new(SqliteStore::open(store_path.as_str())?);
    store.migrate().await?;

    let wallet_provider = backend_config_from_env(network, protection.as_ref())?
        .build()
        .await?;
    let manager = Arc::new(SessionManager::new(store, signer, wallet_provider));
    manager.reconcile_on_startup().await?;

    let metrics = Arc::new(ServerMetrics::new());
    if maintenance_cfg.is_enabled() {
        let maint_mgr = manager.clone();
        let maint_metrics = metrics.clone();
        let _maint_handle = spawn_maintenance_worker(
            maint_mgr,
            maintenance_cfg.clone(),
            maint_metrics,
            async {
                let _ = tokio::signal::ctrl_c().await;
            },
        );
    }

    #[cfg(all(feature = "grpc-uds", unix))]
    if let Some(socket_path) = env_opt("VTXORUN_UDS_SOCKET") {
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

    let app = router_with_config_and_metrics(manager, security_cfg, metrics);

    let listen_addr = env_opt("VTXORUN_LISTEN_ADDR")
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let listener = tokio::net::TcpListener::bind(&listen_addr).await?;
    println!("vtxorun-server listening on http://{listen_addr} (network={network:?})");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_signer_cfg() -> SignerStartupConfig {
        SignerStartupConfig {
            endpoint: None,
            tls_ca: None,
            tls_cert: None,
            tls_key: None,
            tls_domain: None,
            keystore_path: None,
        }
    }

    #[test]
    fn parse_network_supports_all_networks() {
        assert_eq!(parse_network("bitcoin").unwrap(), Network::Bitcoin);
        assert_eq!(parse_network("mainnet").unwrap(), Network::Bitcoin);
        assert_eq!(parse_network("signet").unwrap(), Network::Signet);
        assert_eq!(parse_network("testnet").unwrap(), Network::Testnet);
        assert_eq!(parse_network("regtest").unwrap(), Network::Regtest);
        assert!(parse_network("bogus").is_err());
    }

    #[tokio::test]
    async fn mainnet_refuses_hardcoded_dev_signing_keys() {
        let err = build_policy_signer(Network::Bitcoin, &empty_signer_cfg(), None)
            .await
            .err()
            .expect("mainnet must refuse dev signing keys");
        assert!(
            err.to_string().contains("MAINNET SAFETY GUARD"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn mainnet_accepts_encrypted_signer_keystore() {
        let dir = std::env::temp_dir().join(format!(
            "vtxorun-mainnet-signer-ks-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ks_path = dir.join("signer.enc.json");
        let prot = KeyProtection::raw_kek([0x77; 32]);
        let keys = SignerKeyMaterial::generate();
        keys.save_encrypted(&ks_path, &prot).unwrap();

        let mut cfg = empty_signer_cfg();
        cfg.keystore_path = Some(ks_path);

        let signer = build_policy_signer(Network::Bitcoin, &cfg, Some(&prot))
            .await
            .expect("mainnet should accept encrypted signer keystore");
        assert_eq!(signer.policy_pubkey(), Some(keys.policy_pubkey()));
        assert_eq!(signer.recovery_pubkey(), Some(keys.recovery_pubkey()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn remote_signer_refuses_plaintext_http_endpoint() {
        let mut cfg = empty_signer_cfg();
        cfg.endpoint = Some("http://127.0.0.1:9000".to_string());
        let err = build_policy_signer(Network::Bitcoin, &cfg, None)
            .await
            .err()
            .expect("plaintext http:// signer endpoint must be rejected");
        assert!(
            err.to_string().contains("plaintext http:// is forbidden"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn mainnet_requires_strong_operator_token() {
        let mut cfg = ServerSecurityConfig::permissive();
        let err = validate_security_config_for_network(Network::Bitcoin, &cfg)
            .expect_err("mainnet must refuse missing operator token");
        assert!(err.to_string().contains("MAINNET SAFETY GUARD"));

        cfg.operator_token = Some(vtxorun_server::OperatorToken::new("too-short").unwrap());
        let err2 = validate_security_config_for_network(Network::Bitcoin, &cfg)
            .expect_err("mainnet must refuse short operator token");
        assert!(err2.to_string().contains("MAINNET SAFETY GUARD"));

        cfg.operator_token =
            Some(vtxorun_server::OperatorToken::new("a".repeat(32)).unwrap());
        validate_security_config_for_network(Network::Bitcoin, &cfg)
            .expect("mainnet should accept 32+ byte operator token");

        // Signet permits running without operator token for local dev
        validate_security_config_for_network(Network::Signet, &ServerSecurityConfig::permissive())
            .expect("signet should allow unauthenticated dev mode");
    }

    #[cfg(feature = "bark")]
    #[test]
    fn master_seed_plaintext_on_signet_and_encrypted_required_on_mainnet() {
        let root_dir = std::env::temp_dir().join(format!(
            "vtxorun-master-seed-test-{}",
            uuid::Uuid::new_v4()
        ));

        // 1. Signet without encryption keeps dev plaintext master_mnemonic (0600)
        let first = load_or_create_master_seed(&root_dir, Network::Signet, None, None).unwrap();
        let mnemonic_path = root_dir.join("master_mnemonic");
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
        let second = load_or_create_master_seed(&root_dir, Network::Signet, None, None).unwrap();
        assert_eq!(first, second);

        // 2. Mainnet refuses when plaintext master_mnemonic is present
        let prot = KeyProtection::raw_kek([0x55; 32]);
        let err = load_or_create_master_seed(&root_dir, Network::Bitcoin, None, Some(&prot))
            .unwrap_err();
        assert!(err.to_string().contains("MAINNET SAFETY GUARD"));

        // 3. Mainnet refuses when no encryption protection is provided
        let mainnet_dir = std::env::temp_dir().join(format!(
            "vtxorun-mainnet-seed-test-{}",
            uuid::Uuid::new_v4()
        ));
        let err2 = load_or_create_master_seed(&mainnet_dir, Network::Bitcoin, None, None)
            .unwrap_err();
        assert!(err2.to_string().contains("MAINNET SAFETY GUARD"));

        // 4. Mainnet succeeds with encrypted keystore (0600) and reloads deterministically
        let enc_seed_1 =
            load_or_create_master_seed(&mainnet_dir, Network::Bitcoin, None, Some(&prot)).unwrap();
        let enc_path = mainnet_dir.join("master_mnemonic.enc.json");
        assert!(enc_path.exists());
        assert!(!mainnet_dir.join("master_mnemonic").exists());
        let enc_seed_2 =
            load_or_create_master_seed(&mainnet_dir, Network::Bitcoin, None, Some(&prot)).unwrap();
        assert_eq!(enc_seed_1, enc_seed_2);

        let _ = std::fs::remove_dir_all(&root_dir);
        let _ = std::fs::remove_dir_all(&mainnet_dir);
    }
}
