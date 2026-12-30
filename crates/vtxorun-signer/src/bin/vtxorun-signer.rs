use std::env;
use std::error::Error;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use secp256k1::SecretKey;
use serde_json::json;
use vtxorun_core::{InProcessPolicySigner, KeyProtection, SignerKeyMaterial};
use vtxorun_signer::{MtlsServerConfig, MtlsSignerServer, UdsSignerServer};

type CliResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

fn usage() -> &'static str {
    "vtxorun-signer — Isolated sovereign BIP340 Schnorr policy signer

USAGE:
  vtxorun-signer init --keystore <path> [--force]
      Generate fresh random policy_sk + recovery_sk, encrypt with ChaCha20-Poly1305
      using VTXORUN_KEY_ENCRYPTION_KEY_* / VTXORUN_KMS_UNWRAP_CMD / VTXORUN_KEY_PASSPHRASE*,
      write 0600 keystore, and print public keys as JSON.

  vtxorun-signer pubkeys --keystore <path>
      Decrypt keystore in memory and print policy_pubkey_hex & recovery_pubkey_hex.

  vtxorun-signer serve [OPTIONS]
      Run the isolated policy signer gRPC daemon over 0600 UDS and/or strict mTLS.

OPTIONS (serve):
  --keystore <path>        Encrypted keystore path (env: VTXORUN_SIGNER_KEYSTORE_PATH)
  --uds <socket>           Unix domain socket path, 0600 (env: VTXORUN_SIGNER_UDS_SOCKET)
  --listen <ip:port>       mTLS TCP listen address (env: VTXORUN_SIGNER_LISTEN_ADDR)
  --tls-cert <pem>         Server TLS certificate PEM (env: VTXORUN_SIGNER_TLS_CERT)
  --tls-key <pem>          Server TLS private key PEM (env: VTXORUN_SIGNER_TLS_KEY)
  --tls-client-ca <pem>    Client CA PEM for mandatory mTLS (env: VTXORUN_SIGNER_TLS_CLIENT_CA)
  --allow-dev-keys         Use deterministic dev keys [0x11;32]/[0x22;32] (DEV/TEST ONLY)
"
}

fn require_protection() -> CliResult<KeyProtection> {
    KeyProtection::from_env()?.ok_or_else(|| {
        "no key protection configured: set VTXORUN_KEY_ENCRYPTION_KEY_HEX, \
         VTXORUN_KEY_ENCRYPTION_KEY_FILE, VTXORUN_KMS_UNWRAP_CMD, \
         VTXORUN_KEY_PASSPHRASE_FILE, or VTXORUN_KEY_PASSPHRASE"
            .into()
    })
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> CliResult<String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}").into())
}

fn cmd_init(args: &[String]) -> CliResult<()> {
    let mut keystore_path = env::var("VTXORUN_SIGNER_KEYSTORE_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keystore" => keystore_path = Some(PathBuf::from(next_arg(args, &mut i, "--keystore")?)),
            "--force" => force = true,
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(());
            }
            other => return Err(format!("unknown argument for init: {other}").into()),
        }
        i += 1;
    }

    let path = keystore_path
        .ok_or("missing --keystore <path> (or VTXORUN_SIGNER_KEYSTORE_PATH)")?;
    if path.exists() && !force {
        return Err(format!(
            "keystore {} already exists; pass --force to overwrite",
            path.display()
        )
        .into());
    }

    let protection = require_protection()?;
    let keys = SignerKeyMaterial::generate();
    keys.save_encrypted(&path, &protection)?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "keystore_path": path.display().to_string(),
            "policy_pubkey_hex": keys.policy_pubkey().to_string(),
            "recovery_pubkey_hex": keys.recovery_pubkey().to_string(),
        }))?
    );
    Ok(())
}

fn cmd_pubkeys(args: &[String]) -> CliResult<()> {
    let mut keystore_path = env::var("VTXORUN_SIGNER_KEYSTORE_PATH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keystore" => keystore_path = Some(PathBuf::from(next_arg(args, &mut i, "--keystore")?)),
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(());
            }
            other => return Err(format!("unknown argument for pubkeys: {other}").into()),
        }
        i += 1;
    }

    let path = keystore_path
        .ok_or("missing --keystore <path> (or VTXORUN_SIGNER_KEYSTORE_PATH)")?;
    let protection = require_protection()?;
    let keys = SignerKeyMaterial::load_encrypted(&path, &protection)?;

    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "policy_pubkey_hex": keys.policy_pubkey().to_string(),
            "recovery_pubkey_hex": keys.recovery_pubkey().to_string(),
        }))?
    );
    Ok(())
}

fn env_opt(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

async fn cmd_serve(args: &[String]) -> CliResult<()> {
    let mut keystore_path = env_opt("VTXORUN_SIGNER_KEYSTORE_PATH").map(PathBuf::from);
    let mut uds_path = env_opt("VTXORUN_SIGNER_UDS_SOCKET").map(PathBuf::from);
    let mut listen_addr = env_opt("VTXORUN_SIGNER_LISTEN_ADDR");
    let mut tls_cert = env_opt("VTXORUN_SIGNER_TLS_CERT").map(PathBuf::from);
    let mut tls_key = env_opt("VTXORUN_SIGNER_TLS_KEY").map(PathBuf::from);
    let mut tls_client_ca = env_opt("VTXORUN_SIGNER_TLS_CLIENT_CA").map(PathBuf::from);
    let mut allow_dev_keys = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--keystore" => keystore_path = Some(PathBuf::from(next_arg(args, &mut i, "--keystore")?)),
            "--uds" => uds_path = Some(PathBuf::from(next_arg(args, &mut i, "--uds")?)),
            "--listen" => listen_addr = Some(next_arg(args, &mut i, "--listen")?),
            "--tls-cert" => tls_cert = Some(PathBuf::from(next_arg(args, &mut i, "--tls-cert")?)),
            "--tls-key" => tls_key = Some(PathBuf::from(next_arg(args, &mut i, "--tls-key")?)),
            "--tls-client-ca" => {
                tls_client_ca = Some(PathBuf::from(next_arg(args, &mut i, "--tls-client-ca")?))
            }
            "--allow-dev-keys" => allow_dev_keys = true,
            "-h" | "--help" => {
                println!("{}", usage());
                return Ok(());
            }
            other => return Err(format!("unknown argument for serve: {other}").into()),
        }
        i += 1;
    }

    let signer = if let Some(path) = keystore_path {
        let protection = require_protection()?;
        let keys = SignerKeyMaterial::load_encrypted(&path, &protection)?;
        Arc::new(InProcessPolicySigner::new(
            keys.policy_sk(),
            keys.recovery_sk(),
        ))
    } else if allow_dev_keys {
        eprintln!("WARNING: vtxorun-signer starting with deterministic dev keys (--allow-dev-keys); DO NOT USE ON MAINNET");
        let policy_sk = SecretKey::from_slice(&[0x11; 32])?;
        let recovery_sk = SecretKey::from_slice(&[0x22; 32])?;
        Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk))
    } else {
        return Err(
            "refusing to start without --keystore <path> (or VTXORUN_SIGNER_KEYSTORE_PATH); \
             run `vtxorun-signer init --keystore <path>` first (or pass --allow-dev-keys for dev)"
                .into(),
        );
    };

    if uds_path.is_none() && listen_addr.is_none() {
        return Err(
            "at least one transport must be configured: --uds <socket> and/or --listen <addr> with mTLS certs"
                .into(),
        );
    }

    let (shutdown_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let mut handles = Vec::new();

    #[cfg(unix)]
    if let Some(path) = uds_path {
        let server = UdsSignerServer::bind(&path)?;
        let bound = server.path().display().to_string();
        let signer_clone = signer.clone();
        let mut rx = shutdown_tx.subscribe();
        eprintln!("vtxorun-signer listening on unix://{bound} (0600)");
        handles.push(tokio::spawn(async move {
            server
                .serve(signer_clone, async move {
                    let _ = rx.recv().await;
                })
                .await
        }));
    }

    if let Some(addr_str) = listen_addr {
        let addr: SocketAddr = addr_str
            .parse()
            .map_err(|e| format!("invalid --listen address '{addr_str}': {e}"))?;
        let cert = tls_cert.ok_or("--tls-cert (or VTXORUN_SIGNER_TLS_CERT) is required for mTLS")?;
        let key = tls_key.ok_or("--tls-key (or VTXORUN_SIGNER_TLS_KEY) is required for mTLS")?;
        let ca = tls_client_ca
            .ok_or("--tls-client-ca (or VTXORUN_SIGNER_TLS_CLIENT_CA) is required for strict mTLS")?;
        let mtls_cfg = MtlsServerConfig::from_pem_files(addr, cert, key, ca)?;
        let server = MtlsSignerServer::bind(mtls_cfg).await?;
        let bound = server.local_addr();
        let signer_clone = signer.clone();
        let mut rx = shutdown_tx.subscribe();
        eprintln!("vtxorun-signer listening on https://{bound} (strict mTLS)");
        handles.push(tokio::spawn(async move {
            server
                .serve(signer_clone, async move {
                    let _ = rx.recv().await;
                })
                .await
        }));
    }

    let _ = tokio::signal::ctrl_c().await;
    eprintln!("vtxorun-signer shutting down...");
    let _ = shutdown_tx.send(());

    for handle in handles {
        handle.await??;
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{}", usage());
        std::process::exit(2);
    }

    let result = match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "pubkeys" => cmd_pubkeys(&args[1..]),
        "serve" => cmd_serve(&args[1..]).await,
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage()).into()),
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
