use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use bitcoin::Network;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use vtxorun_core::{
    derive_treasury, Destination, ExitFloorPolicy, InProcessPolicySigner, LightningPayTarget,
    PolicyError, PolicyLock, PolicySigner, RecoveryMode, Session, SessionId, SessionStatus,
    SignArkoorSpendRequest, SignLightningPaymentRequest, SignSessionRecoveryRequest,
    SignerKeyMaterial,
};
use vtxorun_signer::{
    MtlsClientConfig, MtlsServerConfig, MtlsSignerServer, RemotePolicySigner, UdsSignerServer,
};

fn build_test_session(policy_pk: PublicKey, recovery_pk: PublicKey) -> Session {
    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
    let agent_rec_sk = SecretKey::from_slice(&[0x44; 32]).unwrap();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_rec_pk = PublicKey::from_secret_key(&secp, &agent_rec_sk);
    let treasury = derive_treasury(agent_rec_pk, recovery_pk, 144, Network::Signet).unwrap();

    Session {
        session_id: SessionId("remote-signer-test-session".to_string()),
        status: SessionStatus::Active,
        policy_lock: PolicyLock {
            agent_pubkey: agent_pk,
            policy_pubkey: policy_pk,
            recovery_pubkey: recovery_pk,
            csv_delay_blocks: 144,
        },
        treasury_destination: Destination(treasury.treasury_address.clone()),
        cap_sats: 10_000,
        spent_sats: 0,
        reserved_sats: 0,
        allowlisted_destinations: vec![
            Destination("tark1-allowed-payee".to_string()),
            Destination("ln:node:02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
        ],
        expires_at: 2_000_000_000,
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        agent_recovery_pubkey: agent_rec_pk,
        server_recovery_pubkey: recovery_pk,
        recovery_csv_blocks: 144,
        treasury_address: treasury.treasury_address,
        treasury_internal_key_hex: treasury.treasury_internal_key_hex,
    }
}

fn run_openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("failed to execute openssl");
    assert!(
        output.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generate_mtls_pki(dir: &Path) {
    let ext_server = dir.join("server.ext");
    std::fs::write(
        &ext_server,
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    let ext_client = dir.join("client.ext");
    std::fs::write(&ext_client, "extendedKeyUsage=clientAuth\n").unwrap();

    // Primary CA
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        dir.join("ca.key").to_str().unwrap(),
        "-out",
        dir.join("ca.crt").to_str().unwrap(),
        "-days",
        "1",
        "-subj",
        "/CN=vtxorun-test-ca",
    ]);

    // Server key + CSR + cert signed by Primary CA
    run_openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        dir.join("server.key").to_str().unwrap(),
        "-out",
        dir.join("server.csr").to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        dir.join("server.csr").to_str().unwrap(),
        "-CA",
        dir.join("ca.crt").to_str().unwrap(),
        "-CAkey",
        dir.join("ca.key").to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        dir.join("server.crt").to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        ext_server.to_str().unwrap(),
    ]);

    // Valid client key + CSR + cert signed by Primary CA
    run_openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        dir.join("client.key").to_str().unwrap(),
        "-out",
        dir.join("client.csr").to_str().unwrap(),
        "-subj",
        "/CN=vtxorun-server",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        dir.join("client.csr").to_str().unwrap(),
        "-CA",
        dir.join("ca.crt").to_str().unwrap(),
        "-CAkey",
        dir.join("ca.key").to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        dir.join("client.crt").to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        ext_client.to_str().unwrap(),
    ]);

    // Rogue CA + untrusted client cert
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        dir.join("rogue-ca.key").to_str().unwrap(),
        "-out",
        dir.join("rogue-ca.crt").to_str().unwrap(),
        "-days",
        "1",
        "-subj",
        "/CN=rogue-ca",
    ]);
    run_openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        dir.join("rogue-client.key").to_str().unwrap(),
        "-out",
        dir.join("rogue-client.csr").to_str().unwrap(),
        "-subj",
        "/CN=rogue-client",
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        dir.join("rogue-client.csr").to_str().unwrap(),
        "-CA",
        dir.join("rogue-ca.crt").to_str().unwrap(),
        "-CAkey",
        dir.join("rogue-ca.key").to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        dir.join("rogue-client.crt").to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        ext_client.to_str().unwrap(),
    ]);
}

#[cfg(unix)]
#[tokio::test]
async fn uds_remote_signer_parity_and_structured_policy_errors() {
    let dir = std::env::temp_dir().join(format!("vtxorun-signer-uds-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("signer.sock");

    let keys = SignerKeyMaterial::generate();
    let local_signer = Arc::new(InProcessPolicySigner::new(
        keys.policy_sk(),
        keys.recovery_sk(),
    ));

    let server = UdsSignerServer::bind(&sock_path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv_signer = local_signer.clone();
    let handle = tokio::spawn(async move {
        server
            .serve(srv_signer, async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let remote = RemotePolicySigner::connect_uds(&sock_path).await.unwrap();
    assert_eq!(remote.policy_pubkey(), Some(local_signer.policy_pubkey()));
    assert_eq!(
        remote.recovery_pubkey(),
        Some(local_signer.recovery_pubkey())
    );

    let session = build_test_session(keys.policy_pubkey(), keys.recovery_pubkey());

    // 1. Valid Arkoor spend produces identical signature as in-process signer
    let spend_req = SignArkoorSpendRequest {
        session: session.clone(),
        idempotency_key: "idem-uds-1".to_string(),
        destination: Destination("tark1-allowed-payee".to_string()),
        requested_sats: 2_000,
        available_spendable_sats: 8_000,
        exit_floor_policy: ExitFloorPolicy::default(),
        l1_fee_rate_sat_vb: 2,
        current_time: 1_700_000_100,
        allow_dust_change: false,
    };
    let remote_sig = remote.sign_arkoor_spend(&spend_req).await.unwrap();
    let local_sig = local_signer.sign_arkoor_spend(&spend_req).await.unwrap();
    assert_eq!(remote_sig, local_sig);

    // 2. Unlisted destination preserves exact PolicyError::DestinationNotAllowlisted
    let mut bad_dest = spend_req.clone();
    bad_dest.destination = Destination("tark1-evil-payee".to_string());
    assert_eq!(
        remote.sign_arkoor_spend(&bad_dest).await.unwrap_err(),
        PolicyError::DestinationNotAllowlisted("tark1-evil-payee".to_string())
    );

    // 3. Cap exceeded preserves exact structured PolicyError::CapExceeded
    let mut over_cap = spend_req.clone();
    over_cap.requested_sats = 12_000;
    over_cap.available_spendable_sats = 20_000;
    assert_eq!(
        remote.sign_arkoor_spend(&over_cap).await.unwrap_err(),
        PolicyError::CapExceeded {
            spent_sats: 0,
            requested_sats: 12_000,
            cap_sats: 10_000,
        }
    );

    // 4. Lightning payment approval & fee-cap rejection parity
    let ln_req = SignLightningPaymentRequest {
        session: session.clone(),
        idempotency_key: "idem-ln-1".to_string(),
        target: LightningPayTarget::Bolt11 {
            payment_hash_hex: "11".repeat(32),
            payee_pubkey_hex: "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
        },
        invoice_amount_sats: 100,
        estimated_fee_sats: 20,
        max_fee_sats: 500,
        available_spendable_sats: 8_000,
        macaroon: Some("AgELbWFj".to_string()),
        current_time: 1_700_000_100,
    };
    let remote_ln = remote.sign_lightning_payment(&ln_req).await.unwrap();
    let local_ln = local_signer.sign_lightning_payment(&ln_req).await.unwrap();
    assert_eq!(remote_ln, local_ln);

    let mut bad_fee = ln_req.clone();
    bad_fee.max_fee_sats = 10;
    assert_eq!(
        remote.sign_lightning_payment(&bad_fee).await.unwrap_err(),
        PolicyError::FeeExceedsLimit {
            fee_sats: 20,
            max_fee_sats: 10,
        }
    );

    // 5. Recovery signing + invalid sweep destination guard
    let mut closing = session.clone();
    closing.status = SessionStatus::Closing;
    let rec_req = SignSessionRecoveryRequest {
        session: closing.clone(),
        sweep_destination: Destination(closing.treasury_address.clone()),
        mode: RecoveryMode::CooperativeOffboard,
        fee_rate_sat_vb: Some(2),
        total_balance_sats: 5_000,
        idempotency_key: "idem-rec-1".to_string(),
        current_block_height: 300_000,
        current_time: 1_700_000_100,
    };
    let remote_rec = remote.sign_session_recovery(&rec_req).await.unwrap();
    let local_rec = local_signer.sign_session_recovery(&rec_req).await.unwrap();
    assert_eq!(remote_rec, local_rec);

    let mut bad_rec = rec_req.clone();
    bad_rec.sweep_destination = Destination("tb1p-attacker".to_string());
    assert!(matches!(
        remote.sign_session_recovery(&bad_rec).await.unwrap_err(),
        PolicyError::InvalidSweepDestination { .. }
    ));

    let _ = tx.send(());
    handle.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mtls_remote_signer_authenticates_valid_client_and_rejects_untrusted() {
    let dir = std::env::temp_dir().join(format!("vtxorun-signer-mtls-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    generate_mtls_pki(&dir);

    let keys = SignerKeyMaterial::generate();
    let local_signer = Arc::new(InProcessPolicySigner::new(
        keys.policy_sk(),
        keys.recovery_sk(),
    ));

    let mtls_cfg = MtlsServerConfig::from_pem_files(
        "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
        dir.join("server.crt"),
        dir.join("server.key"),
        dir.join("ca.crt"),
    )
    .unwrap();
    let server = MtlsSignerServer::bind(mtls_cfg).await.unwrap();
    let bound_addr = server.local_addr();
    let endpoint_url = format!("https://{bound_addr}");

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let srv_signer = local_signer.clone();
    let handle = tokio::spawn(async move {
        server
            .serve(srv_signer, async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    // 1. Valid mTLS client succeeds
    let valid_cfg = MtlsClientConfig::from_pem_files(
        endpoint_url.clone(),
        dir.join("ca.crt"),
        dir.join("client.crt"),
        dir.join("client.key"),
        Some("localhost".to_string()),
    )
    .unwrap();
    let remote = RemotePolicySigner::connect_mtls(valid_cfg).await.unwrap();
    assert_eq!(remote.policy_pubkey(), Some(keys.policy_pubkey()));
    assert_eq!(remote.recovery_pubkey(), Some(keys.recovery_pubkey()));

    let session = build_test_session(keys.policy_pubkey(), keys.recovery_pubkey());
    let spend_req = SignArkoorSpendRequest {
        session,
        idempotency_key: "idem-mtls-1".to_string(),
        destination: Destination("tark1-allowed-payee".to_string()),
        requested_sats: 1_500,
        available_spendable_sats: 5_000,
        exit_floor_policy: ExitFloorPolicy::default(),
        l1_fee_rate_sat_vb: 2,
        current_time: 1_700_000_200,
        allow_dust_change: false,
    };
    let sig = remote.sign_arkoor_spend(&spend_req).await.unwrap();
    let expected = local_signer.sign_arkoor_spend(&spend_req).await.unwrap();
    assert_eq!(sig, expected);

    // 2. Rogue client (cert signed by untrusted CA) is rejected at TLS handshake
    let rogue_cfg = MtlsClientConfig::from_pem_files(
        endpoint_url.clone(),
        dir.join("ca.crt"),
        dir.join("rogue-client.crt"),
        dir.join("rogue-client.key"),
        Some("localhost".to_string()),
    )
    .unwrap();
    let rogue_res = RemotePolicySigner::connect_mtls(rogue_cfg).await;
    assert!(
        rogue_res.is_err(),
        "untrusted client certificate must be rejected by strict mTLS"
    );

    // 3. Client presenting NO client certificate at all is also rejected
    let no_client_cert_tls = tonic::transport::ClientTlsConfig::new()
        .ca_certificate(tonic::transport::Certificate::from_pem(
            std::fs::read(dir.join("ca.crt")).unwrap(),
        ))
        .domain_name("localhost");
    let no_cert_res = async {
        let ch = tonic::transport::Endpoint::try_from(endpoint_url.clone())
            .unwrap()
            .tls_config(no_client_cert_tls)
            .unwrap()
            .connect()
            .await?;
        let mut client =
            vtxorun_signer::proto::policy_signer_service_client::PolicySignerServiceClient::new(ch);
        client
            .get_public_keys(vtxorun_signer::proto::GetPublicKeysRequest {})
            .await
            .map_err(|e| Box::<dyn std::error::Error>::from(e.to_string()))?;
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;
    assert!(
        no_cert_res.is_err(),
        "TLS client without client cert must be rejected by strict mTLS"
    );

    let _ = tx.send(());
    handle.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_init_and_pubkeys_encrypted_keystore_without_leaking_secrets() {
    let dir = std::env::temp_dir().join(format!("vtxorun-signer-cli-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let ks_path = dir.join("signer.enc.json");
    let kek_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    let bin = env!("CARGO_BIN_EXE_vtxorun-signer");

    let init_out = Command::new(bin)
        .args(["init", "--keystore", ks_path.to_str().unwrap()])
        .env("VTXORUN_KEY_ENCRYPTION_KEY_HEX", kek_hex)
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let pk = init_json["policy_pubkey_hex"].as_str().unwrap();
    let rpk = init_json["recovery_pubkey_hex"].as_str().unwrap();
    assert_eq!(pk.len(), 66);
    assert_eq!(rpk.len(), 66);
    assert!(init_json.get("policy_sk_hex").is_none());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ks_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Refuses overwrite without --force
    let dup_out = Command::new(bin)
        .args(["init", "--keystore", ks_path.to_str().unwrap()])
        .env("VTXORUN_KEY_ENCRYPTION_KEY_HEX", kek_hex)
        .output()
        .unwrap();
    assert!(!dup_out.status.success());

    // pubkeys with right KEK matches init output
    let pub_out = Command::new(bin)
        .args(["pubkeys", "--keystore", ks_path.to_str().unwrap()])
        .env("VTXORUN_KEY_ENCRYPTION_KEY_HEX", kek_hex)
        .output()
        .unwrap();
    assert!(pub_out.status.success());
    let pub_json: serde_json::Value = serde_json::from_slice(&pub_out.stdout).unwrap();
    assert_eq!(pub_json["policy_pubkey_hex"].as_str().unwrap(), pk);
    assert_eq!(pub_json["recovery_pubkey_hex"].as_str().unwrap(), rpk);

    // pubkeys with wrong KEK fails
    let bad_out = Command::new(bin)
        .args(["pubkeys", "--keystore", ks_path.to_str().unwrap()])
        .env("VTXORUN_KEY_ENCRYPTION_KEY_HEX", "00".repeat(32))
        .output()
        .unwrap();
    assert!(!bad_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}
