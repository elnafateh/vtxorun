#![cfg(unix)]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash};
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use vtxorun_core::{
    Destination, InProcessPolicySigner, LightningPaymentStatus, MockWalletProvider, PolicyError,
    PolicyLock, PolicySigner, RecoveryMode, RecoveryStatus, SessionId, SessionStatus,
    SignerKeyMaterial, VtxorunError,
};
use vtxorun_server::{
    AuthorizeSpendCommand, CreateSessionCommand, PayLightningCommand, RecoverSessionCommand,
    SessionManager,
};
use vtxorun_signer::{RemotePolicySigner, UdsSignerServer};
use vtxorun_store::{SessionStore, SqliteStore};

fn build_signet_invoice(payee_sk: &SecretKey, amount_msat: u64, preimage: [u8; 32]) -> String {
    let secp = Secp256k1::new();
    let payment_hash = sha256::Hash::hash(&preimage);
    let signed = InvoiceBuilder::new(Currency::Signet)
        .description("remote-signer-l402-test".to_string())
        .payment_hash(payment_hash)
        .payment_secret(PaymentSecret([0x42; 32]))
        .amount_milli_satoshis(amount_msat)
        .min_final_cltv_expiry_delta(144)
        .current_timestamp()
        .expiry_time(Duration::from_secs(3600))
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, payee_sk))
        .unwrap();
    signed.to_string()
}

#[tokio::test]
async fn session_manager_full_lifecycle_with_isolated_remote_signer() {
    let dir = std::env::temp_dir().join(format!(
        "vtxorun-remote-signer-e2e-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("signer.sock");

    // 1. Start isolated signer server holding freshly generated keys
    let signer_keys = SignerKeyMaterial::generate();
    let policy_pk = signer_keys.policy_pubkey();
    let recovery_pk = signer_keys.recovery_pubkey();
    let isolated_signer = Arc::new(InProcessPolicySigner::new(
        signer_keys.policy_sk(),
        signer_keys.recovery_sk(),
    ));
    let uds_server = UdsSignerServer::bind(&sock_path).unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_handle = tokio::spawn(async move {
        uds_server
            .serve(isolated_signer, async move {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    // 2. Connect SessionManager strictly via RemotePolicySigner (no private keys in SessionManager!)
    let remote_signer = Arc::new(RemotePolicySigner::connect_uds(&sock_path).await.unwrap());
    assert_eq!(remote_signer.policy_pubkey(), Some(policy_pk));
    assert_eq!(remote_signer.recovery_pubkey(), Some(recovery_pk));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let provider = Arc::new(MockWalletProvider::new(850_000, now, 2));
    let manager = SessionManager::new(store, remote_signer, provider.clone());

    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x31; 32]).unwrap();
    let agent_rec_sk = SecretKey::from_slice(&[0x32; 32]).unwrap();
    let payee_ln_sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_rec_pk = PublicKey::from_secret_key(&secp, &agent_rec_sk);
    let payee_ln_pk = PublicKey::from_secret_key(&secp, &payee_ln_sk);

    let session_id = SessionId("remote-e2e-session".to_string());

    // 3. Create session bound to remote signer's pubkeys
    let created = manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: PolicyLock {
                    agent_pubkey: agent_pk,
                    policy_pubkey: policy_pk,
                    recovery_pubkey: recovery_pk,
                    csv_delay_blocks: 144,
                },
                treasury_destination: Destination(String::new()),
                cap_sats: 10_000,
                allowlisted_destinations: vec![
                    Destination("tark1-allowed-payee".to_string()),
                    Destination(format!("ln:node:{payee_ln_pk}")),
                ],
                expires_at: now + 3600,
            },
            Some(session_id.clone()),
            Some("create-remote-1".to_string()),
            Some(agent_rec_pk),
            Some(recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    assert_eq!(created.status, SessionStatus::PendingFunding);

    // 4. Fund & sync -> ACTIVE
    provider.fund_spendable(&session_id, 10_000, 900_000);
    let synced = manager.sync_session(&session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.balance.effective_spendable_sats, 10_000);

    // 5. Arkoor spend authorized by isolated remote signer
    let spend_dest = Destination("tark1-allowed-payee".to_string());
    let spend_auth = manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session_id.clone(),
            idempotency_key: "remote-spend-1".to_string(),
            destination: spend_dest,
            amount_sats: 2_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(spend_auth.requested_sats, 2_000);
    assert_eq!(
        spend_auth.policy_cosign.policy_pubkey_hex,
        policy_pk.to_string()
    );

    // 6. Unlisted destination rejected by isolated remote signer with structured PolicyError
    let err = manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session_id.clone(),
            idempotency_key: "remote-spend-evil".to_string(),
            destination: Destination("tark1-evil".to_string()),
            amount_sats: 1_000,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        VtxorunError::Policy(PolicyError::DestinationNotAllowlisted(_))
    ));

    // 7. Lightning / L402 payment authorized by isolated remote signer
    let preimage = [0x99u8; 32];
    let invoice = build_signet_invoice(&payee_ln_sk, 500_000, preimage);
    let mac = "AgELcmVtb3RlLWw0MDI=";
    let www_auth = format!("L402 macaroon=\"{mac}\", invoice=\"{invoice}\"");
    let ln_auth = manager
        .pay_lightning(PayLightningCommand {
            session_id: session_id.clone(),
            idempotency_key: "remote-ln-1".to_string(),
            www_authenticate: Some(www_auth),
            invoice: None,
            macaroon: None,
            offer: None,
            lightning_address: None,
            amount_sats: None,
            comment: None,
            max_fee_sats: 200,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(ln_auth.status, LightningPaymentStatus::Paid);
    assert!(ln_auth.authorization_header.is_some());
    assert_eq!(
        ln_auth.policy_cosign.policy_pubkey_hex,
        policy_pk.to_string()
    );

    // 8. Close & Recover session using isolated remote signer's recovery_sk
    manager.close_session(&session_id).await.unwrap();
    let rec = manager
        .recover_session(RecoverSessionCommand {
            session_id: session_id.clone(),
            idempotency_key: "remote-rec-1".to_string(),
            mode: RecoveryMode::CooperativeOffboard,
            fee_rate_sat_vb: Some(2),
        })
        .await
        .unwrap();
    assert_eq!(rec.status, RecoveryStatus::Settled);
    assert!(!rec.recovery_signature_hex.is_empty());

    let _ = shutdown_tx.send(());
    srv_handle.await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}
