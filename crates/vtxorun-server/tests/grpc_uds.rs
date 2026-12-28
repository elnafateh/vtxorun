#![cfg(all(feature = "grpc-uds", unix))]

use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hashes::{sha256, Hash};
use lightning::offers::offer::OfferBuilder;
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use tokio::sync::oneshot;
use tonic::transport::Endpoint;
use tonic::Code;
use vtxorun_core::{
    compute_bolt12_offer_pay_intent_digest, compute_lightning_address_pay_intent_digest,
    compute_lightning_pay_intent_digest, compute_recovery_intent_digest,
    compute_spend_intent_digest, parse_and_verify_bolt12_offer, Destination, InProcessPolicySigner,
    MockWalletProvider, RecoveryMode, SessionId, SessionWalletProvider,
};
use vtxorun_server::grpc_uds::{proto, ControlPlaneClient, UdsServer};
use vtxorun_server::{Clock, SessionManager};
use vtxorun_store::{SessionStore, SqliteStore};

struct TestClock {
    now: AtomicI64,
}

impl TestClock {
    fn new(now: i64) -> Self {
        Self {
            now: AtomicI64::new(now),
        }
    }

    fn advance(&self, seconds: i64) {
        self.now.fetch_add(seconds, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_unix_secs(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

struct Harness {
    manager: Arc<SessionManager>,
    provider: Arc<MockWalletProvider>,
    clock: Arc<TestClock>,
    secp: Secp256k1<secp256k1::All>,
    agent_sk: SecretKey,
    agent_recovery_sk: SecretKey,
    recovery_sk: SecretKey,
    agent_pk: PublicKey,
    agent_recovery_pk: PublicKey,
    policy_pk: PublicKey,
    recovery_pk: PublicKey,
    treasury: Destination,
    payee: Destination,
}

impl Harness {
    fn sign_digest(&self, secret_key: &SecretKey, digest: [u8; 32]) -> String {
        let keypair = Keypair::from_secret_key(&self.secp, secret_key);
        let signature = self
            .secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        hex_bytes(signature.as_ref())
    }

    fn sign_spend(
        &self,
        session_id: &str,
        destination: &str,
        amount_sats: u64,
        idempotency_key: &str,
        allow_dust_change: bool,
    ) -> String {
        let digest = compute_spend_intent_digest(
            &SessionId(session_id.to_string()),
            &Destination(destination.to_string()),
            amount_sats,
            idempotency_key,
            allow_dust_change,
        );
        self.sign_digest(&self.agent_sk, digest)
    }

    fn sign_recovery(
        &self,
        session_id: &str,
        destination: &Destination,
        mode: RecoveryMode,
        fee_rate_sat_vb: Option<u64>,
        idempotency_key: &str,
    ) -> String {
        let digest = compute_recovery_intent_digest(
            &SessionId(session_id.to_string()),
            destination,
            mode,
            fee_rate_sat_vb,
            idempotency_key,
        );
        self.sign_digest(&self.agent_recovery_sk, digest)
    }

    fn advance(&self, blocks: u32, seconds: i64) {
        self.provider.advance_blocks(blocks, seconds);
        self.clock.advance(seconds);
    }
}

async fn setup_harness() -> Harness {
    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let policy_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();
    let agent_recovery_sk = SecretKey::from_slice(&[0x04; 32]).unwrap();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_recovery_pk = PublicKey::from_secret_key(&secp, &agent_recovery_sk);
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let policy_pk = signer.policy_pubkey();
    let recovery_pk = signer.recovery_pubkey();
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let provider = Arc::new(MockWalletProvider::new(850_000, 1_700_000_000, 2));
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let manager = Arc::new(
        SessionManager::new(store, signer, provider.clone()).with_clock(clock.clone()),
    );
    Harness {
        manager,
        provider,
        clock,
        secp,
        agent_sk,
        agent_recovery_sk,
        recovery_sk,
        agent_pk,
        agent_recovery_pk,
        policy_pk,
        recovery_pk,
        treasury: Destination("bcrt1qtreasury000000000000000000000000".to_string()),
        payee: Destination("tark1allowlistedpayee0000000000000000".to_string()),
    }
}

fn temp_socket_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "vtxorun-grpc-{label}-{}-{nonce}.sock",
        std::process::id()
    ))
}

async fn start_server(
    manager: Arc<SessionManager>,
    label: &str,
) -> (
    PathBuf,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), Box<dyn std::error::Error + Send + Sync>>>,
) {
    let path = temp_socket_path(label);
    let server = UdsServer::bind(&path).unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        server
            .serve(manager, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });
    (path, shutdown_tx, task)
}

async fn connect(path: &PathBuf) -> ControlPlaneClient<tonic::transport::Channel> {
    let endpoint = Endpoint::try_from(format!("unix://{}", path.display())).unwrap();
    let channel = endpoint.connect().await.unwrap();
    ControlPlaneClient::new(channel)
}

fn create_request(h: &Harness, expires_at: i64, idempotency_key: &str) -> proto::CreateSessionRequest {
    proto::CreateSessionRequest {
        agent_pubkey_hex: h.agent_pk.to_string(),
        policy_pubkey_hex: h.policy_pk.to_string(),
        recovery_pubkey_hex: h.recovery_pk.to_string(),
        treasury_destination: String::new(),
        csv_delay_blocks: 144,
        cap_sats: 10_000,
        allowlisted_destinations: vec![h.payee.0.clone()],
        expires_at,
        session_id: String::new(),
        idempotency_key: idempotency_key.to_string(),
        agent_recovery_pubkey_hex: h.agent_recovery_pk.to_string(),
        server_recovery_pubkey_hex: h.recovery_pk.to_string(),
        recovery_csv_blocks: Some(144),
    }
}

async fn create_and_fund(
    h: &Harness,
    client: &mut ControlPlaneClient<tonic::transport::Channel>,
    expires_at: i64,
) -> proto::SessionMessage {
    let session = client
        .create_session(create_request(h, expires_at, ""))
        .await
        .unwrap()
        .into_inner();
    h.provider
        .fund_spendable(&SessionId(session.session_id.clone()), 10_000, 900_000);
    let synced = client
        .sync_session(proto::SyncSessionRequest {
            session_id: session.session_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(synced.session.as_ref().unwrap().status, "ACTIVE");
    synced.session.unwrap()
}

#[tokio::test]
async fn grpc_session_binding_roundtrip_and_validation() {
    let h = setup_harness().await;
    let (path, shutdown, task) = start_server(h.manager.clone(), "binding").await;
    let mut client = connect(&path).await;

    let mut invalid = create_request(&h, 1_700_010_000, "");
    invalid.agent_pubkey_hex = hex_bytes(&h.agent_pk.serialize_uncompressed());
    assert_eq!(
        client.create_session(invalid).await.unwrap_err().code(),
        Code::InvalidArgument
    );

    let mut legacy_destination = create_request(&h, 1_700_010_000, "");
    legacy_destination.treasury_destination = h.treasury.0.clone();
    assert_eq!(
        client
            .create_session(legacy_destination)
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let mut duplicate_recovery = create_request(&h, 1_700_010_000, "");
    duplicate_recovery.agent_recovery_pubkey_hex = h.recovery_pk.to_string();
    assert_eq!(
        client
            .create_session(duplicate_recovery)
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let created = client
        .create_session(create_request(&h, 1_700_010_000, "grpc-create-1"))
        .await
        .unwrap()
        .into_inner();
    let expected_treasury = vtxorun_core::derive_treasury(
        h.agent_recovery_pk,
        h.recovery_pk,
        144,
        bitcoin::Network::Signet,
    )
    .unwrap();
    assert_eq!(created.treasury_address, expected_treasury.treasury_address);

    let details = client
        .get_session(proto::GetSessionRequest {
            session_id: created.session_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(details.recovery_status, "NONE");
    assert!(details.sweep_txid.is_none());
    assert!(!details.exit_maturing);

    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(!path.exists());
}

#[tokio::test]
async fn grpc_spend_cosign_replay_conflict_and_signature_checks() {
    let h = setup_harness().await;
    let (path, shutdown, task) = start_server(h.manager.clone(), "spend").await;
    let mut client = connect(&path).await;
    let session = create_and_fund(&h, &mut client, 1_700_010_000).await;
    let session_id = session.session_id;

    let signature = h.sign_spend(&session_id, &h.payee.0, 2_000, "grpc-spend-1", false);
    let spend_req = proto::SpendRequest {
        session_id: session_id.clone(),
        idempotency_key: "grpc-spend-1".to_string(),
        destination: h.payee.0.clone(),
        amount_sats: 2_000,
        agent_signature_hex: signature,
        allow_dust_change: false,
    };
    let auth = client.spend(spend_req.clone()).await.unwrap().into_inner();
    assert!(!auth.replayed);
    assert_eq!(auth.requested_sats, 2_000);
    assert_eq!(auth.change_sats, 8_000);
    assert_eq!(auth.input_count, 1);

    let replay = client.spend(spend_req).await.unwrap().into_inner();
    assert!(replay.replayed);
    assert_eq!(replay.decision_id, auth.decision_id);
    assert_eq!(replay.arkoor_txid, auth.arkoor_txid);

    // Toggling allow_dust_change with same idempotency_key conflicts.
    let allow_sig = h.sign_spend(&session_id, &h.payee.0, 2_000, "grpc-spend-1", true);
    let allow_conflict = client
        .spend(proto::SpendRequest {
            session_id: session_id.clone(),
            idempotency_key: "grpc-spend-1".to_string(),
            destination: h.payee.0.clone(),
            amount_sats: 2_000,
            agent_signature_hex: allow_sig,
            allow_dust_change: true,
        })
        .await
        .unwrap_err();
    assert_eq!(allow_conflict.code(), Code::Aborted);

    // Cross-role recovery signature rejected.
    let digest = compute_spend_intent_digest(
        &SessionId(session_id.clone()),
        &h.payee,
        1_000,
        "grpc-spend-cross-role",
        false,
    );
    let recovery_sig = h.sign_digest(&h.recovery_sk, digest);
    let cross_role = client
        .spend(proto::SpendRequest {
            session_id: session_id.clone(),
            idempotency_key: "grpc-spend-cross-role".to_string(),
            destination: h.payee.0.clone(),
            amount_sats: 1_000,
            agent_signature_hex: recovery_sig,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert_eq!(cross_role.code(), Code::InvalidArgument);

    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn grpc_session_recovery_maturing_exit_retry_conflict_replay_and_unload() {
    let h = setup_harness().await;
    let (path, shutdown, task) = start_server(h.manager.clone(), "recover").await;
    let mut client = connect(&path).await;

    let session = create_and_fund(&h, &mut client, 1_700_001_000).await;
    let session_id = session.session_id.clone();
    let sid = SessionId(session_id.clone());
    let treasury = Destination(session.treasury_address.clone());

    // Simulate ASP unavailable for cooperative offboard and 4-block unilateral exit delay.
    h.provider.set_offboard_unavailable(&sid, true);
    h.provider.set_unilateral_exit_delay_blocks(&sid, 4);

    // Early recovery before expiry rejected.
    let early_sig = h.sign_recovery(&session_id, &treasury, RecoveryMode::Auto, Some(2), "early");
    let early = client
        .recover(proto::RecoverRequest {
            session_id: session_id.clone(),
            mode: "AUTO".to_string(),
            fee_rate_sat_vb: Some(2),
            idempotency_key: "early".to_string(),
            agent_recovery_signature_hex: early_sig,
        })
        .await
        .unwrap_err();
    assert_eq!(early.code(), Code::InvalidArgument);

    h.advance(1, 2_000);

    // Agent key cannot authorize recovery.
    let rec_digest = compute_recovery_intent_digest(
        &sid,
        &treasury,
        RecoveryMode::Auto,
        Some(2),
        "grpc-agent-rec",
    );
    let agent_sig = h.sign_digest(&h.agent_sk, rec_digest);
    assert_eq!(
        client
            .recover(proto::RecoverRequest {
                session_id: session_id.clone(),
                mode: "AUTO".to_string(),
                fee_rate_sat_vb: Some(2),
                idempotency_key: "grpc-agent-rec".to_string(),
                agent_recovery_signature_hex: agent_sig,
            })
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );

    let orig_sig =
        h.sign_recovery(&session_id, &treasury, RecoveryMode::Auto, Some(2), "grpc-rec-1");
    let orig_req = proto::RecoverRequest {
        session_id: session_id.clone(),
        mode: "AUTO".to_string(),
        fee_rate_sat_vb: Some(2),
        idempotency_key: "grpc-rec-1".to_string(),
        agent_recovery_signature_hex: orig_sig,
    };
    let maturing = client.recover(orig_req.clone()).await.unwrap().into_inner();
    assert_eq!(maturing.status, "EXITING");
    assert!(maturing.exit_maturing);
    assert_eq!(maturing.mode_used, "UNILATERAL_EXIT");

    // Different idempotency key while exiting -> Aborted.
    let other_sig =
        h.sign_recovery(&session_id, &treasury, RecoveryMode::Auto, Some(2), "grpc-rec-2");
    assert_eq!(
        client
            .recover(proto::RecoverRequest {
                session_id: session_id.clone(),
                mode: "AUTO".to_string(),
                fee_rate_sat_vb: Some(2),
                idempotency_key: "grpc-rec-2".to_string(),
                agent_recovery_signature_hex: other_sig,
            })
            .await
            .unwrap_err()
            .code(),
        Code::Aborted
    );

    // Advance 4 blocks so exit matures and settles.
    h.advance(4, 2_400);
    let settled = client.recover(orig_req.clone()).await.unwrap().into_inner();
    assert!(!settled.replayed);
    assert_eq!(settled.status, "SETTLED");
    assert!(!settled.exit_maturing);
    assert_eq!(settled.swept_amount_sats, 10_000);
    assert_eq!(settled.remaining_balance_sats, 0);
    assert!(!h.provider.is_wallet_open(&sid));

    let replay = client.recover(orig_req).await.unwrap().into_inner();
    assert!(replay.replayed);
    assert_eq!(replay.sweep_txid, settled.sweep_txid);
    assert_eq!(h.provider.swept_txids(&sid).len(), 1);

    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[test]
fn uds_socket_permissions_stale_cleanup_and_active_socket_guard() {
    use std::os::unix::fs::PermissionsExt;

    let path = temp_socket_path("permissions");
    let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(stale);
    assert!(path.exists());

    let server = UdsServer::bind(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    drop(server);
    assert!(!path.exists());

    let active_path = temp_socket_path("active");
    let active = std::os::unix::net::UnixListener::bind(&active_path).unwrap();
    let err = UdsServer::bind(&active_path).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    assert!(active_path.exists());
    drop(active);
    let _ = std::fs::remove_file(&active_path);
}

#[tokio::test]
async fn grpc_pay_lightning_l402_validation_replay_and_fee_cap() {
    let h = setup_harness().await;
    let (path, shutdown, task) = start_server(h.manager.clone(), "pay-ln").await;
    let mut client = connect(&path).await;

    // Build a real Signet BOLT11 invoice for 120 sats.
    let payee_sk = SecretKey::from_slice(&[0x61; 32]).unwrap();
    let payee_pk = PublicKey::from_secret_key(&h.secp, &payee_sk);
    let payment_hash = sha256::Hash::hash(&[0x77; 32]);
    let payment_hash_hex = hex_bytes(payment_hash.as_ref());
    let invoice = InvoiceBuilder::new(Currency::Signet)
        .description("grpc L402 test".to_string())
        .payment_hash(payment_hash)
        .payment_secret(PaymentSecret([0x33u8; 32]))
        .min_final_cltv_expiry_delta(144)
        .duration_since_epoch(Duration::from_secs(1_700_000_000))
        .expiry_time(Duration::from_secs(600))
        .amount_milli_satoshis(120_000)
        .build_signed(|hash| h.secp.sign_ecdsa_recoverable(hash, &payee_sk))
        .unwrap()
        .to_string();

    let mut req = create_request(&h, 1_700_010_000, "grpc-ln-sess");
    req.allowlisted_destinations = vec![format!("ln:node:{payee_pk}")];
    let created = client.create_session(req).await.unwrap().into_inner();
    let sid = SessionId(created.session_id.clone());
    h.provider.fund_spendable(&sid, 10_000, 900_000);
    h.provider.set_lightning_fee_sats(&sid, 3);
    client
        .sync_session(proto::SyncSessionRequest {
            session_id: created.session_id.clone(),
        })
        .await
        .unwrap();

    let macaroon = "Z3JwYy1sNDAy";
    let www_auth = format!(r#"L402 macaroon="{macaroon}", invoice="{invoice}""#);
    let digest = compute_lightning_pay_intent_digest(
        &sid,
        &payment_hash_hex,
        120,
        25,
        Some(macaroon),
        "grpc-ln-1",
    );
    let agent_sig = h.sign_digest(&h.agent_sk, digest);

    // 1. Omitted max_fee_sats -> InvalidArgument (explicit max_fee_sats required).
    let missing_fee = client
        .pay_lightning(proto::PayLightningRequest {
            session_id: created.session_id.clone(),
            idempotency_key: "grpc-ln-1".to_string(),
            www_authenticate: Some(www_auth.clone()),
            invoice: None,
            macaroon: None,
            amount_sats: None,
            max_fee_sats: None,
            wait: Some(true),
            retry_for_secs: None,
            agent_signature_hex: agent_sig.clone(),
            offer: None,
            lightning_address: None,
            comment: None,
        })
        .await
        .unwrap_err();
    assert_eq!(missing_fee.code(), Code::InvalidArgument);

    // 2. Cross-role recovery signature -> InvalidArgument.
    let bad_role_sig = h.sign_digest(&h.agent_recovery_sk, digest);
    let cross_role = client
        .pay_lightning(proto::PayLightningRequest {
            session_id: created.session_id.clone(),
            idempotency_key: "grpc-ln-1".to_string(),
            www_authenticate: Some(www_auth.clone()),
            invoice: None,
            macaroon: None,
            amount_sats: None,
            max_fee_sats: Some(25),
            wait: Some(true),
            retry_for_secs: None,
            agent_signature_hex: bad_role_sig,
            offer: None,
            lightning_address: None,
            comment: None,
        })
        .await
        .unwrap_err();
    assert_eq!(cross_role.code(), Code::InvalidArgument);

    // 3. Valid agent-signed PayLightning -> PAID with L402 Authorization header.
    let pay_req = proto::PayLightningRequest {
        session_id: created.session_id.clone(),
        idempotency_key: "grpc-ln-1".to_string(),
        www_authenticate: Some(www_auth),
        invoice: None,
        macaroon: None,
        amount_sats: None,
        max_fee_sats: Some(25),
        wait: Some(true),
        retry_for_secs: None,
        agent_signature_hex: agent_sig,
        offer: None,
        lightning_address: None,
        comment: None,
    };
    let paid = client
        .pay_lightning(pay_req.clone())
        .await
        .unwrap()
        .into_inner();
    assert!(!paid.replayed);
    assert_eq!(paid.status, "PAID");
    assert_eq!(paid.invoice_amount_sats, 120);
    assert_eq!(paid.fee_sats, 3);
    assert_eq!(paid.total_spent_sats, 123);
    let preimage = paid.preimage_hex.as_deref().expect("preimage must exist");
    assert_eq!(
        paid.authorization_header.as_deref(),
        Some(format!("L402 {macaroon}:{preimage}").as_str())
    );

    // 4. Same-key replay returns cached preimage & header without double-paying.
    let replay = client.pay_lightning(pay_req).await.unwrap().into_inner();
    assert!(replay.replayed);
    assert_eq!(replay.decision_id, paid.decision_id);
    assert_eq!(replay.preimage_hex, paid.preimage_hex);
    assert_eq!(replay.authorization_header, paid.authorization_header);

    let details = client
        .get_session(proto::GetSessionRequest {
            session_id: created.session_id,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(details.session.as_ref().unwrap().spent_sats, 123);
    assert_eq!(details.session.as_ref().unwrap().reserved_sats, 0);

    // 5. gRPC PayLightning with BOLT12 Offer and Lightning Address on an `ln:any` session.
    let mut req2 = create_request(&h, 1_700_010_000, "grpc-ln-any");
    req2.allowlisted_destinations = vec!["ln:any".to_string()];
    let s2 = client.create_session(req2).await.unwrap().into_inner();
    let sid2 = SessionId(s2.session_id.clone());
    h.provider.fund_spendable(&sid2, 10_000, 900_000);
    h.provider.set_lightning_fee_sats(&sid2, 4);
    client
        .sync_session(proto::SyncSessionRequest {
            session_id: s2.session_id.clone(),
        })
        .await
        .unwrap();

    let offer_raw = OfferBuilder::new(payee_pk)
        .chain(bitcoin::Network::Signet)
        .amount_msats(250_000)
        .build()
        .unwrap()
        .to_string();
    let parsed_offer =
        parse_and_verify_bolt12_offer(&offer_raw, bitcoin::Network::Signet, None, 1_700_000_000)
            .unwrap();
    let offer_sig = h.sign_digest(
        &h.agent_sk,
        compute_bolt12_offer_pay_intent_digest(
            &sid2,
            &parsed_offer.offer_id_hex,
            250,
            30,
            "grpc-offer-1",
        ),
    );
    let offer_resp = client
        .pay_lightning(proto::PayLightningRequest {
            session_id: s2.session_id.clone(),
            idempotency_key: "grpc-offer-1".to_string(),
            www_authenticate: None,
            invoice: None,
            macaroon: None,
            offer: Some(offer_raw),
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: Some(30),
            wait: Some(true),
            retry_for_secs: None,
            agent_signature_hex: offer_sig,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(offer_resp.status, "PAID");
    assert_eq!(
        offer_resp.offer_id_hex.as_deref(),
        Some(parsed_offer.offer_id_hex.as_str())
    );
    assert_eq!(offer_resp.total_spent_sats, 254);

    let addr_sig = h.sign_digest(
        &h.agent_sk,
        compute_lightning_address_pay_intent_digest(
            &sid2,
            "bob@example.org",
            150,
            20,
            Some("grpc"),
            "grpc-addr-1",
        ),
    );
    let addr_resp = client
        .pay_lightning(proto::PayLightningRequest {
            session_id: s2.session_id.clone(),
            idempotency_key: "grpc-addr-1".to_string(),
            www_authenticate: None,
            invoice: None,
            macaroon: None,
            offer: None,
            lightning_address: Some("bob@example.org".to_string()),
            comment: Some("grpc".to_string()),
            amount_sats: Some(150),
            max_fee_sats: Some(20),
            wait: Some(true),
            retry_for_secs: None,
            agent_signature_hex: addr_sig,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(addr_resp.status, "PAID");
    assert_eq!(
        addr_resp.lightning_address.as_deref(),
        Some("bob@example.org")
    );
    assert_eq!(addr_resp.total_spent_sats, 154);

    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}
