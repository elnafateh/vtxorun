#![cfg(all(feature = "grpc-uds", unix))]

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use tokio::sync::oneshot;
use tonic::transport::Endpoint;
use tonic::Code;
use vtxorun_core::{
    compute_recovery_intent_digest, compute_spend_intent_digest, ArkBackend, ArkoorReceipt,
    ArkoorSubmission, BackendError, ChainTip, Destination, DiscoveredVtxo, InProcessPolicySigner,
    MockArkBackend, PolicyLock, RecoverySweepReceipt, RecoverySweepSubmission, SessionId,
    VtxoStatus,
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
    store: Arc<SqliteStore>,
    signer: Arc<InProcessPolicySigner>,
    backend: Arc<MockArkBackend>,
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
    fn policy_lock(&self, csv_delay_blocks: u32) -> PolicyLock {
        PolicyLock {
            agent_pubkey: self.agent_pk,
            policy_pubkey: self.policy_pk,
            recovery_pubkey: self.recovery_pk,
            csv_delay_blocks,
        }
    }

    fn sign_digest(&self, secret_key: &SecretKey, digest: [u8; 32]) -> String {
        let keypair = Keypair::from_secret_key(&self.secp, secret_key);
        let signature =
            self.secp
                .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        hex_bytes(signature.as_ref())
    }

    fn sign_spend(
        &self,
        session_id: &str,
        destination: &str,
        amount_sats: u64,
        fee_sats: u64,
        idempotency_key: &str,
    ) -> String {
        let digest = compute_spend_intent_digest(
            &SessionId(session_id.to_string()),
            &Destination(destination.to_string()),
            amount_sats,
            fee_sats,
            idempotency_key,
            None,
            false,
        );
        self.sign_digest(&self.agent_sk, digest)
    }

    fn sign_recovery(
        &self,
        session_id: &str,
        vtxo_id: &str,
        destination: &Destination,
        fee_sats: u64,
        idempotency_key: &str,
    ) -> String {
        let digest = compute_recovery_intent_digest(
            &SessionId(session_id.to_string()),
            &vtxorun_core::VtxoId(vtxo_id.to_string()),
            destination,
            fee_sats,
            idempotency_key,
        );
        self.sign_digest(&self.agent_recovery_sk, digest)
    }

    fn advance(&self, blocks: u32, seconds: i64) {
        self.backend.advance_blocks(blocks, seconds);
        self.clock.advance(seconds);
    }
}

async fn setup_harness() -> Harness {
    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let agent_recovery_sk = SecretKey::from_slice(&[0x04; 32]).unwrap();
    let policy_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_recovery_pk = PublicKey::from_secret_key(&secp, &agent_recovery_sk);
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let policy_pk = signer.policy_pubkey();
    let recovery_pk = signer.recovery_pubkey();
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let backend = Arc::new(MockArkBackend::new(850_000, 1_700_000_000, 2));
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let manager = Arc::new(
        SessionManager::new(store.clone(), signer.clone(), backend.clone())
            .with_clock(clock.clone()),
    );
    Harness {
        manager,
        store,
        signer,
        backend,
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
) -> (proto::SessionMessage, String) {
    let session = client
        .create_session(create_request(h, expires_at, ""))
        .await
        .unwrap()
        .into_inner();
    let lock_hex = h.policy_lock(144).canonical_lock_hex();
    let discovered = h.backend.fund_session_vtxo(
        SessionId(session.session_id.clone()),
        10_000,
        lock_hex,
        900_000,
    );
    let details = h
        .manager
        .fund_and_activate_session(&SessionId(session.session_id.clone()), discovered)
        .await
        .unwrap();
    let vtxo_id = details.vtxos[0].vtxo_id.0.clone();
    (session, vtxo_id)
}

#[tokio::test]
async fn grpc_session_binding_roundtrip_and_validation() {
    let h = setup_harness().await;
    let (path, shutdown, task) = start_server(h.manager.clone(), "binding").await;
    let mut client = connect(&path).await;

    let mut invalid = create_request(&h, 1_700_010_000, "");
    invalid.agent_pubkey_hex = hex_bytes(&h.agent_pk.serialize_uncompressed());
    let err = client.create_session(invalid).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut missing = create_request(&h, 1_700_010_000, "");
    missing.agent_pubkey_hex = String::new();
    let err = client.create_session(missing).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let secp = Secp256k1::new();
    let other_recovery_sk = SecretKey::from_slice(&[0x0b; 32]).unwrap();
    let other_recovery_pk = PublicKey::from_secret_key(&secp, &other_recovery_sk);

    let mut bad_server_recovery = create_request(&h, 1_700_010_000, "");
    bad_server_recovery.server_recovery_pubkey_hex = other_recovery_pk.to_string();
    let err = client.create_session(bad_server_recovery).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut conflicting_csv = create_request(&h, 1_700_010_000, "");
    conflicting_csv.recovery_csv_blocks = Some(200);
    let err = client.create_session(conflicting_csv).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut zero_csv = create_request(&h, 1_700_010_000, "");
    zero_csv.csv_delay_blocks = 0;
    zero_csv.recovery_csv_blocks = Some(0);
    let err = client.create_session(zero_csv).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut zero_csv_with_recovery = create_request(&h, 1_700_010_000, "");
    zero_csv_with_recovery.csv_delay_blocks = 0;
    zero_csv_with_recovery.recovery_csv_blocks = Some(200);
    let err = client
        .create_session(zero_csv_with_recovery)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut legacy_destination = create_request(&h, 1_700_010_000, "");
    legacy_destination.treasury_destination = h.treasury.0.clone();
    let err = client.create_session(legacy_destination).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut missing_agent_recovery = create_request(&h, 1_700_010_000, "");
    missing_agent_recovery.agent_recovery_pubkey_hex = String::new();
    let err = client
        .create_session(missing_agent_recovery)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let mut duplicate_recovery = create_request(&h, 1_700_010_000, "");
    duplicate_recovery.agent_recovery_pubkey_hex = h.recovery_pk.to_string();
    let err = client.create_session(duplicate_recovery).await.unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    let created = client
        .create_session(create_request(&h, 1_700_010_000, "grpc-create-1"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(created.agent_pubkey_hex, h.agent_pk.to_string());
    assert_eq!(
        created.agent_recovery_pubkey_hex,
        h.agent_recovery_pk.to_string()
    );
    assert_eq!(
        created.server_recovery_pubkey_hex,
        h.recovery_pk.to_string()
    );
    assert_eq!(created.recovery_csv_blocks, 144);
    assert!(!created.treasury_address.is_empty());
    assert!(!created.treasury_internal_key_hex.is_empty());
    let expected_treasury = vtxorun_core::derive_treasury(
        h.agent_recovery_pk,
        h.recovery_pk,
        144,
        bitcoin::Network::Signet,
    )
    .unwrap();
    assert_eq!(created.treasury_address, expected_treasury.treasury_address);
    assert_eq!(
        created.treasury_internal_key_hex,
        expected_treasury.treasury_internal_key_hex
    );
    let details = client
        .get_session(proto::GetSessionRequest {
            session_id: created.session_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    let session = details.session.unwrap();
    assert_eq!(session.agent_pubkey_hex, h.agent_pk.to_string());
    assert_eq!(session.treasury_address, expected_treasury.treasury_address);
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
    let (session, _) = create_and_fund(&h, &mut client, 1_700_010_000).await;
    let session_id = session.session_id;

    let signature = h.sign_spend(&session_id, &h.payee.0, 2_000, 0, "grpc-spend-1");
    let spend_req = proto::SpendRequest {
        session_id: session_id.clone(),
        idempotency_key: "grpc-spend-1".to_string(),
        destination: h.payee.0.clone(),
        amount_sats: 2_000,
        fee_sats: 0,
        agent_signature_hex: signature.clone(),
        explicit_outputs: Vec::new(),
        allow_dust_change: false,
    };
    let auth = client.spend(spend_req.clone()).await.unwrap().into_inner();
    assert!(!auth.replayed);
    assert_eq!(auth.requested_sats, 2_000);
    assert_eq!(auth.change_sats, 8_000);
    let cosign = auth.policy_cosign.unwrap();
    assert_eq!(cosign.scheme, "schnorr-secp256k1");
    assert_eq!(cosign.policy_pubkey_hex, h.policy_pk.to_string());
    assert_eq!(cosign.agent_pubkey_hex, h.agent_pk.to_string());
    assert_eq!(cosign.policy_signature_hex, auth.policy_signature_hex);

    let replay = client.spend(spend_req).await.unwrap().into_inner();
    assert!(replay.replayed);
    assert_eq!(replay.decision_id, auth.decision_id);
    assert_eq!(replay.arkoor_txid, auth.arkoor_txid);

    // allow_dust_change is part of the canonical spend digest/idempotency hash.
    let allow_digest = compute_spend_intent_digest(
        &SessionId(session_id.clone()),
        &h.payee,
        2_000,
        0,
        "grpc-spend-1",
        None,
        true,
    );
    let allow_sig = h.sign_digest(&h.agent_sk, allow_digest);
    let allow_conflict = client
        .spend(proto::SpendRequest {
            session_id: session_id.clone(),
            idempotency_key: "grpc-spend-1".to_string(),
            destination: h.payee.0.clone(),
            amount_sats: 2_000,
            fee_sats: 0,
            agent_signature_hex: allow_sig,
            explicit_outputs: Vec::new(),
            allow_dust_change: true,
        })
        .await
        .unwrap_err();
    assert_eq!(allow_conflict.code(), Code::Aborted);

    let wrong_sk = SecretKey::from_slice(&[0x09; 32]).unwrap();
    let digest = compute_spend_intent_digest(
        &SessionId(session_id.clone()),
        &h.payee,
        2_500,
        0,
        "grpc-spend-1",
        None,
        false,
    );
    let conflict_sig = h.sign_digest(&h.agent_sk, digest);
    let conflict = client
        .spend(proto::SpendRequest {
            session_id: session_id.clone(),
            idempotency_key: "grpc-spend-1".to_string(),
            destination: h.payee.0.clone(),
            amount_sats: 2_500,
            fee_sats: 0,
            agent_signature_hex: conflict_sig,
            explicit_outputs: Vec::new(),
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), Code::Aborted);

    let missing = client
        .spend(proto::SpendRequest {
            session_id: session_id.clone(),
            idempotency_key: "grpc-spend-missing".to_string(),
            destination: h.payee.0.clone(),
            amount_sats: 1_000,
            fee_sats: 0,
            agent_signature_hex: String::new(),
            explicit_outputs: Vec::new(),
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::InvalidArgument);

    let wrong_digest = compute_spend_intent_digest(
        &SessionId(session_id.clone()),
        &h.payee,
        1_000,
        0,
        "grpc-spend-wrong",
        None,
        false,
    );
    let wrong_sig = h.sign_digest(&wrong_sk, wrong_digest);
    let wrong = client
        .spend(proto::SpendRequest {
            session_id: session_id.clone(),
            idempotency_key: "grpc-spend-wrong".to_string(),
            destination: h.payee.0.clone(),
            amount_sats: 1_000,
            fee_sats: 0,
            agent_signature_hex: wrong_sig,
            explicit_outputs: Vec::new(),
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert_eq!(wrong.code(), Code::InvalidArgument);

    let recovery_sig = h.sign_digest(&h.recovery_sk, wrong_digest);
    let cross_role = client
        .spend(proto::SpendRequest {
            session_id: session_id.clone(),
            idempotency_key: "grpc-spend-cross-role".to_string(),
            destination: h.payee.0.clone(),
            amount_sats: 1_000,
            fee_sats: 0,
            agent_signature_hex: recovery_sig,
            explicit_outputs: Vec::new(),
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert_eq!(cross_role.code(), Code::InvalidArgument);

    let details = h
        .manager
        .get_session(&SessionId(session_id))
        .await
        .unwrap();
    assert_eq!(details.session.spent_sats, 2_000);
    assert_eq!(details.session.reserved_sats, 0);

    shutdown.send(()).unwrap();
    task.await.unwrap().unwrap();
}

struct FlakyBackend {
    inner: Arc<MockArkBackend>,
    store: Arc<SqliteStore>,
    fail_next_sweep: Arc<AtomicBool>,
}

#[async_trait]
impl ArkBackend for FlakyBackend {
    async fn chain_tip(&self) -> Result<ChainTip, BackendError> {
        self.inner.chain_tip().await
    }

    async fn estimate_l1_fee_rate(&self) -> Result<u64, BackendError> {
        self.inner.estimate_l1_fee_rate().await
    }

    async fn funding_address(&self) -> Result<String, BackendError> {
        self.inner.funding_address().await
    }

    async fn allocate_funding_address(
        &self,
        session_id: &SessionId,
    ) -> Result<vtxorun_core::FundingAddress, BackendError> {
        self.inner.allocate_funding_address(session_id).await
    }

    async fn list_funding_vtxos(
        &self,
        session_id: &SessionId,
        funding_address: &str,
        policy_lock_hex: &str,
        user_pubkey: &PublicKey,
    ) -> Result<Vec<DiscoveredVtxo>, BackendError> {
        self.inner
            .list_funding_vtxos(session_id, funding_address, policy_lock_hex, user_pubkey)
            .await
    }

    async fn list_wallet_outpoints(&self) -> Result<Option<Vec<bitcoin::OutPoint>>, BackendError> {
        self.inner.list_wallet_outpoints().await
    }

    async fn sync_wallet(&self) -> Result<(), BackendError> {
        self.inner.sync_wallet().await
    }

    async fn list_session_vtxos(
        &self,
        session_id: &SessionId,
        policy_lock_hex: &str,
    ) -> Result<Vec<DiscoveredVtxo>, BackendError> {
        self.inner
            .list_session_vtxos(session_id, policy_lock_hex)
            .await
    }

    async fn submit_arkoor_tx(
        &self,
        submission: ArkoorSubmission,
    ) -> Result<ArkoorReceipt, BackendError> {
        self.inner.submit_arkoor_tx(submission).await
    }

    async fn broadcast_recovery_sweep(
        &self,
        submission: RecoverySweepSubmission,
    ) -> Result<RecoverySweepReceipt, BackendError> {
        let vtxos = self
            .store
            .list_session_vtxos(&submission.session_id, None)
            .await
            .map_err(|e| BackendError::Internal(e.to_string()))?;
        if !vtxos.iter().any(|vtxo| {
            vtxo.outpoint == submission.input_outpoint && vtxo.status == VtxoStatus::Sweeping
        }) {
            return Err(BackendError::Internal(
                "recovery sweep driver called without persisted SWEEPING state".to_string(),
            ));
        }
        if self.fail_next_sweep.swap(false, Ordering::SeqCst) {
            return Err(BackendError::Unavailable(
                "simulated maturing exit / sweep driver failure".to_string(),
            ));
        }
        self.inner.broadcast_recovery_sweep(submission).await
    }
}

#[tokio::test]
async fn grpc_recovery_sweeping_retry_conflict_replay_and_eligibility() {
    let h = setup_harness().await;
    let fail_next_sweep = Arc::new(AtomicBool::new(true));
    let backend = Arc::new(FlakyBackend {
        inner: h.backend.clone(),
        store: h.store.clone(),
        fail_next_sweep: fail_next_sweep.clone(),
    });
    let manager = Arc::new(
        SessionManager::new(h.store.clone(), h.signer.clone(), backend).with_clock(h.clock.clone()),
    );
    let (path, shutdown, task) = start_server(manager.clone(), "recover").await;
    let mut client = connect(&path).await;

    let session = client
        .create_session(create_request(&h, 1_700_001_000, ""))
        .await
        .unwrap()
        .into_inner();
    let session_id = session.session_id;
    let treasury = Destination(session.treasury_address.clone());
    let lock_hex = h.policy_lock(144).canonical_lock_hex();
    let discovered = h.backend.fund_session_vtxo(
        SessionId(session_id.clone()),
        10_000,
        lock_hex,
        900_000,
    );
    let details = manager
        .fund_and_activate_session(&SessionId(session_id.clone()), discovered)
        .await
        .unwrap();
    let vtxo_id = details.vtxos[0].vtxo_id.0.clone();

    // Recovery before expiry is rejected.
    let early_sig = h.sign_recovery(&session_id, &vtxo_id, &treasury, 500, "grpc-early");
    let early = client
        .recover(proto::RecoverRequest {
            session_id: session_id.clone(),
            vtxo_id: vtxo_id.clone(),
            fee_sats: 500,
            idempotency_key: "grpc-early".to_string(),
            agent_recovery_signature_hex: early_sig,
        })
        .await
        .unwrap_err();
    assert_eq!(early.code(), Code::InvalidArgument);

    h.advance(144, 56_400);

    let agent_recovery_digest = compute_recovery_intent_digest(
        &SessionId(session_id.clone()),
        &vtxorun_core::VtxoId(vtxo_id.clone()),
        &treasury,
        500,
        "grpc-agent-recovery",
    );
    let agent_as_recovery_sig = h.sign_digest(&h.agent_sk, agent_recovery_digest);
    let agent_attempt = client
        .recover(proto::RecoverRequest {
            session_id: session_id.clone(),
            vtxo_id: vtxo_id.clone(),
            fee_sats: 500,
            idempotency_key: "grpc-agent-recovery".to_string(),
            agent_recovery_signature_hex: agent_as_recovery_sig,
        })
        .await
        .unwrap_err();
    assert_eq!(agent_attempt.code(), Code::InvalidArgument);

    let original_sig = h.sign_recovery(&session_id, &vtxo_id, &treasury, 500, "grpc-recover-1");
    let original_req = proto::RecoverRequest {
        session_id: session_id.clone(),
        vtxo_id: vtxo_id.clone(),
        fee_sats: 500,
        idempotency_key: "grpc-recover-1".to_string(),
        agent_recovery_signature_hex: original_sig,
    };
    let failed = client.recover(original_req.clone()).await.unwrap_err();
    assert_eq!(failed.code(), Code::Internal);

    let stuck = client
        .get_session(proto::GetSessionRequest {
            session_id: session_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(stuck.vtxos[0].status, "SWEEPING");
    assert_eq!(stuck.recovery_status, "SWEEPING");
    assert!(stuck.exit_maturing);

    let different_sig = h.sign_recovery(&session_id, &vtxo_id, &treasury, 500, "grpc-recover-2");
    let different = client
        .recover(proto::RecoverRequest {
            session_id: session_id.clone(),
            vtxo_id: vtxo_id.clone(),
            fee_sats: 500,
            idempotency_key: "grpc-recover-2".to_string(),
            agent_recovery_signature_hex: different_sig,
        })
        .await
        .unwrap_err();
    assert_eq!(different.code(), Code::Aborted);

    let conflicting_sig =
        h.sign_recovery(&session_id, &vtxo_id, &treasury, 400, "grpc-recover-1");
    let conflicting = client
        .recover(proto::RecoverRequest {
            session_id: session_id.clone(),
            vtxo_id: vtxo_id.clone(),
            fee_sats: 400,
            idempotency_key: "grpc-recover-1".to_string(),
            agent_recovery_signature_hex: conflicting_sig,
        })
        .await
        .unwrap_err();
    assert_eq!(conflicting.code(), Code::Aborted);

    let retried = client.recover(original_req.clone()).await.unwrap().into_inner();
    assert!(!retried.replayed);
    assert_eq!(retried.status, "SETTLED");
    assert!(!retried.exit_maturing);
    assert!(!retried.sweep_txid.is_empty());
    assert_eq!(h.backend.swept_txids(), vec![retried.sweep_txid.clone()]);

    let settled = client
        .get_session(proto::GetSessionRequest {
            session_id: session_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(settled.vtxos[0].status, "SETTLED");
    assert_eq!(settled.recovery_status, "SETTLED");
    assert_eq!(settled.sweep_txid.as_deref(), Some(retried.sweep_txid.as_str()));
    assert!(!settled.exit_maturing);

    let replay = client.recover(original_req).await.unwrap().into_inner();
    assert!(replay.replayed);
    assert_eq!(replay.status, "SETTLED");
    assert_eq!(replay.sweep_txid, retried.sweep_txid);
    assert_eq!(h.backend.swept_txids().len(), 1);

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
