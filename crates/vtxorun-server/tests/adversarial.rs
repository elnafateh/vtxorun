use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use vtxorun_core::{
    compute_recovery_intent_digest, compute_spend_intent_digest, compute_spend_intent_digest_hex,
    derive_treasury, ArkBackend, ArkoorReceipt, ArkoorSubmission, ArkOutputLock, ArkOutputSpec,
    VtxorunError, BackendError, ChainTip, CosignRoundTreeRequest, Destination, DiscoveredVtxo,
    ForfeitTxSpec, InProcessPolicySigner, MockArkBackend, PolicyError, PolicyLock, PolicySigner,
    RecoverySweepReceipt, RecoverySweepSubmission, ReplacementRoundProof, RoundId, RoundTreeLeaf,
    SessionFunding, SessionId, SessionStatus, SignForfeitTxRequest, VtxoStatus,
};
use vtxorun_server::{
    router, AuthorizeSpendCommand, Clock, CreateSessionCommand, RecoverySweepAuthorization,
    SessionDetails, SessionFundingAddressResponse, SessionManager, SpendAuthorization,
    WalletAddressResponse,
};
use vtxorun_store::{
    SessionStore, SqliteStore, INIT_MIGRATION_SQL, RECOVERY_INTENTS_MIGRATION_SQL,
    SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL, SESSION_TREASURY_MIGRATION_SQL,
};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bitcoin::OutPoint;
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use tower::ServiceExt;

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

struct ObservingBackend {
    inner: Arc<MockArkBackend>,
    store: Arc<SqliteStore>,
    observed_sweeping: Arc<AtomicBool>,
    fail_next_sweep: Arc<AtomicBool>,
}

#[async_trait]
impl ArkBackend for ObservingBackend {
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

    async fn list_wallet_outpoints(&self) -> Result<Option<Vec<OutPoint>>, BackendError> {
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
        if vtxos.iter().any(|vtxo| {
            vtxo.outpoint == submission.input_outpoint && vtxo.status == VtxoStatus::Sweeping
        }) {
            self.observed_sweeping.store(true, Ordering::SeqCst);
        }
        if self.fail_next_sweep.swap(false, Ordering::SeqCst) {
            return Err(BackendError::Unavailable(
                "simulated exit maturing / driver failure".to_string(),
            ));
        }
        self.inner.broadcast_recovery_sweep(submission).await
    }
}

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

struct TestHarness {
    manager: Arc<SessionManager>,
    store: Arc<SqliteStore>,
    signer: Arc<InProcessPolicySigner>,
    backend: Arc<MockArkBackend>,
    clock: Arc<TestClock>,
    agent_sk: SecretKey,
    agent_recovery_sk: SecretKey,
    recovery_sk: SecretKey,
    agent_pk: PublicKey,
    agent_recovery_pk: PublicKey,
    policy_pk: PublicKey,
    recovery_pk: PublicKey,
    treasury: Destination,
    payee_ok: Destination,
    payee_evil: Destination,
}

impl TestHarness {
    async fn create_session_with_treasury(
        &self,
        cmd: CreateSessionCommand,
    ) -> Result<vtxorun_core::Session, VtxorunError> {
        let csv = cmd.policy_lock.csv_delay_blocks;
        self.manager
            .create_session_idempotent_with_treasury(
                cmd,
                None,
                None,
                Some(self.agent_recovery_pk),
                Some(self.recovery_pk),
                Some(csv),
            )
            .await
    }

    fn advance(&self, blocks: u32, seconds: i64) {
        self.backend.advance_blocks(blocks, seconds);
        self.clock.advance(seconds);
    }

    fn sign_digest(
        &self,
        secp: &Secp256k1<secp256k1::All>,
        secret: &SecretKey,
        digest: [u8; 32],
    ) -> String {
        let keypair = Keypair::from_secret_key(secp, secret);
        let signature =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        hex_bytes(signature.as_ref())
    }

    fn sign_spend(
        &self,
        session_id: &vtxorun_core::SessionId,
        destination: &Destination,
        amount_sats: u64,
        fee_sats: u64,
        idempotency_key: &str,
        explicit_outputs: Option<&[ArkOutputSpec]>,
    ) -> String {
        self.sign_spend_with_dust(
            session_id,
            destination,
            amount_sats,
            fee_sats,
            idempotency_key,
            explicit_outputs,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_spend_with_dust(
        &self,
        session_id: &vtxorun_core::SessionId,
        destination: &Destination,
        amount_sats: u64,
        fee_sats: u64,
        idempotency_key: &str,
        explicit_outputs: Option<&[ArkOutputSpec]>,
        allow_dust_change: bool,
    ) -> String {
        let digest = compute_spend_intent_digest(
            session_id,
            destination,
            amount_sats,
            fee_sats,
            idempotency_key,
            explicit_outputs,
            allow_dust_change,
        );
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &self.agent_sk);
        let signature =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        hex_bytes(signature.as_ref())
    }

    fn sign_recovery(
        &self,
        session_id: &SessionId,
        vtxo_id: &vtxorun_core::VtxoId,
        destination: &Destination,
        fee_sats: u64,
        idempotency_key: &str,
    ) -> String {
        let digest = compute_recovery_intent_digest(
            session_id,
            vtxo_id,
            destination,
            fee_sats,
            idempotency_key,
        );
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &self.agent_recovery_sk);
        let signature =
            secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        hex_bytes(signature.as_ref())
    }
}

async fn setup_harness() -> TestHarness {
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

    TestHarness {
        manager,
        store,
        signer,
        backend,
        clock,
        agent_sk,
        agent_recovery_sk,
        recovery_sk,
        agent_pk,
        agent_recovery_pk,
        policy_pk,
        recovery_pk,
        treasury: Destination("bc1qtreasury000000000000000000000000".to_string()),
        payee_ok: Destination("ark1allowlistedpayee000000000000000".to_string()),
        payee_evil: Destination("ark1evilnonallowlisted0000000000000".to_string()),
    }
}

async fn create_funded_session(
    h: &TestHarness,
    cap_sats: u64,
    vtxo_amounts: &[u64],
    csv_delay_blocks: u32,
    expires_at: i64,
) -> vtxorun_core::Session {
    let policy_lock = PolicyLock {
        agent_pubkey: h.agent_pk,
        policy_pubkey: h.policy_pk,
        recovery_pubkey: h.recovery_pk,
        csv_delay_blocks,
    };
    let lock_hex = policy_lock.canonical_lock_hex();

    let session = h
        .create_session_with_treasury(CreateSessionCommand {
            policy_lock,
            treasury_destination: Destination(String::new()),
            cap_sats,
            allowlisted_destinations: vec![h.payee_ok.clone()],
            expires_at,
        })
        .await
        .unwrap();

    assert_eq!(session.status, SessionStatus::PendingFunding);

    for &amount in vtxo_amounts {
        h.backend.fund_session_vtxo(
            session.session_id.clone(),
            amount,
            lock_hex.clone(),
            900_000,
        );
    }

    h.manager
        .sync_session(&session.session_id)
        .await
        .unwrap()
        .session
}

#[tokio::test]
async fn adversarial_1_overspend_cap_by_1_sat_rejected_without_mutating_spent_sats() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[20_000], 144, 1_700_010_000).await;
    assert_eq!(session.status, SessionStatus::Active);

    // Spend 6_000 sats cleanly.
    let auth = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "spend-1".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 6_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(auth.requested_sats, 6_000);
    assert_eq!(auth.change_sats, 14_000);

    // Attempt to overspend cap_sats (10_000) by 1 sat (6_000 + 4_001 = 10_001).
    let err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "spend-overshoot".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 4_001,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err,
            VtxorunError::Policy(PolicyError::CapExceeded {
                spent_sats: 6_000,
                requested_sats: 4_001,
                cap_sats: 10_000,
            })
        ),
        "unexpected error: {err:?}"
    );

    // Verify spent_sats and reserved_sats were NOT mutated and change vTXO remains AVAILABLE.
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 6_000);
    assert_eq!(details.session.reserved_sats, 0);
    let available: Vec<_> = details
        .vtxos
        .iter()
        .filter(|v| v.status == VtxoStatus::Available)
        .collect();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].amount_sats, 14_000);
}

#[tokio::test]
async fn adversarial_2_non_allowlisted_payee_is_rejected() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;

    let err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "evil-payee-1".to_string(),
            destination: h.payee_evil.clone(),
            amount_sats: 2_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err,
            VtxorunError::Policy(PolicyError::DestinationNotAllowlisted(_))
        ),
        "unexpected error: {err:?}"
    );

    // Verify spent_sats, reserved_sats, and vTXO inventory remain untouched.
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 0);
    assert_eq!(details.session.reserved_sats, 0);
    assert_eq!(details.vtxos.len(), 1);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
}

#[tokio::test]
async fn adversarial_3_redirecting_change_output_away_from_session_policy_lock_is_rejected() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;

    // Case A: attacker tries to redirect change output to an external destination.
    let err_external = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "redirect-change-ext".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 2_000,
            fee_sats: 0,
            explicit_outputs: Some(vec![
                ArkOutputSpec {
                    amount_sats: 2_000,
                    lock: ArkOutputLock::ExternalDestination {
                        destination: h.payee_ok.clone(),
                    },
                },
                ArkOutputSpec {
                    amount_sats: 8_000,
                    lock: ArkOutputLock::ExternalDestination {
                        destination: h.payee_evil.clone(),
                    },
                },
            ]),
            allow_dust_change: false,
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err_external,
            VtxorunError::Policy(PolicyError::InvalidChangePolicyLock { .. })
        ),
        "unexpected error: {err_external:?}"
    );

    // Case B: attacker tries to redirect change output to a forged policy_lock_hex.
    let err_forged_lock = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "redirect-change-lock".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 2_000,
            fee_sats: 0,
            explicit_outputs: Some(vec![
                ArkOutputSpec {
                    amount_sats: 2_000,
                    lock: ArkOutputLock::ExternalDestination {
                        destination: h.payee_ok.clone(),
                    },
                },
                ArkOutputSpec {
                    amount_sats: 8_000,
                    lock: ArkOutputLock::SessionPolicy {
                        policy_lock_hex: "00".repeat(32),
                    },
                },
            ]),
            allow_dust_change: false,
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err_forged_lock,
            VtxorunError::Policy(PolicyError::InvalidChangePolicyLock { .. })
        ),
        "unexpected error: {err_forged_lock:?}"
    );

    // Verify no state mutation occurred.
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 0);
    assert_eq!(details.session.reserved_sats, 0);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
}

#[tokio::test]
async fn adversarial_4_replaying_idempotency_key_returns_cached_decision_without_double_spend() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;

    let cmd = AuthorizeSpendCommand {
        session_id: session.session_id.clone(),
        idempotency_key: "idem-replay-42".to_string(),
        destination: h.payee_ok.clone(),
        amount_sats: 3_000,
        fee_sats: 0,
        explicit_outputs: None,
        allow_dust_change: false,
    };

    let first = h.manager.authorize_spend(cmd.clone()).await.unwrap();
    assert!(!first.replayed);

    let replay = h.manager.authorize_spend(cmd).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(first.decision_id, replay.decision_id);
    assert_eq!(first.arkoor_txid, replay.arkoor_txid);
    assert_eq!(first.policy_signature_hex, replay.policy_signature_hex);
    assert_eq!(first.change_vtxo_id, replay.change_vtxo_id);

    // Verify spent_sats was incremented only once.
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 3_000);
    assert_eq!(details.session.reserved_sats, 0);

    // Reusing the same idempotency_key with different amount must be rejected as conflict.
    let conflict_err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "idem-replay-42".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 4_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict_err, VtxorunError::IdempotencyConflict(_)));
}

#[tokio::test]
async fn adversarial_5_concurrent_authorize_spend_cannot_race_or_double_spend_vtxo() {
    let h = setup_harness().await;
    // Fund with a single 10_000-sat vTXO and cap_sats = 50_000 so vTXO contention is the bottleneck.
    let session = create_funded_session(&h, 50_000, &[10_000], 144, 1_700_010_000).await;

    let mut handles = Vec::new();
    for i in 0..10 {
        let mgr = Arc::clone(&h.manager);
        let sid = session.session_id.clone();
        let dest = h.payee_ok.clone();
        handles.push(tokio::spawn(async move {
            mgr.authorize_spend(AuthorizeSpendCommand {
                session_id: sid,
                idempotency_key: format!("concurrent-{i}"),
                destination: dest,
                amount_sats: 10_000,
                fee_sats: 0,
                explicit_outputs: None,
                allow_dust_change: false,
            })
            .await
        }));
    }

    let mut successes = Vec::new();
    let mut failures = Vec::new();
    for handle in handles {
        match handle.await.unwrap() {
            Ok(auth) => successes.push(auth),
            Err(err) => failures.push(err),
        }
    }

    assert_eq!(
        successes.len(),
        1,
        "expected exactly 1 spend against a single vTXO, got {}",
        successes.len()
    );
    assert_eq!(failures.len(), 9);

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 10_000);
    assert_eq!(details.session.reserved_sats, 0);

    let spent_count = details
        .vtxos
        .iter()
        .filter(|v| v.status == VtxoStatus::SpentOffchain)
        .count();
    let avail: Vec<_> = details
        .vtxos
        .iter()
        .filter(|v| v.status == VtxoStatus::Available)
        .collect();
    assert_eq!(spent_count, 1);
    assert!(avail.is_empty());

    // Also verify concurrent cap enforcement across multiple vTXOs (5 x 3_000 vTXOs, cap = 6_000).
    let capped_session = create_funded_session(
        &h,
        6_000,
        &[3_000, 3_000, 3_000, 3_000, 3_000],
        144,
        1_700_010_000,
    )
    .await;

    let mut cap_handles = Vec::new();
    for i in 0..5 {
        let mgr = Arc::clone(&h.manager);
        let sid = capped_session.session_id.clone();
        let dest = h.payee_ok.clone();
        cap_handles.push(tokio::spawn(async move {
            mgr.authorize_spend(AuthorizeSpendCommand {
                session_id: sid,
                idempotency_key: format!("cap-race-{i}"),
                destination: dest,
                amount_sats: 3_000,
                fee_sats: 0,
                explicit_outputs: None,
                allow_dust_change: false,
            })
            .await
        }));
    }

    let mut cap_ok = 0usize;
    for handle in cap_handles {
        if handle.await.unwrap().is_ok() {
            cap_ok += 1;
        }
    }
    assert_eq!(cap_ok, 2);
    let capped_details = h
        .manager
        .get_session(&capped_session.session_id)
        .await
        .unwrap();
    assert_eq!(capped_details.session.spent_sats, 6_000);
    assert_eq!(capped_details.session.reserved_sats, 0);
}

#[tokio::test]
async fn adversarial_6_expired_sessions_reject_spends_and_allow_recovery_sweep_after_csv() {
    let h = setup_harness().await;
    // Funded at height 850_000, time 1_700_000_000, expires at 1_700_001_000, CSV = 144 blocks.
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_001_000).await;
    let vtxo_id = h
        .store
        .list_session_vtxos(&session.session_id, Some(VtxoStatus::Available))
        .await
        .unwrap()[0]
        .vtxo_id
        .clone();

    // Advance clock past session TTL, but only +50 blocks (< 144 CSV window).
    h.advance(50, 1_500);

    // 1) Spend must be rejected because session expired.
    let spend_err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "expired-spend".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 2_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(spend_err, VtxorunError::Policy(PolicyError::SessionExpired(..))),
        "unexpected error: {spend_err:?}"
    );

    // 2) Recovery sweep before CSV window elapses (850_050 < 850_144) must be rejected.
    let early_sweep_err = h
        .manager
        .recover_expired_vtxo(
            &session.session_id,
            &vtxo_id,
            h.treasury.clone(),
            500,
            "sweep-early".to_string(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            early_sweep_err,
            VtxorunError::Policy(PolicyError::CsvTimelockNotMet {
                current_height: 850_050,
                required_height: 850_144,
            })
        ),
        "unexpected error: {early_sweep_err:?}"
    );

    // Advance remaining 94 blocks to reach 850_144 (exact CSV boundary).
    h.advance(94, 56_400);

    // 3) Recovery sweep succeeds after the CSV window; caller destination overrides are ignored.
    let sweep = h
        .manager
        .recover_expired_vtxo(
            &session.session_id,
            &vtxo_id,
            h.treasury.clone(),
            500,
            "sweep-ok".to_string(),
        )
        .await
        .unwrap();
    assert_eq!(sweep.sweep_amount_sats, 9_500);
    assert_eq!(h.backend.swept_txids(), vec![sweep.sweep_txid]);

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::Closed);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Settled);
}

#[tokio::test]
async fn policy_signer_rejects_unpaired_forfeit_and_accepts_verified_round_replacement() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 20_000, &[20_000], 144, 1_700_010_000).await;
    let vtxo = h
        .store
        .list_session_vtxos(&session.session_id, Some(VtxoStatus::Available))
        .await
        .unwrap()
        .into_iter()
        .next()
        .unwrap();

    let lock_hex = session.policy_lock.canonical_lock_hex();
    let connector_outpoint: OutPoint =
        "1111111111111111111111111111111111111111111111111111111111111111:0"
            .parse()
            .unwrap();

    // Unpaired forfeit without replacement proof must be refused.
    let unpaired_err = h
        .signer
        .sign_forfeit_tx(&SignForfeitTxRequest {
            session: session.clone(),
            forfeited_vtxo: vtxo.clone(),
            forfeit_tx: ForfeitTxSpec {
                connector_outpoint,
                forfeit_amount_sats: 20_000,
                asp_destination: Destination("ark1asp000".to_string()),
            },
            replacement_proof: None,
            max_allowed_round_fee_sats: 500,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        unpaired_err,
        PolicyError::MissingOrInvalidReplacementProof(_)
    ));

    // Cosign replacement round tree first, then pair forfeit tx with verified proof.
    let round_id = RoundId("round-42".to_string());
    let replacement_leaf = RoundTreeLeaf {
        leaf_index: 0,
        amount_sats: 19_700,
        policy_lock_hex: lock_hex,
        expiry_height: 905_000,
    };
    let cosign = h
        .signer
        .cosign_round_tree(&CosignRoundTreeRequest {
            session: session.clone(),
            round_id: round_id.clone(),
            input_vtxos: vec![vtxo.clone()],
            tree_leaves: vec![replacement_leaf.clone()],
            round_fee_sats: 300,
            max_allowed_round_fee_sats: 500,
            tree_root_digest_hex: "ab".repeat(32),
            current_time: 1_700_000_100,
        })
        .await
        .unwrap();

    let forfeit_sig = h
        .signer
        .sign_forfeit_tx(&SignForfeitTxRequest {
            session,
            forfeited_vtxo: vtxo,
            forfeit_tx: ForfeitTxSpec {
                connector_outpoint,
                forfeit_amount_sats: 20_000,
                asp_destination: Destination("ark1asp000".to_string()),
            },
            replacement_proof: Some(ReplacementRoundProof {
                round_id,
                round_txid: "cd".repeat(32),
                connector_outpoint,
                connector_amount_sats: 330,
                replacement_leaf,
                tree_root_digest_hex: cosign.tree_root_digest_hex,
                verified_cosign_sig_hex: cosign.policy_partial_sig_hex,
            }),
            max_allowed_round_fee_sats: 500,
        })
        .await
        .unwrap();
    assert!(!forfeit_sig.policy_signature_hex.is_empty());
}

#[tokio::test]
async fn dynamic_l1_exit_floor_scales_with_feerate_and_blocks_dust_vtxos() {
    let h = setup_harness().await;
    // Set high L1 feerate: 20 sat/vB * 250 vB * 1.5 = 7_500 sats minimum exit floor.
    h.backend.set_l1_fee_rate(20);
    let session = create_funded_session(&h, 50_000, &[20_000], 144, 1_700_010_000).await;

    let dust_err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "below-exit-floor".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 5_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            dust_err,
            VtxorunError::Policy(PolicyError::BelowExitFloor {
                amount_sats: 5_000,
                exit_floor_sats: 7_500,
            })
        ),
        "unexpected error: {dust_err:?}"
    );

    // Spend 10_000 sats leaving 10_000 sats change (both >= 7_500) succeeds.
    let ok = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "above-exit-floor".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 10_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(ok.requested_sats, 10_000);
    assert_eq!(ok.change_sats, 10_000);
}

#[tokio::test]
async fn http_api_create_get_spend_and_close_session() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());

    let create_body = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": "",
        "csv_delay_blocks": 144,
        "cap_sats": 15_000,
        "allowlisted_destinations": [h.payee_ok.0],
        "expires_at": 1_700_010_000
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let created: vtxorun_core::Session = serde_json::from_slice(&bytes).unwrap();

    // Fund the session via backend + manager, then spend over HTTP.
    let discovered = h.backend.fund_session_vtxo(
        created.session_id.clone(),
        15_000,
        created.policy_lock.canonical_lock_hex(),
        900_000,
    );
    h.manager
        .fund_and_activate_session(&created.session_id, discovered)
        .await
        .unwrap();

    let spend_body = serde_json::json!({
        "idempotency_key": "http-spend-1",
        "destination": h.payee_ok.0,
        "amount_sats": 5_000,
        "fee_sats": 0,
        "agent_signature_hex": h.sign_spend(
            &created.session_id,
            &h.payee_ok,
            5_000,
            0,
            "http-spend-1",
            None
        )
    });
    let spend_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", created.session_id))
                .header("content-type", "application/json")
                .body(Body::from(spend_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spend_resp.status(), StatusCode::OK);

    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/sessions/{}", created.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);

    let close_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/close", created.session_id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"done"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(close_resp.status(), StatusCode::OK);
    let close_bytes = axum::body::to_bytes(close_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let closed: vtxorun_core::Session = serde_json::from_slice(&close_bytes).unwrap();
    assert_eq!(closed.status, SessionStatus::Closing);
}

#[tokio::test]
async fn http_funding_address_and_sync_activate_session() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());

    let addr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/wallet/address")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(addr_resp.status(), StatusCode::OK);
    let addr_bytes = axum::body::to_bytes(addr_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let address: WalletAddressResponse = serde_json::from_slice(&addr_bytes).unwrap();
    assert_eq!(address.policy_pubkey_hex, h.policy_pk.to_string());
    assert_eq!(address.recovery_pubkey_hex, h.recovery_pk.to_string());

    let session = h
        .create_session_with_treasury(CreateSessionCommand {
            policy_lock: PolicyLock {
                agent_pubkey: h.agent_pk,
                policy_pubkey: h.policy_pk,
                recovery_pubkey: h.recovery_pk,
                csv_delay_blocks: 144,
            },
            treasury_destination: Destination(String::new()),
            cap_sats: 15_000,
            allowlisted_destinations: vec![h.payee_ok.clone()],
            expires_at: 1_700_010_000,
        })
        .await
        .unwrap();
    assert_eq!(session.status, SessionStatus::PendingFunding);

    let session_addr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/sessions/{}/funding-address",
                    session.session_id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(session_addr_resp.status(), StatusCode::OK);
    let session_addr_bytes = axum::body::to_bytes(session_addr_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let session_address: SessionFundingAddressResponse =
        serde_json::from_slice(&session_addr_bytes).unwrap();
    assert_eq!(session_address.session_id, session.session_id.0);
    assert!(session_address.address.starts_with("ark1"));
    assert!(!session_address.user_pubkey_hex.is_empty());
    assert_eq!(session_address.policy_pubkey_hex, h.policy_pk.to_string());
    assert_eq!(session_address.recovery_pubkey_hex, h.recovery_pk.to_string());

    let repeat_addr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/v1/sessions/{}/funding-address",
                    session.session_id
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(repeat_addr_resp.status(), StatusCode::OK);
    let repeat_bytes = axum::body::to_bytes(repeat_addr_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let repeat_address: SessionFundingAddressResponse =
        serde_json::from_slice(&repeat_bytes).unwrap();
    assert_eq!(repeat_address.address, session_address.address);
    assert_eq!(repeat_address.key_index, session_address.key_index);
    assert_eq!(repeat_address.user_pubkey_hex, session_address.user_pubkey_hex);

    let pending_sync_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pending_sync_resp.status(), StatusCode::OK);
    let pending_bytes = axum::body::to_bytes(pending_sync_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let pending: SessionDetails = serde_json::from_slice(&pending_bytes).unwrap();
    assert_eq!(pending.session.status, SessionStatus::PendingFunding);
    assert!(pending.vtxos.is_empty());

    let discovered = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        15_000,
        session.policy_lock.canonical_lock_hex(),
        900_000,
    );

    let sync_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), StatusCode::OK);
    let sync_bytes = axum::body::to_bytes(sync_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let synced: SessionDetails = serde_json::from_slice(&sync_bytes).unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.vtxos.len(), 1);
    assert_eq!(synced.vtxos[0].outpoint, discovered.outpoint);
    assert_eq!(synced.vtxos[0].amount_sats, 15_000);

    let activate_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/activate", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(activate_resp.status(), StatusCode::OK);
    let activate_bytes = axum::body::to_bytes(activate_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let activated: SessionDetails = serde_json::from_slice(&activate_bytes).unwrap();
    assert_eq!(activated.session.status, SessionStatus::Active);
    assert_eq!(activated.vtxos.len(), 1);
}

#[tokio::test]
async fn http_create_session_rejects_mismatched_policy_pubkey() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());
    let secp = Secp256k1::new();
    let wrong_sk = SecretKey::from_slice(&[0x09; 32]).unwrap();
    let wrong_pk = PublicKey::from_secret_key(&secp, &wrong_sk);

    let create_body = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
        "policy_pubkey_hex": wrong_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": "",
        "csv_delay_blocks": 144,
        "cap_sats": 15_000,
        "allowlisted_destinations": [h.payee_ok.0],
        "expires_at": 1_700_010_000
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(create_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn non_allowlisted_destination_is_forbidden_even_with_stale_policy_key() {
    let h = setup_harness().await;
    let secp = Secp256k1::new();
    let wrong_sk = SecretKey::from_slice(&[0x0a; 32]).unwrap();
    let wrong_pk = PublicKey::from_secret_key(&secp, &wrong_sk);
    let policy_lock = PolicyLock {
        agent_pubkey: h.agent_pk,
        policy_pubkey: wrong_pk,
        recovery_pubkey: h.recovery_pk,
        csv_delay_blocks: 144,
    };
    let lock_hex = policy_lock.canonical_lock_hex();
    let treasury = derive_treasury(
        h.agent_recovery_pk,
        h.recovery_pk,
        144,
        bitcoin::Network::Signet,
    )
    .unwrap();
    let session = h
        .store
        .create_session(vtxorun_core::Session {
            session_id: vtxorun_core::SessionId::new(),
            status: SessionStatus::PendingFunding,
            policy_lock,
            agent_recovery_pubkey: h.agent_recovery_pk,
            server_recovery_pubkey: h.recovery_pk,
            recovery_csv_blocks: 144,
            treasury_address: treasury.treasury_address.clone(),
            treasury_internal_key_hex: treasury.treasury_internal_key_hex,
            treasury_destination: Destination(treasury.treasury_address),
            cap_sats: 10_000,
            spent_sats: 0,
            reserved_sats: 0,
            allowlisted_destinations: vec![h.payee_ok.clone()],
            expires_at: 1_700_010_000,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        })
        .await
        .unwrap();
    let discovered = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        10_000,
        lock_hex,
        900_000,
    );
    h.manager
        .fund_and_activate_session(&session.session_id, discovered)
        .await
        .unwrap();

    let app = router(h.manager.clone());
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "idempotency_key": "evil-dest-stale-key",
                        "destination": h.payee_evil.0,
                        "amount_sats": 2_000,
                        "fee_sats": 0,
                        "agent_signature_hex": h.sign_spend(
                            &session.session_id,
                            &h.payee_evil,
                            2_000,
                            0,
                            "evil-dest-stale-key",
                            None
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn idempotency_keys_are_scoped_per_session() {
    let h = setup_harness().await;
    let session_a = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let session_b = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;

    let auth_a = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session_a.session_id.clone(),
            idempotency_key: "shared-idempotency-key".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 2_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    let auth_b = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session_b.session_id.clone(),
            idempotency_key: "shared-idempotency-key".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 2_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert!(!auth_a.replayed);
    assert!(!auth_b.replayed);
    assert_ne!(auth_a.decision_id, auth_b.decision_id);
}

#[tokio::test]
async fn http_create_session_rejects_override_and_csv_conflicts() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());
    let secp = Secp256k1::new();
    let other_recovery_sk = SecretKey::from_slice(&[0x0b; 32]).unwrap();
    let other_recovery_pk = PublicKey::from_secret_key(&secp, &other_recovery_sk);

    let base = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": "",
        "csv_delay_blocks": 144,
        "cap_sats": 10_000,
        "allowlisted_destinations": [h.payee_ok.0],
        "expires_at": 1_700_010_000
    });

    // Non-empty legacy treasury_destination override is rejected.
    let mut body = base.clone();
    body["treasury_destination"] = serde_json::Value::String(h.treasury.0.clone());
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Provided server recovery key must be pinned to the active signer recovery key.
    let mut body = base.clone();
    body["server_recovery_pubkey_hex"] =
        serde_json::Value::String(other_recovery_pk.to_string());
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Conflicting csv_delay_blocks and recovery_csv_blocks are rejected.
    let mut body = base.clone();
    body["recovery_csv_blocks"] = serde_json::json!(200);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Explicit zero recovery_csv_blocks is rejected rather than silently ignored.
    let mut body = base.clone();
    body["csv_delay_blocks"] = serde_json::json!(0);
    body["recovery_csv_blocks"] = serde_json::json!(0);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Non-zero csv_delay_blocks is required; recovery_csv_blocks cannot replace a zero CSV.
    let mut body = base.clone();
    body["csv_delay_blocks"] = serde_json::json!(0);
    body["recovery_csv_blocks"] = serde_json::json!(200);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Explicit agent_recovery_pubkey_hex is required.
    let mut body = base.clone();
    body.as_object_mut()
        .unwrap()
        .remove("agent_recovery_pubkey_hex");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Duplicate agent/server recovery keys are rejected.
    let mut body = base.clone();
    body["agent_recovery_pubkey_hex"] =
        serde_json::Value::String(h.recovery_pk.to_string());
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Matching csv fields are accepted.
    let mut body = base;
    body["recovery_csv_blocks"] = serde_json::json!(144);
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn http_create_session_rejects_past_expires_at() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());
    let expired_body = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": "",
        "csv_delay_blocks": 144,
        "cap_sats": 15_000,
        "allowlisted_destinations": [h.payee_ok.0],
        "expires_at": 1_699_999_999
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(expired_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn http_close_session_is_idempotent_after_closed() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let app = router(h.manager.clone());

    let close_once = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/close", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"first"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(close_once.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(close_once.into_body(), usize::MAX)
        .await
        .unwrap();
    let closing: vtxorun_core::Session = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(closing.status, SessionStatus::Closing);

    let close_twice = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/close", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"second"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(close_twice.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(close_twice.into_body(), usize::MAX)
        .await
        .unwrap();
    let closed: vtxorun_core::Session = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(closed.status, SessionStatus::Closed);

    let close_again = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/close", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"third"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(close_again.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(close_again.into_body(), usize::MAX)
        .await
        .unwrap();
    let closed_again: vtxorun_core::Session = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(closed_again, closed);
}

#[tokio::test]
async fn http_sync_rejects_closing_and_closed_without_mutating_vtxos() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let app = router(h.manager.clone());

    let before = h.manager.get_session(&session.session_id).await.unwrap();

    h.manager.close_session(&session.session_id).await.unwrap();
    let closing_sync = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(closing_sync.status(), StatusCode::BAD_REQUEST);
    let after_closing_sync = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_closing_sync.session.status, SessionStatus::Closing);
    assert_eq!(after_closing_sync.vtxos, before.vtxos);

    h.manager.close_session(&session.session_id).await.unwrap();
    let closed_sync = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(closed_sync.status(), StatusCode::BAD_REQUEST);
    let after_closed_sync = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_closed_sync.session.status, SessionStatus::Closed);
    assert_eq!(after_closed_sync.vtxos, before.vtxos);
}

#[tokio::test]
async fn http_expired_after_creation_rejects_spend_and_sync() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let app = router(h.manager.clone());
    let before = h.manager.get_session(&session.session_id).await.unwrap();

    h.advance(0, 10_001);

    let spend_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "idempotency_key": "expired-http-spend",
                        "destination": h.payee_ok.0,
                        "amount_sats": 2_000,
                        "fee_sats": 0,
                        "agent_signature_hex": h.sign_spend(
                            &session.session_id,
                            &h.payee_ok,
                            2_000,
                            0,
                            "expired-http-spend",
                            None
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spend_resp.status(), StatusCode::FORBIDDEN);

    let sync_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), StatusCode::FORBIDDEN);

    let after = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after.session.spent_sats, 0);
    assert_eq!(after.session.reserved_sats, 0);
    assert_eq!(after.vtxos, before.vtxos);
}

#[tokio::test]
async fn http_recover_happy_path_replay_and_conflict() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_001_000).await;
    let vtxo_id = h
        .store
        .list_session_vtxos(&session.session_id, Some(VtxoStatus::Available))
        .await
        .unwrap()[0]
        .vtxo_id
        .clone();
    h.advance(144, 56_400);
    let app = router(h.manager.clone());

    let recover_body = serde_json::json!({
        "vtxo_id": vtxo_id.0,
        "fee_sats": 500,
        "idempotency_key": "recover-http-1",
        "agent_recovery_signature_hex": h.sign_recovery(
            &session.session_id,
            &vtxo_id,
            &Destination(session.treasury_address.clone()),
            500,
            "recover-http-1"
        )
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(recover_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let auth: RecoverySweepAuthorization = serde_json::from_slice(&bytes).unwrap();
    assert!(!auth.replayed);
    assert_eq!(auth.sweep_amount_sats, 9_500);
    assert_eq!(auth.status, "SETTLED");
    assert_eq!(h.backend.swept_txids(), vec![auth.sweep_txid.clone()]);

    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(recover_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay_bytes = axum::body::to_bytes(replay_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let replayed: RecoverySweepAuthorization = serde_json::from_slice(&replay_bytes).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.decision_id, auth.decision_id);
    assert_eq!(replayed.sweep_txid, auth.sweep_txid);
    assert_eq!(replayed.sweep_amount_sats, auth.sweep_amount_sats);
    assert_eq!(h.backend.swept_txids().len(), 1);

    let conflict_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 400,
                        "idempotency_key": "recover-http-1",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_id,
                            &Destination(session.treasury_address.clone()),
                            400,
                            "recover-http-1"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    let settled_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 500,
                        "idempotency_key": "recover-http-after-settled",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_id,
                            &Destination(session.treasury_address.clone()),
                            500,
                            "recover-http-after-settled"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settled_resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(h.backend.swept_txids().len(), 1);

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::Closed);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Settled);
}

#[tokio::test]
async fn http_recover_rejects_ineligible_session() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let vtxo_id = h
        .store
        .list_session_vtxos(&session.session_id, Some(VtxoStatus::Available))
        .await
        .unwrap()[0]
        .vtxo_id
        .clone();
    let app = router(h.manager.clone());

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 500,
                        "idempotency_key": "recover-too-early",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_id,
                            &Destination(session.treasury_address.clone()),
                            500,
                            "recover-too-early"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert!(h.backend.swept_txids().is_empty());
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::Active);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
}

#[tokio::test]
async fn clock_driven_expiry_recovery_replay_and_conflict() {
    let h = setup_harness().await;
    let policy_lock = PolicyLock {
        agent_pubkey: h.agent_pk,
        policy_pubkey: h.policy_pk,
        recovery_pubkey: h.recovery_pk,
        csv_delay_blocks: 144,
    };
    let lock_hex = policy_lock.canonical_lock_hex();
    let session = h
        .create_session_with_treasury(CreateSessionCommand {
            policy_lock,
            treasury_destination: Destination(String::new()),
            cap_sats: 10_000,
            allowlisted_destinations: vec![h.payee_ok.clone()],
            expires_at: 1_700_005_000,
        })
        .await
        .unwrap();
    let discovered = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        10_000,
        lock_hex,
        900_000,
    );
    let app = router(h.manager.clone());

    let sync_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), StatusCode::OK);
    let sync_bytes = axum::body::to_bytes(sync_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let synced: SessionDetails = serde_json::from_slice(&sync_bytes).unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.vtxos.len(), 1);
    assert_eq!(synced.vtxos[0].outpoint, discovered.outpoint);
    let vtxo_id = synced.vtxos[0].vtxo_id.clone();

    // Advance only the injected test clock (plus height for CSV maturity).
    h.advance(144, 5_001);

    let expired_sync = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_sync.status(), StatusCode::FORBIDDEN);

    let expired_spend = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "idempotency_key": "clock-expired-spend",
                        "destination": h.payee_ok.0,
                        "amount_sats": 2_000,
                        "fee_sats": 0,
                        "agent_signature_hex": h.sign_spend(
                            &session.session_id,
                            &h.payee_ok,
                            2_000,
                            0,
                            "clock-expired-spend",
                            None
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_spend.status(), StatusCode::FORBIDDEN);

    let recover_body = serde_json::json!({
        "vtxo_id": vtxo_id.0,
        "fee_sats": 500,
        "idempotency_key": "clock-recover-1",
        "agent_recovery_signature_hex": h.sign_recovery(
            &session.session_id,
            &vtxo_id,
            &Destination(session.treasury_address.clone()),
            500,
            "clock-recover-1"
        )
    });
    let recover_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(recover_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recover_resp.status(), StatusCode::OK);
    let recover_bytes = axum::body::to_bytes(recover_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let auth: RecoverySweepAuthorization = serde_json::from_slice(&recover_bytes).unwrap();
    assert!(!auth.replayed);
    assert_eq!(auth.sweep_amount_sats, 9_500);
    assert_eq!(h.backend.swept_txids(), vec![auth.sweep_txid.clone()]);

    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(recover_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay_bytes = axum::body::to_bytes(replay_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let replayed: RecoverySweepAuthorization = serde_json::from_slice(&replay_bytes).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.decision_id, auth.decision_id);
    assert_eq!(replayed.sweep_txid, auth.sweep_txid);
    assert_eq!(h.backend.swept_txids().len(), 1);

    let conflict_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 400,
                        "idempotency_key": "clock-recover-1",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_id,
                            &Destination(session.treasury_address.clone()),
                            400,
                            "clock-recover-1"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::Closed);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Settled);
}

#[tokio::test]
async fn clock_driven_multi_vtxo_recovery_transitions_states() {
    let h = setup_harness().await;
    let policy_lock = PolicyLock {
        agent_pubkey: h.agent_pk,
        policy_pubkey: h.policy_pk,
        recovery_pubkey: h.recovery_pk,
        csv_delay_blocks: 144,
    };
    let lock_hex = policy_lock.canonical_lock_hex();
    let session = h
        .create_session_with_treasury(CreateSessionCommand {
            policy_lock,
            treasury_destination: Destination(String::new()),
            cap_sats: 30_000,
            allowlisted_destinations: vec![h.payee_ok.clone()],
            expires_at: 1_700_005_000,
        })
        .await
        .unwrap();
    for amount in [10_000u64, 20_000u64] {
        h.backend
            .fund_session_vtxo(session.session_id.clone(), amount, lock_hex.clone(), 900_000);
    }
    let synced = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.vtxos.len(), 2);
    let mut vtxo_ids: Vec<_> = synced.vtxos.iter().map(|v| v.vtxo_id.clone()).collect();
    vtxo_ids.sort_by(|a, b| a.0.cmp(&b.0));

    h.advance(144, 5_001);
    let app = router(h.manager.clone());

    let first_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_ids[0].0,
                        "fee_sats": 500,
                        "idempotency_key": "multi-recover-1",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_ids[0],
                            &Destination(session.treasury_address.clone()),
                            500,
                            "multi-recover-1"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first_resp.status(), StatusCode::OK);
    let after_first = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_first.session.status, SessionStatus::ExpiredRecovery);
    assert_eq!(after_first.recovery_status, "PARTIAL");
    assert!(after_first.sweep_txid.is_some());
    assert_eq!(
        after_first
            .vtxos
            .iter()
            .filter(|v| v.status == VtxoStatus::Settled)
            .count(),
        1
    );
    assert_eq!(
        after_first
            .vtxos
            .iter()
            .filter(|v| v.status == VtxoStatus::Available)
            .count(),
        1
    );

    let second_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_ids[1].0,
                        "fee_sats": 500,
                        "idempotency_key": "multi-recover-2",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_ids[1],
                            &Destination(session.treasury_address.clone()),
                            500,
                            "multi-recover-2"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second_resp.status(), StatusCode::OK);
    let after_second = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_second.session.status, SessionStatus::Closed);
    assert_eq!(after_second.recovery_status, "SETTLED");
    assert!(after_second.sweep_txid.is_some());
    assert!(after_second
        .vtxos
        .iter()
        .all(|v| v.status == VtxoStatus::Settled));
    assert_eq!(h.backend.swept_txids().len(), 2);
}

#[tokio::test]
async fn http_recovery_rejects_missing_malformed_agent_and_wrong_key_signatures() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_001_000).await;
    let vtxo_id = h
        .store
        .list_session_vtxos(&session.session_id, Some(VtxoStatus::Available))
        .await
        .unwrap()[0]
        .vtxo_id
        .clone();
    h.advance(144, 56_400);
    let app = router(h.manager.clone());
    let digest = compute_recovery_intent_digest(
        &session.session_id,
        &vtxo_id,
        &Destination(session.treasury_address.clone()),
        500,
        "recover-bad-sig",
    );
    let secp = Secp256k1::new();
    let agent_keypair = Keypair::from_secret_key(&secp, &h.agent_sk);
    let agent_sig = hex_bytes(
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &agent_keypair)
            .as_ref(),
    );
    let wrong_sk = SecretKey::from_slice(&[0x09; 32]).unwrap();
    let wrong_keypair = Keypair::from_secret_key(&secp, &wrong_sk);
    let wrong_sig = hex_bytes(
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &wrong_keypair)
            .as_ref(),
    );

    for (signature, expect_agent_error) in [
        (None, false),
        (Some(String::new()), false),
        (Some("zz".to_string()), false),
        (Some(agent_sig), true),
        (Some(wrong_sig), false),
    ] {
        let mut body = serde_json::json!({
            "vtxo_id": vtxo_id.0,
            "fee_sats": 500,
            "idempotency_key": "recover-bad-sig"
        });
        if let Some(signature) = signature {
            body["agent_recovery_signature_hex"] = serde_json::Value::String(signature);
        }
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/sessions/{}/recover", session.session_id))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        if expect_agent_error {
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            let text = String::from_utf8_lossy(&bytes);
            assert!(text.contains("agent signature"), "{text}");
        }
    }

    assert!(h.backend.swept_txids().is_empty());
    assert!(h
        .store
        .get_decision_by_idempotency_key(&session.session_id, "recover-bad-sig")
        .await
        .unwrap()
        .is_none());
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::Active);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
}

#[tokio::test]
async fn http_recovery_observes_sweeping_transition_and_surfaces_metadata() {
    let h = setup_harness().await;
    let observed_sweeping = Arc::new(AtomicBool::new(false));
    let backend = Arc::new(ObservingBackend {
        inner: h.backend.clone(),
        store: h.store.clone(),
        observed_sweeping: observed_sweeping.clone(),
        fail_next_sweep: Arc::new(AtomicBool::new(false)),
    });
    let manager = Arc::new(
        SessionManager::new(h.store.clone(), h.signer.clone(), backend).with_clock(h.clock.clone()),
    );
    let policy_lock = PolicyLock {
        agent_pubkey: h.agent_pk,
        policy_pubkey: h.policy_pk,
        recovery_pubkey: h.recovery_pk,
        csv_delay_blocks: 144,
    };
    let lock_hex = policy_lock.canonical_lock_hex();
    let session = manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock,
                treasury_destination: Destination(String::new()),
                cap_sats: 10_000,
                allowlisted_destinations: vec![h.payee_ok.clone()],
                expires_at: 1_700_001_000,
            },
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    let discovered = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        10_000,
        lock_hex,
        900_000,
    );
    let synced = manager
        .fund_and_activate_session(&session.session_id, discovered)
        .await
        .unwrap();
    let vtxo_id = synced.vtxos[0].vtxo_id.clone();
    h.advance(144, 56_400);

    let app = router(manager.clone());
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 500,
                        "idempotency_key": "observe-recover",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_id,
                            &Destination(session.treasury_address.clone()),
                            500,
                            "observe-recover"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(observed_sweeping.load(Ordering::SeqCst));
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let auth: RecoverySweepAuthorization = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(auth.status, "SETTLED");
    assert!(!auth.exit_maturing);
    assert!(!auth.sweep_txid.is_empty());

    let get_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/sessions/{}", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let details: SessionDetails = serde_json::from_slice(&get_bytes).unwrap();
    assert_eq!(details.recovery_status, "SETTLED");
    assert_eq!(details.sweep_txid.as_deref(), Some(auth.sweep_txid.as_str()));
    assert!(!details.exit_maturing);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Settled);
}

#[tokio::test]
async fn recovery_sweeping_retry_is_scoped_to_the_same_intent() {
    let h = setup_harness().await;
    let observed_sweeping = Arc::new(AtomicBool::new(false));
    let fail_next_sweep = Arc::new(AtomicBool::new(true));
    let backend = Arc::new(ObservingBackend {
        inner: h.backend.clone(),
        store: h.store.clone(),
        observed_sweeping: observed_sweeping.clone(),
        fail_next_sweep: fail_next_sweep.clone(),
    });
    let manager = Arc::new(
        SessionManager::new(h.store.clone(), h.signer.clone(), backend).with_clock(h.clock.clone()),
    );
    let policy_lock = PolicyLock {
        agent_pubkey: h.agent_pk,
        policy_pubkey: h.policy_pk,
        recovery_pubkey: h.recovery_pk,
        csv_delay_blocks: 144,
    };
    let lock_hex = policy_lock.canonical_lock_hex();
    let session = manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock,
                treasury_destination: Destination(String::new()),
                cap_sats: 10_000,
                allowlisted_destinations: vec![h.payee_ok.clone()],
                expires_at: 1_700_001_000,
            },
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    let discovered = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        10_000,
        lock_hex,
        900_000,
    );
    let synced = manager
        .fund_and_activate_session(&session.session_id, discovered)
        .await
        .unwrap();
    let vtxo_id = synced.vtxos[0].vtxo_id.clone();
    h.advance(144, 56_400);
    let app = router(manager.clone());

    let original_body = serde_json::json!({
        "vtxo_id": vtxo_id.0,
        "fee_sats": 500,
        "idempotency_key": "stuck-sweep-1",
        "agent_recovery_signature_hex": h.sign_recovery(
            &session.session_id,
            &vtxo_id,
            &Destination(session.treasury_address.clone()),
            500,
            "stuck-sweep-1"
        )
    });
    let failed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(original_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(observed_sweeping.load(Ordering::SeqCst));
    let stuck = manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(stuck.vtxos[0].status, VtxoStatus::Sweeping);
    assert_eq!(stuck.recovery_status, "SWEEPING");
    assert!(stuck.exit_maturing);

    let different_key_body = serde_json::json!({
        "vtxo_id": vtxo_id.0,
        "fee_sats": 500,
        "idempotency_key": "stuck-sweep-2",
        "agent_recovery_signature_hex": h.sign_recovery(
            &session.session_id,
            &vtxo_id,
            &Destination(session.treasury_address.clone()),
            500,
            "stuck-sweep-2"
        )
    });
    let different_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(different_key_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(different_key.status(), StatusCode::CONFLICT);

    let conflicting_payload = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 400,
                        "idempotency_key": "stuck-sweep-1",
                        "agent_recovery_signature_hex": h.sign_recovery(
                            &session.session_id,
                            &vtxo_id,
                            &Destination(session.treasury_address.clone()),
                            400,
                            "stuck-sweep-1"
                        )
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflicting_payload.status(), StatusCode::CONFLICT);

    let retried = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(original_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retried.status(), StatusCode::OK);
    let retried_bytes = axum::body::to_bytes(retried.into_body(), usize::MAX)
        .await
        .unwrap();
    let auth: RecoverySweepAuthorization = serde_json::from_slice(&retried_bytes).unwrap();
    assert!(!auth.replayed);
    assert_eq!(auth.status, "SETTLED");
    assert_eq!(h.backend.swept_txids().len(), 1);
    let settled = manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(settled.vtxos[0].status, VtxoStatus::Settled);
    assert_eq!(settled.recovery_status, "SETTLED");
    assert!(!settled.exit_maturing);
    assert_eq!(
        settled.sweep_txid.as_deref(),
        Some(auth.sweep_txid.as_str())
    );

    let replay = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(original_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::OK);
    let replay_bytes = axum::body::to_bytes(replay.into_body(), usize::MAX)
        .await
        .unwrap();
    let replayed: RecoverySweepAuthorization = serde_json::from_slice(&replay_bytes).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.sweep_txid, auth.sweep_txid);
    assert_eq!(replayed.status, "SETTLED");
    assert_eq!(h.backend.swept_txids().len(), 1);
}

#[tokio::test]
async fn http_session_agent_binding_valid_invalid_and_round_trip() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());
    let valid_body = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": "",
        "csv_delay_blocks": 144,
        "cap_sats": 15_000,
        "allowlisted_destinations": [h.payee_ok.0],
        "expires_at": 1_700_010_000
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(valid_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["agent_pubkey_hex"], h.agent_pk.to_string());
    assert!(!value.to_string().contains("private"));
    let created: vtxorun_core::Session = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(created.agent_pubkey_hex(), h.agent_pk.to_string());

    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/sessions/{}", created.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let get_value: serde_json::Value = serde_json::from_slice(&get_bytes).unwrap();
    assert_eq!(
        get_value["session"]["agent_pubkey_hex"],
        h.agent_pk.to_string()
    );

    let mut missing = valid_body.clone();
    missing.as_object_mut().unwrap().remove("agent_pubkey_hex");
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(missing.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::BAD_REQUEST);

    for invalid_agent in [
        "zz".to_string(),
        format!("02{}", "ff".repeat(32)),
        {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let bytes = h.agent_pk.serialize_uncompressed();
            let mut out = String::new();
            for byte in bytes {
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0x0f) as usize] as char);
            }
            out
        },
    ] {
        let mut body = valid_body.clone();
        body["agent_pubkey_hex"] = serde_json::Value::String(invalid_agent);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn http_agent_signed_spend_cosign_replay_and_conflict() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let app = router(h.manager.clone());
    let destination = Destination(h.payee_ok.0.clone());
    let signature = h.sign_spend(
        &session.session_id,
        &destination,
        2_000,
        0,
        "agent-signed-1",
        None,
    );
    let body = serde_json::json!({
        "idempotency_key": "agent-signed-1",
        "destination": h.payee_ok.0,
        "amount_sats": 2_000,
        "fee_sats": 0,
        "agent_signature_hex": signature
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let auth: SpendAuthorization = serde_json::from_slice(&bytes).unwrap();
    let expected_digest = compute_spend_intent_digest_hex(
        &session.session_id,
        &destination,
        2_000,
        0,
        "agent-signed-1",
        None,
        false,
    );
    assert!(!auth.replayed);
    assert_eq!(auth.requested_sats, 2_000);
    assert_eq!(auth.change_sats, 8_000);
    assert_eq!(auth.spend_intent_digest_hex, expected_digest);
    assert_eq!(auth.policy_cosign.scheme, "schnorr-secp256k1");
    assert_eq!(
        auth.policy_cosign.spend_intent_digest_hex,
        expected_digest
    );
    assert_eq!(
        auth.policy_cosign.policy_pubkey_hex,
        h.policy_pk.to_string()
    );
    assert_eq!(
        auth.policy_cosign.agent_pubkey_hex,
        h.agent_pk.to_string()
    );
    assert_eq!(
        auth.policy_cosign.policy_signature_hex,
        auth.policy_signature_hex
    );
    assert!(!auth.policy_cosign.policy_digest_hex.is_empty());

    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay_bytes = axum::body::to_bytes(replay_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let replayed: SpendAuthorization = serde_json::from_slice(&replay_bytes).unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.decision_id, auth.decision_id);
    assert_eq!(replayed.arkoor_txid, auth.arkoor_txid);
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 2_000);

    let conflict_signature = h.sign_spend(
        &session.session_id,
        &destination,
        2_500,
        0,
        "agent-signed-1",
        None,
    );
    let conflict_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "idempotency_key": "agent-signed-1",
                        "destination": h.payee_ok.0,
                        "amount_sats": 2_500,
                        "fee_sats": 0,
                        "agent_signature_hex": conflict_signature
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn http_agent_spend_rejects_missing_or_invalid_signature_without_mutation() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let app = router(h.manager.clone());
    let destination = Destination(h.payee_ok.0.clone());
    let digest = compute_spend_intent_digest(
        &session.session_id,
        &destination,
        2_000,
        0,
        "bad-agent-sig",
        None,
        false,
    );
    let secp = Secp256k1::new();
    let wrong_sk = SecretKey::from_slice(&[0x09; 32]).unwrap();
    let wrong_keypair = Keypair::from_secret_key(&secp, &wrong_sk);
    let wrong_sig =
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &wrong_keypair);
    let wrong_sig_hex = hex_bytes(wrong_sig.as_ref());
    let valid_sig_other_payload = h.sign_spend(
        &session.session_id,
        &destination,
        2_500,
        0,
        "bad-agent-sig",
        None,
    );

    for signature in [
        None,
        Some(String::new()),
        Some("zz".to_string()),
        Some(wrong_sig_hex),
        Some(valid_sig_other_payload),
    ] {
        let mut body = serde_json::json!({
            "idempotency_key": "bad-agent-sig",
            "destination": h.payee_ok.0,
            "amount_sats": 2_000,
            "fee_sats": 0
        });
        if let Some(signature) = signature {
            body["agent_signature_hex"] = serde_json::Value::String(signature);
        }
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/sessions/{}/spend", session.session_id))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // A recovery-key signature cannot be replayed through the spend route, even via the
    // generic role-scoped `signature` alias.
    let recovery_keypair = Keypair::from_secret_key(&secp, &h.recovery_sk);
    let recovery_sig = hex_bytes(
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &recovery_keypair)
            .as_ref(),
    );
    let cross_role = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "idempotency_key": "bad-agent-sig",
                        "destination": h.payee_ok.0,
                        "amount_sats": 2_000,
                        "fee_sats": 0,
                        "signature": recovery_sig
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_role.status(), StatusCode::BAD_REQUEST);

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 0);
    assert_eq!(details.session.reserved_sats, 0);
    assert_eq!(details.vtxos.len(), 1);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
    assert!(h
        .store
        .get_decision_by_idempotency_key(&session.session_id, "bad-agent-sig")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn http_treasury_derivation_metadata_and_recovery_role_separation() {
    let h = setup_harness().await;
    let secp = Secp256k1::new();
    let agent_recovery_sk = SecretKey::from_slice(&[0x44; 32]).unwrap();
    let agent_recovery_pk = PublicKey::from_secret_key(&secp, &agent_recovery_sk);
    let expected_treasury = derive_treasury(
        agent_recovery_pk,
        h.recovery_pk,
        144,
        bitcoin::Network::Signet,
    )
    .unwrap();
    let app = router(h.manager.clone());
    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "agent_pubkey_hex": h.agent_pk.to_string(),
                        "agent_recovery_pubkey_hex": agent_recovery_pk.to_string(),
                        "policy_pubkey_hex": h.policy_pk.to_string(),
                        "recovery_pubkey_hex": h.recovery_pk.to_string(),
                        "server_recovery_pubkey_hex": h.recovery_pk.to_string(),
                        "treasury_destination": "",
                        "csv_delay_blocks": 144,
                        "recovery_csv_blocks": 144,
                        "cap_sats": 10_000,
                        "allowlisted_destinations": [h.payee_ok.0],
                        "expires_at": 1_700_001_000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_bytes = axum::body::to_bytes(created.into_body(), usize::MAX)
        .await
        .unwrap();
    let created_json: serde_json::Value = serde_json::from_slice(&created_bytes).unwrap();
    assert_eq!(
        created_json["treasury_address"],
        expected_treasury.treasury_address
    );
    assert_eq!(
        created_json["treasury_internal_key_hex"],
        expected_treasury.treasury_internal_key_hex
    );
    assert_eq!(created_json["recovery_csv_blocks"], 144);
    assert_eq!(
        created_json["agent_recovery_pubkey_hex"],
        agent_recovery_pk.to_string()
    );
    assert_eq!(
        created_json["server_recovery_pubkey_hex"],
        h.recovery_pk.to_string()
    );
    let session: vtxorun_core::Session = serde_json::from_slice(&created_bytes).unwrap();
    assert_eq!(session.treasury_address, expected_treasury.treasury_address);
    assert_eq!(session.agent_recovery_pubkey, agent_recovery_pk);
    assert_eq!(session.server_recovery_pubkey, h.recovery_pk);

    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/sessions/{}", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let get_json: serde_json::Value = serde_json::from_slice(&get_bytes).unwrap();
    assert_eq!(
        get_json["session"]["treasury_address"],
        expected_treasury.treasury_address
    );
    assert_eq!(
        get_json["session"]["treasury_internal_key_hex"],
        expected_treasury.treasury_internal_key_hex
    );
    assert_eq!(get_json["session"]["recovery_csv_blocks"], 144);

    let discovered = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        10_000,
        session.policy_lock.canonical_lock_hex(),
        900_000,
    );
    h.manager
        .fund_and_activate_session(&session.session_id, discovered)
        .await
        .unwrap();
    h.advance(144, 56_400);
    let vtxo_id = h
        .store
        .list_session_vtxos(&session.session_id, Some(VtxoStatus::Available))
        .await
        .unwrap()[0]
        .vtxo_id
        .clone();
    let treasury = Destination(expected_treasury.treasury_address.clone());
    let recovery_digest = compute_recovery_intent_digest(
        &session.session_id,
        &vtxo_id,
        &treasury,
        500,
        "recover-roles-1",
    );

    // Server recovery key must not authorize the client recovery intent.
    let server_sig = h.sign_digest(&secp, &h.recovery_sk, recovery_digest);
    let server_attempt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 500,
                        "idempotency_key": "recover-roles-1",
                        "agent_recovery_signature_hex": server_sig
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(server_attempt.status(), StatusCode::BAD_REQUEST);

    // Spend key must not authorize recovery either.
    let spend_sig = h.sign_digest(&secp, &h.agent_sk, recovery_digest);
    let spend_attempt = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 500,
                        "idempotency_key": "recover-roles-1",
                        "agent_recovery_signature_hex": spend_sig
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spend_attempt.status(), StatusCode::BAD_REQUEST);

    // The agent recovery key authorizes recovery.
    let agent_recovery_sig = h.sign_digest(&secp, &agent_recovery_sk, recovery_digest);
    let recover_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/recover", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "vtxo_id": vtxo_id.0,
                        "fee_sats": 500,
                        "idempotency_key": "recover-roles-1",
                        "agent_recovery_signature_hex": agent_recovery_sig
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recover_resp.status(), StatusCode::OK);
    assert_eq!(h.backend.swept_txids().len(), 1);
    let after = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after.vtxos[0].status, VtxoStatus::Settled);
    assert_eq!(after.recovery_status, "SETTLED");
}

#[tokio::test]
async fn http_session_creation_idempotency_conflict_returns_409() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());
    let secp = Secp256k1::new();
    let other_agent_sk = SecretKey::from_slice(&[0x0b; 32]).unwrap();
    let other_agent_pk = PublicKey::from_secret_key(&secp, &other_agent_sk);
    let other_policy_sk = SecretKey::from_slice(&[0x0c; 32]).unwrap();
    let other_policy_pk = PublicKey::from_secret_key(&secp, &other_policy_sk);
    let other_recovery_sk = SecretKey::from_slice(&[0x0d; 32]).unwrap();
    let other_recovery_pk = PublicKey::from_secret_key(&secp, &other_recovery_sk);

    let base = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": "",
        "csv_delay_blocks": 144,
        "cap_sats": 15_000,
        "allowlisted_destinations": [h.payee_ok.0],
        "expires_at": 1_700_010_000,
        "idempotency_key": "session-bind-idem-1"
    });
    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(base.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    let first_bytes = axum::body::to_bytes(first.into_body(), usize::MAX)
        .await
        .unwrap();
    let first_session: vtxorun_core::Session = serde_json::from_slice(&first_bytes).unwrap();

    let retry = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/sessions")
                .header("content-type", "application/json")
                .body(Body::from(base.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry.status(), StatusCode::CREATED);
    let retry_bytes = axum::body::to_bytes(retry.into_body(), usize::MAX)
        .await
        .unwrap();
    let retry_session: vtxorun_core::Session = serde_json::from_slice(&retry_bytes).unwrap();
    assert_eq!(retry_session.session_id, first_session.session_id);

    for (field, conflicting) in [
        ("agent_pubkey_hex", other_agent_pk.to_string()),
        ("policy_pubkey_hex", other_policy_pk.to_string()),
        ("recovery_pubkey_hex", other_recovery_pk.to_string()),
    ] {
        let mut body = base.clone();
        body[field] = serde_json::Value::String(conflicting);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/sessions")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }
}

fn pending_session_command(
    h: &TestHarness,
    cap_sats: u64,
    expires_at: i64,
) -> CreateSessionCommand {
    CreateSessionCommand {
        policy_lock: PolicyLock {
            agent_pubkey: h.agent_pk,
            policy_pubkey: h.policy_pk,
            recovery_pubkey: h.recovery_pk,
            csv_delay_blocks: 144,
        },
        treasury_destination: Destination(String::new()),
        cap_sats,
        allowlisted_destinations: vec![h.payee_ok.clone()],
        expires_at,
    }
}

#[tokio::test]
async fn funding_address_is_idempotent_race_safe_and_survives_restart() {
    let h = setup_harness().await;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let db_path = std::env::temp_dir().join(format!(
        "vtxorun-funding-restart-{}-{nonce}.sqlite",
        std::process::id()
    ));
    let db_str = db_path.to_string_lossy().to_string();

    let store1 = Arc::new(SqliteStore::open(db_str.as_str()).unwrap());
    store1.migrate().await.unwrap();
    let backend1 = Arc::new(MockArkBackend::new(850_000, 1_700_000_000, 2));
    let mgr1 = Arc::new(SessionManager::new_with_clock(
        store1.clone(),
        h.signer.clone(),
        backend1,
        h.clock.clone(),
    ));
    let session = mgr1
        .create_session_idempotent_with_treasury(
            pending_session_command(&h, 10_000, 1_700_010_000),
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    let first = mgr1
        .session_funding_address(&session.session_id)
        .await
        .unwrap();
    assert!(first.address.starts_with("ark1"));

    let mut handles = Vec::new();
    for _ in 0..6 {
        let manager = mgr1.clone();
        let sid = session.session_id.clone();
        handles.push(tokio::spawn(async move {
            manager.session_funding_address(&sid).await.unwrap()
        }));
    }
    for handle in handles {
        assert_eq!(handle.await.unwrap(), first);
    }

    drop(mgr1);
    drop(store1);

    let store2 = Arc::new(SqliteStore::open(db_str.as_str()).unwrap());
    store2.migrate().await.unwrap();
    let backend2 = Arc::new(MockArkBackend::new(850_000, 1_700_000_000, 2));
    let mgr2 = Arc::new(SessionManager::new_with_clock(
        store2.clone(),
        h.signer.clone(),
        backend2,
        h.clock.clone(),
    ));
    let reloaded = mgr2
        .session_funding_address(&session.session_id)
        .await
        .unwrap();
    assert_eq!(reloaded, first);
    let details = mgr2.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.funding_address, Some(first.address.clone()));
    assert_eq!(details.funding_address_key_index, Some(first.key_index));
    assert_eq!(
        details.funding_user_pubkey_hex,
        Some(first.user_pubkey.to_string())
    );

    drop(mgr2);
    drop(store2);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{db_str}-wal"));
    let _ = std::fs::remove_file(format!("{db_str}-shm"));
}

#[tokio::test]
async fn funding_address_uniqueness_and_cross_session_outpoint_binding_rejected() {
    let h = setup_harness().await;
    let session_a = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
        .await
        .unwrap();
    let session_b = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
        .await
        .unwrap();
    let session_c = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
        .await
        .unwrap();
    let funding_a = h
        .manager
        .session_funding_address(&session_a.session_id)
        .await
        .unwrap();
    let funding_b = h
        .manager
        .session_funding_address(&session_b.session_id)
        .await
        .unwrap();
    assert_ne!(funding_a.address, funding_b.address);

    // One funding address per session.
    let duplicate_session = h
        .store
        .insert_session_funding(SessionFunding {
            session_id: session_a.session_id.clone(),
            address: "ark1duplicate-session-address".to_string(),
            key_index: 999,
            user_pubkey: funding_a.user_pubkey,
            created_at: 1_700_000_000,
        })
        .await;
    assert!(duplicate_session.is_err());

    // Globally unique address.
    let duplicate_address = h
        .store
        .insert_session_funding(SessionFunding {
            session_id: session_c.session_id.clone(),
            address: funding_a.address.clone(),
            key_index: 1000,
            user_pubkey: funding_a.user_pubkey,
            created_at: 1_700_000_000,
        })
        .await;
    assert!(duplicate_address.is_err());

    let lock_a = session_a.policy_lock.canonical_lock_hex();
    let discovered = h.backend.fund_session_vtxo(
        session_a.session_id.clone(),
        10_000,
        lock_a,
        900_000,
    );
    h.manager
        .sync_session(&session_a.session_id)
        .await
        .unwrap();
    let bound = h
        .store
        .get_vtxo_by_outpoint(&discovered.outpoint)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bound.session_id, session_a.session_id);

    // Attempt to bind the same outpoint to another session with that session's valid pubkey.
    let cross_session_candidate = DiscoveredVtxo {
        outpoint: bound.outpoint,
        amount_sats: bound.amount_sats,
        policy_lock_hex: session_b.policy_lock.canonical_lock_hex(),
        anchor_height: bound.anchor_height,
        expiry_height: bound.expiry_height,
        exit_depth: bound.exit_depth,
        user_pubkey: funding_b.user_pubkey,
    };
    let err = h
        .store
        .bind_pending_funding_vtxos(
            &session_b.session_id,
            &funding_b.user_pubkey,
            &session_b.policy_lock.canonical_lock_hex(),
            vec![cross_session_candidate],
            1_700_000_001,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, VtxorunError::InvalidRequest(_)), "{err:?}");
    assert!(h
        .store
        .list_session_vtxos(&session_b.session_id, None)
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn funding_address_policy_pubkey_matching_ignores_unrelated_wallet_vtxos() {
    let h = setup_harness().await;
    let session = h
        .create_session_with_treasury(pending_session_command(&h, 20_000, 1_700_010_000))
        .await
        .unwrap();
    let funding = h
        .manager
        .session_funding_address(&session.session_id)
        .await
        .unwrap();
    let lock_hex = session.policy_lock.canonical_lock_hex();
    let secp = Secp256k1::new();
    let other_pubkey = PublicKey::from_secret_key(
        &secp,
        &SecretKey::from_slice(&[0x77; 32]).unwrap(),
    );
    let unrelated = h.backend.fund_wallet_vtxo(
        None,
        Some(funding.address.clone()),
        other_pubkey,
        10_000,
        lock_hex.clone(),
        900_000,
        0,
    );
    let wrong_address = h.backend.fund_wallet_vtxo(
        None,
        Some("ark1different-funding-address".to_string()),
        funding.user_pubkey,
        9_000,
        lock_hex.clone(),
        900_000,
        0,
    );

    let synced = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::PendingFunding);
    assert!(synced.vtxos.is_empty());
    assert!(synced.late_vtxos.is_empty());

    let matching = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        15_000,
        lock_hex,
        900_000,
    );
    let synced = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.vtxos.len(), 1);
    assert_eq!(synced.vtxos[0].outpoint, matching.outpoint);
    assert!(synced.vtxos.iter().all(|v| v.outpoint != unrelated.outpoint));
    assert!(synced.vtxos.iter().all(|v| v.outpoint != wrong_address.outpoint));
}

#[tokio::test]
async fn expiry_safety_margin_boundary_enforced_at_sync_and_spend_time() {
    let h = setup_harness().await;
    // tip = 850_000, default margin = 32 => require expiry_height > 850_032.
    for (index, expiry) in [850_028u32, 850_032u32].into_iter().enumerate() {
        let session = h
            .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
            .await
            .unwrap();
        let rejected = h.backend.fund_session_vtxo_with_options(
            session.session_id.clone(),
            10_000,
            session.policy_lock.canonical_lock_hex(),
            expiry,
            0,
        );
        let synced = h.manager.sync_session(&session.session_id).await.unwrap();
        assert_eq!(synced.session.status, SessionStatus::PendingFunding);
        assert!(synced.vtxos.is_empty(), "case {index} expiry {expiry} must not bind");
        assert_eq!(synced.late_vtxos.len(), 1);
        assert_eq!(synced.late_vtxos[0].outpoint, rejected.outpoint);
        assert_eq!(
            synced.late_vtxos[0].reason,
            "EXPIRY_WITHIN_REFRESH_THRESHOLD"
        );
    }

    let s2 = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
        .await
        .unwrap();
    let s3 = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
        .await
        .unwrap();
    for session in [&s2, &s3] {
        h.backend.fund_session_vtxo_with_options(
            session.session_id.clone(),
            10_000,
            session.policy_lock.canonical_lock_hex(),
            850_033,
            0,
        );
        let synced = h.manager.sync_session(&session.session_id).await.unwrap();
        assert_eq!(synced.session.status, SessionStatus::Active);
        assert_eq!(synced.vtxos.len(), 1);
    }

    // At tip 850_000, expiry 850_033 is above 850_032 and spendable.
    let ok = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s2.session_id.clone(),
            idempotency_key: "expiry-ok-at-boundary".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 5_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(ok.requested_sats, 5_000);

    // Advance to tip 850_001: min exclusive = 850_033, so expiry 850_033 is now rejected.
    h.advance(1, 600);
    let err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s3.session_id.clone(),
            idempotency_key: "expiry-rejected-at-spend".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 5_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, VtxorunError::NoSpendableVtxo(5_000)),
        "unexpected error: {err:?}"
    );
    let details = h.manager.get_session(&s3.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 0);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
}

#[tokio::test]
async fn active_topup_and_closed_funding_are_recorded_late_and_never_spendable() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 100_000, &[10_000], 144, 1_700_010_000).await;
    let funding = h
        .manager
        .session_funding_address(&session.session_id)
        .await
        .unwrap();
    let lock_hex = session.policy_lock.canonical_lock_hex();

    let late_topup = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        20_000,
        lock_hex.clone(),
        900_000,
    );
    let synced = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.vtxos.len(), 1);
    assert_eq!(synced.late_vtxos.len(), 1);
    assert_eq!(synced.late_vtxos[0].outpoint, late_topup.outpoint);
    assert_eq!(synced.late_vtxos[0].address, funding.address);
    assert!(synced.late_vtxos[0].reason.contains("ACTIVE"));

    let err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "spend-late-topup".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 15_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, VtxorunError::NoSpendableVtxo(15_000)),
        "late funding must never become spendable: {err:?}"
    );

    h.manager.close_session(&session.session_id).await.unwrap();
    let late_closing = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        30_000,
        lock_hex.clone(),
        900_000,
    );
    let err = h
        .manager
        .sync_session(&session.session_id)
        .await
        .unwrap_err();
    assert!(matches!(err, VtxorunError::InvalidRequest(_)));

    h.manager.close_session(&session.session_id).await.unwrap();
    let late_closed = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        40_000,
        lock_hex,
        900_000,
    );
    let err = h
        .manager
        .sync_session(&session.session_id)
        .await
        .unwrap_err();
    assert!(matches!(err, VtxorunError::InvalidRequest(_)));

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::Closed);
    assert_eq!(details.vtxos.len(), 1);
    assert_eq!(details.late_vtxos.len(), 3);
    let late_outpoints: Vec<_> = details
        .late_vtxos
        .iter()
        .map(|late| late.outpoint)
        .collect();
    assert!(late_outpoints.contains(&late_topup.outpoint));
    assert!(late_outpoints.contains(&late_closing.outpoint));
    assert!(late_outpoints.contains(&late_closed.outpoint));
    assert!(details
        .vtxos
        .iter()
        .all(|v| !late_outpoints.contains(&v.outpoint)));
}

#[tokio::test]
async fn single_input_spend_rejects_split_balance_and_matches_backend_consumed_input() {
    let h = setup_harness().await;
    let split = create_funded_session(&h, 12_000, &[6_000, 6_000], 144, 1_700_010_000).await;
    let err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: split.session_id.clone(),
            idempotency_key: "split-balance".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 10_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, VtxorunError::NoSpendableVtxo(10_000)),
        "multiple small vtxos must not be combined: {err:?}"
    );
    assert!(h.backend.spent_outpoints().is_empty());

    let session = h
        .create_session_with_treasury(pending_session_command(&h, 100_000, 1_700_010_000))
        .await
        .unwrap();
    let lock_hex = session.policy_lock.canonical_lock_hex();
    // Same expiry: Bark orders deepest exit depth first.
    let shallow = h.backend.fund_session_vtxo_with_options(
        session.session_id.clone(),
        5_000,
        lock_hex.clone(),
        900_000,
        2,
    );
    let deep = h.backend.fund_session_vtxo_with_options(
        session.session_id.clone(),
        10_000,
        lock_hex,
        900_000,
        5,
    );
    let synced = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.vtxos.len(), 2);
    let deep_record = synced
        .vtxos
        .iter()
        .find(|v| v.outpoint == deep.outpoint)
        .unwrap()
        .clone();

    let auth = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "single-input-parity".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 4_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(auth.input_vtxo_id, deep_record.vtxo_id);
    assert_eq!(auth.change_sats, 6_000);
    assert_eq!(h.backend.spent_outpoints(), vec![deep.outpoint]);

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    let deep_after = details
        .vtxos
        .iter()
        .find(|v| v.vtxo_id == deep_record.vtxo_id)
        .unwrap();
    assert_eq!(deep_after.status, VtxoStatus::SpentOffchain);
    let shallow_after = details
        .vtxos
        .iter()
        .find(|v| v.outpoint == shallow.outpoint)
        .unwrap();
    assert_eq!(shallow_after.status, VtxoStatus::Available);
}

#[tokio::test]
async fn dust_change_opt_in_persists_warning_replays_and_zero_change_is_allowed() {
    let h = setup_harness().await;
    h.backend.set_l1_fee_rate(20); // floor = 250 * 20 * 1.5 = 7_500 sats
    let session = create_funded_session(&h, 50_000, &[20_000], 144, 1_700_010_000).await;

    let rejected = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "dust-default-reject".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 15_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            rejected,
            VtxorunError::Policy(PolicyError::BelowExitFloor {
                amount_sats: 5_000,
                exit_floor_sats: 7_500,
            })
        ),
        "unexpected error: {rejected:?}"
    );

    let cmd = AuthorizeSpendCommand {
        session_id: session.session_id.clone(),
        idempotency_key: "dust-opt-in".to_string(),
        destination: h.payee_ok.clone(),
        amount_sats: 15_000,
        fee_sats: 0,
        explicit_outputs: None,
        allow_dust_change: true,
    };
    let auth = h.manager.authorize_spend(cmd.clone()).await.unwrap();
    assert!(auth.allow_dust_change);
    assert!(auth.change_below_exit_floor);
    assert_eq!(
        auth.dust_change_warning,
        Some(vtxorun_core::DustChangeWarning {
            change_sats: 5_000,
            exit_floor_sats: 7_500,
        })
    );
    assert_eq!(auth.exit_floor_sats, 7_500);
    assert_eq!(auth.change_sats, 5_000);

    let replay = h.manager.authorize_spend(cmd.clone()).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.decision_id, auth.decision_id);
    assert!(replay.allow_dust_change);
    assert_eq!(replay.dust_change_warning, auth.dust_change_warning);
    assert_eq!(replay.exit_floor_sats, auth.exit_floor_sats);

    let persisted = h
        .store
        .get_decision_by_idempotency_key(&session.session_id, "dust-opt-in")
        .await
        .unwrap()
        .unwrap();
    let payload: SpendAuthorization =
        serde_json::from_str(persisted.decision_payload_json.as_deref().unwrap()).unwrap();
    assert!(payload.allow_dust_change);
    assert_eq!(payload.dust_change_warning, auth.dust_change_warning);

    let mut conflicting = cmd;
    conflicting.allow_dust_change = false;
    let conflict = h.manager.authorize_spend(conflicting).await.unwrap_err();
    assert!(
        matches!(conflict, VtxorunError::IdempotencyConflict(_)),
        "unexpected error: {conflict:?}"
    );

    let zero_change_session =
        create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let zero = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: zero_change_session.session_id.clone(),
            idempotency_key: "zero-change".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 10_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(zero.change_sats, 0);
    assert!(!zero.change_below_exit_floor);
    assert!(zero.dust_change_warning.is_none());
    assert!(zero.change_vtxo_id.is_none());
}

#[tokio::test]
async fn http_dust_change_opt_in_and_flag_conflict() {
    let h = setup_harness().await;
    h.backend.set_l1_fee_rate(20);
    let session = create_funded_session(&h, 50_000, &[20_000], 144, 1_700_010_000).await;
    let app = router(h.manager.clone());
    let destination = Destination(h.payee_ok.0.clone());
    let signature = h.sign_spend_with_dust(
        &session.session_id,
        &destination,
        15_000,
        0,
        "http-dust-1",
        None,
        true,
    );
    let body = serde_json::json!({
        "idempotency_key": "http-dust-1",
        "destination": h.payee_ok.0,
        "amount_sats": 15_000,
        "fee_sats": 0,
        "allow_dust_change": true,
        "agent_signature_hex": signature
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let auth: SpendAuthorization = serde_json::from_slice(&bytes).unwrap();
    assert!(auth.change_below_exit_floor);
    assert_eq!(
        auth.dust_change_warning,
        Some(vtxorun_core::DustChangeWarning {
            change_sats: 5_000,
            exit_floor_sats: 7_500,
        })
    );

    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay_bytes = axum::body::to_bytes(replay_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let replay: SpendAuthorization = serde_json::from_slice(&replay_bytes).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.dust_change_warning, auth.dust_change_warning);

    let conflict_sig = h.sign_spend_with_dust(
        &session.session_id,
        &destination,
        15_000,
        0,
        "http-dust-1",
        None,
        false,
    );
    let conflict_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "idempotency_key": "http-dust-1",
                        "destination": h.payee_ok.0,
                        "amount_sats": 15_000,
                        "fee_sats": 0,
                        "allow_dust_change": false,
                        "agent_signature_hex": conflict_sig
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn sync_detects_refresh_replacement_and_preserves_bound_outpoints() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 10_000, &[10_000], 144, 1_700_010_000).await;
    let bound_outpoint = h
        .manager
        .get_session(&session.session_id)
        .await
        .unwrap()
        .vtxos[0]
        .outpoint;

    let again = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(again.vtxos.len(), 1);
    assert_eq!(again.vtxos[0].outpoint, bound_outpoint);

    let replacement = h
        .backend
        .simulate_refresh_replace(bound_outpoint)
        .unwrap();
    assert_ne!(replacement.outpoint, bound_outpoint);
    let err = h
        .manager
        .sync_session(&session.session_id)
        .await
        .unwrap_err();
    assert!(
        matches!(err, VtxorunError::Backend(BackendError::TxRejected(_))),
        "unexpected error: {err:?}"
    );

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.vtxos.len(), 1);
    assert_eq!(details.vtxos[0].outpoint, bound_outpoint);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
    assert!(details
        .vtxos
        .iter()
        .all(|v| v.outpoint != replacement.outpoint));
}

#[tokio::test]
async fn expired_recovery_session_records_late_funding_without_binding() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 20_000, &[10_000, 10_000], 144, 1_700_001_000).await;
    let vtxo_id = h
        .store
        .list_session_vtxos(&session.session_id, Some(VtxoStatus::Available))
        .await
        .unwrap()[0]
        .vtxo_id
        .clone();
    h.advance(144, 56_400);
    h.manager
        .recover_expired_vtxo(
            &session.session_id,
            &vtxo_id,
            h.treasury.clone(),
            500,
            "late-expired-recovery".to_string(),
        )
        .await
        .unwrap();
    let before = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(before.session.status, SessionStatus::ExpiredRecovery);

    let late = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        30_000,
        session.policy_lock.canonical_lock_hex(),
        900_000,
    );
    let err = h
        .manager
        .sync_session(&session.session_id)
        .await
        .unwrap_err();
    assert!(matches!(err, VtxorunError::InvalidRequest(_)));

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::ExpiredRecovery);
    assert_eq!(details.vtxos.len(), 2);
    assert_eq!(details.late_vtxos.len(), 1);
    assert_eq!(details.late_vtxos[0].outpoint, late.outpoint);
    assert!(details.vtxos.iter().all(|v| v.outpoint != late.outpoint));
}

#[tokio::test]
async fn binding_rejects_outpoints_in_active_spend_or_sweep_states() {
    let h = setup_harness().await;
    let session_a = h
        .create_session_with_treasury(pending_session_command(&h, 30_000, 1_700_010_000))
        .await
        .unwrap();
    let session_b = h
        .create_session_with_treasury(pending_session_command(&h, 30_000, 1_700_010_000))
        .await
        .unwrap();
    let _funding_a = h
        .manager
        .session_funding_address(&session_a.session_id)
        .await
        .unwrap();
    let funding_b = h
        .manager
        .session_funding_address(&session_b.session_id)
        .await
        .unwrap();
    let lock_a = session_a.policy_lock.canonical_lock_hex();
    let lock_b = session_b.policy_lock.canonical_lock_hex();
    let statuses = [
        VtxoStatus::Reserved,
        VtxoStatus::SpentOffchain,
        VtxoStatus::Sweeping,
    ];
    for (idx, status) in statuses.into_iter().enumerate() {
        let outpoint: OutPoint = format!("{:064x}:0", 0xabc0u32 + idx as u32)
            .parse()
            .unwrap();
        let record = vtxorun_core::VtxoRecord {
            vtxo_id: vtxorun_core::VtxoId::new(),
            session_id: session_a.session_id.clone(),
            outpoint,
            amount_sats: 1_000,
            status,
            policy_lock_hex: lock_a.clone(),
            anchor_height: 850_000,
            expiry_height: 900_000,
            exit_depth: 0,
            reserved_by_decision_id: None,
            spent_by_txid: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        };
        h.store.insert_vtxo(record).await.unwrap();
        let candidate = DiscoveredVtxo {
            outpoint,
            amount_sats: 1_000,
            policy_lock_hex: lock_b.clone(),
            anchor_height: 850_000,
            expiry_height: 900_000,
            exit_depth: 0,
            user_pubkey: funding_b.user_pubkey,
        };
        let err = h
            .store
            .bind_pending_funding_vtxos(
                &session_b.session_id,
                &funding_b.user_pubkey,
                &lock_b,
                vec![candidate],
                1_700_000_001,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, VtxorunError::InvalidRequest(_)),
            "cross-session status {status} should reject binding: {err:?}"
        );
    }
}
#[tokio::test]
async fn expired_active_session_records_late_funding_then_returns_session_expired() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 20_000, &[10_000], 144, 1_700_001_000).await;
    let funding = h
        .manager
        .session_funding_address(&session.session_id)
        .await
        .unwrap();
    let lock_hex = session.policy_lock.canonical_lock_hex();
    let late = h.backend.fund_session_vtxo(
        session.session_id.clone(),
        15_000,
        lock_hex,
        900_000,
    );

    h.advance(0, 1_001);
    let err = h
        .manager
        .sync_session(&session.session_id)
        .await
        .unwrap_err();
    assert!(
        matches!(err, VtxorunError::Policy(PolicyError::SessionExpired(..))),
        "unexpected error: {err:?}"
    );

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.status, SessionStatus::Active);
    assert_eq!(details.session.reserved_sats, 0);
    assert_eq!(details.vtxos.len(), 1);
    assert_eq!(details.late_vtxos.len(), 1);
    assert_eq!(details.late_vtxos[0].outpoint, late.outpoint);
    assert_eq!(details.late_vtxos[0].address, funding.address);
    assert!(details.late_vtxos[0].reason.contains("SESSION_EXPIRED_UNASSIGNED"));
    assert!(details.vtxos.iter().all(|v| v.outpoint != late.outpoint));

    let spend_err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "expired-active-spend".to_string(),
            destination: h.payee_ok.clone(),
            amount_sats: 1_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(spend_err, VtxorunError::Policy(PolicyError::SessionExpired(..))),
        "unexpected spend error: {spend_err:?}"
    );
    assert_eq!(h.backend.spent_outpoints(), Vec::<OutPoint>::new());
}

#[tokio::test]
async fn terminal_and_expired_sessions_do_not_allocate_funding_addresses() {
    let h = setup_harness().await;
    let allocations_before = h.backend.allocated_key_index_count();

    let closed_session = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
        .await
        .unwrap();
    h.manager
        .close_session(&closed_session.session_id)
        .await
        .unwrap();
    let sync_err = h
        .manager
        .sync_session(&closed_session.session_id)
        .await
        .unwrap_err();
    assert!(matches!(sync_err, VtxorunError::InvalidRequest(_)));
    let addr_err = h
        .manager
        .session_funding_address(&closed_session.session_id)
        .await
        .unwrap_err();
    assert!(matches!(addr_err, VtxorunError::InvalidRequest(_)));
    assert!(h
        .store
        .get_session_funding(&closed_session.session_id)
        .await
        .unwrap()
        .is_none());
    assert!(h
        .backend
        .funding_address_for_session(&closed_session.session_id)
        .is_none());
    assert_eq!(h.backend.allocated_key_index_count(), allocations_before);

    let expired_session = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_001_000))
        .await
        .unwrap();
    h.advance(0, 1_001);
    let sync_err = h
        .manager
        .sync_session(&expired_session.session_id)
        .await
        .unwrap_err();
    assert!(
        matches!(sync_err, VtxorunError::Policy(PolicyError::SessionExpired(..))),
        "unexpected error: {sync_err:?}"
    );
    let addr_err = h
        .manager
        .session_funding_address(&expired_session.session_id)
        .await
        .unwrap_err();
    assert!(
        matches!(addr_err, VtxorunError::Policy(PolicyError::SessionExpired(..))),
        "unexpected error: {addr_err:?}"
    );
    assert!(h
        .store
        .get_session_funding(&expired_session.session_id)
        .await
        .unwrap()
        .is_none());
    assert!(h
        .backend
        .funding_address_for_session(&expired_session.session_id)
        .is_none());
    assert_eq!(h.backend.allocated_key_index_count(), allocations_before);
}

#[tokio::test]
async fn same_session_reserved_and_spent_outpoints_are_skipped_by_sync() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 30_000, &[10_000], 144, 1_700_010_000).await;
    let funding = h
        .manager
        .session_funding_address(&session.session_id)
        .await
        .unwrap();
    let lock_hex = session.policy_lock.canonical_lock_hex();

    for (idx, status) in [VtxoStatus::Reserved, VtxoStatus::SpentOffchain]
        .into_iter()
        .enumerate()
    {
        let amount = 4_000 + idx as u64 * 1_000;
        let wallet_vtxo = h.backend.fund_wallet_vtxo(
            Some(session.session_id.clone()),
            Some(funding.address.clone()),
            funding.user_pubkey,
            amount,
            lock_hex.clone(),
            900_000,
            0,
        );
        let record = vtxorun_core::VtxoRecord {
            vtxo_id: vtxorun_core::VtxoId::new(),
            session_id: session.session_id.clone(),
            outpoint: wallet_vtxo.outpoint,
            amount_sats: amount,
            status,
            policy_lock_hex: lock_hex.clone(),
            anchor_height: wallet_vtxo.anchor_height,
            expiry_height: wallet_vtxo.expiry_height,
            exit_depth: wallet_vtxo.exit_depth,
            reserved_by_decision_id: None,
            spent_by_txid: None,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        };
        h.store.insert_vtxo(record).await.unwrap();
    }

    let synced = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::Active);
    assert_eq!(synced.vtxos.len(), 3);
    assert!(synced.late_vtxos.is_empty());
    assert_eq!(
        synced
            .vtxos
            .iter()
            .filter(|v| v.status == VtxoStatus::Reserved)
            .count(),
        1
    );
    assert_eq!(
        synced
            .vtxos
            .iter()
            .filter(|v| v.status == VtxoStatus::SpentOffchain)
            .count(),
        1
    );
}

#[tokio::test]
async fn legacy_pending_session_is_rejected_without_allocation_or_binding_funds() {
    let h = setup_harness().await;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let db_path = std::env::temp_dir().join(format!(
        "vtxorun-legacy-funding-{}-{nonce}.sqlite",
        std::process::id()
    ));
    let db_str = db_path.to_string_lossy().to_string();
    let treasury = derive_treasury(
        h.agent_recovery_pk,
        h.recovery_pk,
        144,
        bitcoin::Network::Signet,
    )
    .unwrap();
    let policy_lock = PolicyLock {
        agent_pubkey: h.agent_pk,
        policy_pubkey: h.policy_pk,
        recovery_pubkey: h.recovery_pk,
        csv_delay_blocks: 144,
    };
    let lock_hex = policy_lock.canonical_lock_hex();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(INIT_MIGRATION_SQL).unwrap();
        conn.execute_batch(SESSION_SCOPED_IDEMPOTENCY_MIGRATION_SQL).unwrap();
        conn.execute_batch(RECOVERY_INTENTS_MIGRATION_SQL).unwrap();
        conn.execute_batch(SESSION_TREASURY_MIGRATION_SQL).unwrap();
        conn.execute(
            "INSERT INTO sessions (
                session_id, status, agent_pubkey, policy_pubkey, recovery_pubkey,
                treasury_destination, policy_lock_hex, csv_delay_blocks,
                cap_sats, spent_sats, reserved_sats, allowlist_json,
                expires_at, created_at, updated_at
            ) VALUES ('legacy-pending', 'PENDING_FUNDING', ?1, ?2, ?3, ?4, ?5,
                      144, 50000, 0, 0, '[\"ark1allowlistedpayee000000000000000\"]',
                      1700010000, 1700000000, 1700000000)",
            rusqlite::params![
                h.agent_pk.to_string(),
                h.policy_pk.to_string(),
                h.recovery_pk.to_string(),
                treasury.treasury_address,
                lock_hex,
            ],
        )
        .unwrap();
    }

    let store = Arc::new(SqliteStore::open(db_str.as_str()).unwrap());
    store.migrate().await.unwrap();
    let legacy_id = SessionId("legacy-pending".to_string());
    assert!(store.is_legacy_session(&legacy_id).await.unwrap());

    let manager = Arc::new(SessionManager::new_with_clock(
        store.clone(),
        h.signer.clone(),
        h.backend.clone(),
        h.clock.clone(),
    ));
    let secp = Secp256k1::new();
    let other_pk = PublicKey::from_secret_key(
        &secp,
        &SecretKey::from_slice(&[0x66; 32]).unwrap(),
    );
    // Simulate wallet funds that arrived for the legacy session before the migration.
    let legacy_funds = h.backend.fund_wallet_vtxo(
        None,
        Some("ark1legacy-unbound-address".to_string()),
        other_pk,
        10_000,
        lock_hex,
        900_000,
        0,
    );
    let allocations_before = h.backend.allocated_key_index_count();

    let sync_err = manager.sync_session(&legacy_id).await.unwrap_err();
    match sync_err {
        VtxorunError::InvalidRequest(message) => {
            assert!(message.contains("legacy"), "{message}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let addr_err = manager.session_funding_address(&legacy_id).await.unwrap_err();
    assert!(matches!(addr_err, VtxorunError::InvalidRequest(_)));

    assert_eq!(h.backend.allocated_key_index_count(), allocations_before);
    assert!(h
        .backend
        .funding_address_for_session(&legacy_id)
        .is_none());
    assert!(store.get_session_funding(&legacy_id).await.unwrap().is_none());
    assert!(store.list_session_vtxos(&legacy_id, None).await.unwrap().is_empty());
    assert!(store
        .list_unassigned_funding(Some(&legacy_id))
        .await
        .unwrap()
        .is_empty());
    assert!(h.backend.spent_outpoints().is_empty());
    assert!(h
        .backend
        .list_wallet_outpoints()
        .await
        .unwrap()
        .unwrap()
        .contains(&legacy_funds.outpoint));

    drop(manager);
    drop(store);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{db_str}-wal"));
    let _ = std::fs::remove_file(format!("{db_str}-shm"));
}

#[tokio::test]
async fn pending_refresh_candidate_is_late_unassigned_not_bound() {
    let h = setup_harness().await;
    let session = h
        .create_session_with_treasury(pending_session_command(&h, 10_000, 1_700_010_000))
        .await
        .unwrap();
    let lock_hex = session.policy_lock.canonical_lock_hex();
    let candidate = h
        .backend
        .fund_session_vtxo(session.session_id.clone(), 10_000, lock_hex, 900_000);
    let conflict = h.backend.mark_pending_refresh_input(
        candidate.outpoint,
        Some("15".to_string()),
        Some("15".to_string()),
        Some("delegated-pending".to_string()),
    );

    let synced = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(synced.session.status, SessionStatus::PendingFunding);
    assert!(synced.vtxos.is_empty());
    assert_eq!(synced.late_vtxos.len(), 1);
    assert_eq!(synced.late_vtxos[0].outpoint, candidate.outpoint);
    assert_eq!(synced.late_vtxos[0].reason, "PENDING_REFRESH_ROUND");
    assert_eq!(synced.pending_refresh_vtxos, vec![candidate.outpoint]);
    assert_eq!(synced.refresh_conflicts, vec![conflict.clone()]);
    // Observation only: the pending round is still present and untouched.
    assert_eq!(h.backend.pending_refresh_conflicts(), vec![conflict]);
}

#[tokio::test]
async fn bound_vtxo_pending_refresh_conflict_returns_409_and_preserves_state() {
    let h = setup_harness().await;
    let session = create_funded_session(&h, 20_000, &[10_000], 144, 1_700_010_000).await;
    let app = router(h.manager.clone());
    let before = h.manager.get_session(&session.session_id).await.unwrap();
    let bound = before.vtxos[0].clone();
    let conflict = h.backend.mark_pending_refresh_input(
        bound.outpoint,
        Some("15".to_string()),
        Some("15".to_string()),
        Some("delegated-pending".to_string()),
    );

    let sync_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/sync", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), StatusCode::CONFLICT);
    let sync_bytes = axum::body::to_bytes(sync_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let sync_text = String::from_utf8_lossy(&sync_bytes);
    assert!(sync_text.contains("pending refresh round"), "{sync_text}");

    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/v1/sessions/{}", session.session_id))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_bytes = axum::body::to_bytes(get_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let details: SessionDetails = serde_json::from_slice(&get_bytes).unwrap();
    assert_eq!(details.session.status, SessionStatus::Active);
    assert_eq!(details.vtxos.len(), 1);
    assert_eq!(details.vtxos[0].outpoint, bound.outpoint);
    assert_eq!(details.vtxos[0].status, VtxoStatus::Available);
    assert_eq!(details.pending_refresh_vtxos, vec![bound.outpoint]);
    assert_eq!(details.refresh_conflicts, vec![conflict.clone()]);

    let signature = h.sign_spend(
        &session.session_id,
        &h.payee_ok,
        4_000,
        0,
        "pending-refresh-spend",
        None,
    );
    let spend_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/sessions/{}/spend", session.session_id))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "idempotency_key": "pending-refresh-spend",
                        "destination": h.payee_ok.0,
                        "amount_sats": 4_000,
                        "fee_sats": 0,
                        "agent_signature_hex": signature
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spend_resp.status(), StatusCode::CONFLICT);
    let spend_bytes = axum::body::to_bytes(spend_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let spend_text = String::from_utf8_lossy(&spend_bytes);
    assert!(spend_text.contains("pending refresh round"), "{spend_text}");

    let after = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after.session.spent_sats, 0);
    assert_eq!(after.session.reserved_sats, 0);
    assert_eq!(after.vtxos, before.vtxos);
    assert_eq!(after.refresh_conflicts, vec![conflict.clone()]);
    assert_eq!(h.backend.pending_refresh_conflicts(), vec![conflict]);
    assert!(h.backend.spent_outpoints().is_empty());
}
