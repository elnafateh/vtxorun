use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use serde_json::json;
use tower::ServiceExt;
use vtxorun_core::{
    compute_recovery_intent_digest, compute_spend_intent_digest, derive_treasury,
    CosignRoundTreeRequest, Destination, ExitFloorPolicy, ForfeitTxSpec, InProcessPolicySigner,
    MockWalletProvider, PolicyError, PolicyLock, PolicySigner, RecoveryMode, RecoveryStatus,
    ReplacementRoundProof, RoundId, RoundTreeLeaf, Session, SessionId, SessionStatus,
    SessionWalletProvider, SignForfeitTxRequest, VtxoId, VtxoRecord, VtxoStatus, VtxorunError,
};
use vtxorun_server::{
    router, AuthorizeSpendCommand, Clock, CreateSessionCommand, RecoverSessionCommand,
    RecoverySweepAuthorization, SessionDetails, SessionFundingAddressResponse, SessionManager,
    SpendAuthorization,
};
use vtxorun_store::{SessionStore, SqliteStore};

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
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
    payee: Destination,
    other_payee: Destination,
}

impl TestHarness {
    async fn new() -> Self {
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
            SessionManager::new(store.clone(), signer.clone(), provider.clone())
                .with_clock(clock.clone()),
        );
        Self {
            manager,
            store,
            signer,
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
            payee: Destination("tark1allowlistedpayee0000000000000000".to_string()),
            other_payee: Destination("tark1unlistedpayee000000000000000000".to_string()),
        }
    }

    fn policy_lock(&self, csv_delay_blocks: u32) -> PolicyLock {
        PolicyLock {
            agent_pubkey: self.agent_pk,
            policy_pubkey: self.policy_pk,
            recovery_pubkey: self.recovery_pk,
            csv_delay_blocks,
        }
    }

    fn advance(&self, blocks: u32, seconds: i64) {
        self.provider.advance_blocks(blocks, seconds);
        self.clock.advance(seconds);
    }

    fn sign_digest(&self, secret: &SecretKey, digest: [u8; 32]) -> String {
        let keypair = Keypair::from_secret_key(&self.secp, secret);
        let sig = self
            .secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        hex_bytes(sig.as_ref())
    }

    fn sign_spend(
        &self,
        session_id: &SessionId,
        destination: &Destination,
        amount_sats: u64,
        idempotency_key: &str,
        allow_dust_change: bool,
    ) -> String {
        let digest = compute_spend_intent_digest(
            session_id,
            destination,
            amount_sats,
            idempotency_key,
            allow_dust_change,
        );
        self.sign_digest(&self.agent_sk, digest)
    }

    fn sign_recovery(
        &self,
        session: &Session,
        mode: RecoveryMode,
        fee_rate_sat_vb: Option<u64>,
        idempotency_key: &str,
    ) -> String {
        let digest = compute_recovery_intent_digest(
            &session.session_id,
            &Destination(session.treasury_address.clone()),
            mode,
            fee_rate_sat_vb,
            idempotency_key,
        );
        self.sign_digest(&self.agent_recovery_sk, digest)
    }

    async fn create_session(&self, cap_sats: u64, expires_at: i64) -> Session {
        self.manager
            .create_session_idempotent_with_treasury(
                CreateSessionCommand {
                    policy_lock: self.policy_lock(144),
                    treasury_destination: Destination(String::new()),
                    cap_sats,
                    allowlisted_destinations: vec![self.payee.clone()],
                    expires_at,
                },
                None,
                None,
                Some(self.agent_recovery_pk),
                Some(self.recovery_pk),
                Some(144),
            )
            .await
            .unwrap()
    }

    async fn create_funded_session(
        &self,
        cap_sats: u64,
        funded_sats: u64,
        expires_at: i64,
    ) -> Session {
        let session = self.create_session(cap_sats, expires_at).await;
        self.provider
            .fund_spendable(&session.session_id, funded_sats, 900_000);
        let details = self.manager.sync_session(&session.session_id).await.unwrap();
        assert_eq!(details.session.status, SessionStatus::Active);
        details.session
    }
}

async fn json_request(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    let req = match body {
        Some(v) => builder.body(Body::from(v.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    (status, val)
}

#[tokio::test]
async fn adversarial_1_overspend_cap_by_1_sat_rejected_without_mutating_spent_sats() {
    let h = TestHarness::new().await;
    let session = h.create_funded_session(10_000, 15_000, 1_700_010_000).await;

    let first = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "spend-1".to_string(),
            destination: h.payee.clone(),
            amount_sats: 6_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(first.requested_sats, 6_000);

    let err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "spend-overshoot".to_string(),
            destination: h.payee.clone(),
            amount_sats: 4_001,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        VtxorunError::Policy(PolicyError::CapExceeded { .. })
    ));

    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 6_000);
    assert_eq!(details.session.reserved_sats, 0);
    assert_eq!(details.balance.remaining_cap_sats, 4_000);
    assert_eq!(details.balance.spendable_sats, 9_000);
    assert_eq!(details.balance.effective_spendable_sats, 4_000);
    assert_eq!(details.balance.excess_above_cap_sats, 5_000);
}

#[tokio::test]
async fn adversarial_2_non_allowlisted_payee_is_rejected() {
    let h = TestHarness::new().await;
    let session = h.create_funded_session(10_000, 10_000, 1_700_010_000).await;

    let err = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "bad-dest".to_string(),
            destination: h.other_payee.clone(),
            amount_sats: 2_000,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        VtxorunError::Policy(PolicyError::DestinationNotAllowlisted(_))
    ));
}

#[tokio::test]
async fn adversarial_3_idempotency_replay_and_conflict_and_session_scoping() {
    let h = TestHarness::new().await;
    let s1 = h.create_funded_session(10_000, 10_000, 1_700_010_000).await;
    let s2 = h.create_funded_session(10_000, 10_000, 1_700_010_000).await;

    let cmd = AuthorizeSpendCommand {
        session_id: s1.session_id.clone(),
        idempotency_key: "shared-key".to_string(),
        destination: h.payee.clone(),
        amount_sats: 2_000,
        allow_dust_change: false,
    };
    let a1 = h.manager.authorize_spend(cmd.clone()).await.unwrap();
    assert!(!a1.replayed);

    let replay = h.manager.authorize_spend(cmd).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.decision_id, a1.decision_id);
    assert_eq!(replay.arkoor_txid, a1.arkoor_txid);

    // Same key on s1 with different amount -> conflict.
    let conflict = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s1.session_id.clone(),
            idempotency_key: "shared-key".to_string(),
            destination: h.payee.clone(),
            amount_sats: 2_500,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict, VtxorunError::IdempotencyConflict(_)));

    // Same key on s2 succeeds independently.
    let a2 = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s2.session_id.clone(),
            idempotency_key: "shared-key".to_string(),
            destination: h.payee.clone(),
            amount_sats: 3_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert!(!a2.replayed);
    assert_eq!(
        h.manager.get_session(&s1.session_id).await.unwrap().session.spent_sats,
        2_000
    );
    assert_eq!(
        h.manager.get_session(&s2.session_id).await.unwrap().session.spent_sats,
        3_000
    );
}

#[tokio::test]
async fn adversarial_4_concurrent_spends_cannot_race_or_overspend_cap() {
    let h = TestHarness::new().await;
    let session = h.create_funded_session(5_000, 10_000, 1_700_010_000).await;

    let mut handles = Vec::new();
    for i in 0..8 {
        let mgr = h.manager.clone();
        let sid = session.session_id.clone();
        let payee = h.payee.clone();
        handles.push(tokio::spawn(async move {
            mgr.authorize_spend(AuthorizeSpendCommand {
                session_id: sid,
                idempotency_key: format!("race-{i}"),
                destination: payee,
                amount_sats: 2_000,
                allow_dust_change: false,
            })
            .await
        }));
    }

    let mut ok_count = 0usize;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            ok_count += 1;
        }
    }
    assert_eq!(ok_count, 2, "cap of 5000 allows at most two 2000-sat spends");
    let after = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after.session.spent_sats, 4_000);
    assert_eq!(after.session.reserved_sats, 0);
}

#[tokio::test]
async fn adversarial_5_bark_refresh_pubkey_rotation_and_consolidation_preserve_session_binding() {
    let h = TestHarness::new().await;
    let session = h.create_session(50_000, 1_700_100_000).await;

    // Fund with two separate vTXOs.
    let op1 = h.provider.fund_spendable(&session.session_id, 12_000, 860_000);
    let op2 = h.provider.fund_spendable(&session.session_id, 8_000, 860_005);
    let before = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(before.session.status, SessionStatus::Active);
    assert_eq!(before.balance.spendable_sats, 20_000);
    assert_eq!(before.vtxos.len(), 2);
    let old_pubkeys: Vec<String> = before
        .vtxos
        .iter()
        .map(|v| v.user_pubkey_hex.clone())
        .collect();

    // Simulate a Bark online/offline refresh round:
    // 1) Round pending: balance moves to pending_in_round, spendable drops to 0.
    let round_id = h.provider.start_pending_refresh_round(
        &session.session_id,
        "delegated-pending",
        Some(859_976),
        200,
    );
    let during_round = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(during_round.balance.spendable_sats, 0);
    assert_eq!(during_round.balance.pending_sats, 20_000);
    assert_eq!(during_round.balance.effective_spendable_sats, 0);
    assert_eq!(during_round.pending_rounds.len(), 1);
    assert_eq!(during_round.pending_rounds[0].round_id, round_id);

    // Spend during pending round fails closed without poisoning idempotency key.
    let blocked = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "spend-after-refresh".to_string(),
            destination: h.payee.clone(),
            amount_sats: 15_000,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        blocked,
        VtxorunError::InsufficientSpendableBalance {
            available_sats: 0,
            required_sats: 15_000
        }
    ));

    // 2) Round completes: both vTXOs consolidated into ONE new vTXO with a brand-new synthetic pubkey!
    let (new_op, new_pk) = h
        .provider
        .complete_pending_refresh_rounds(&session.session_id, 900_000)
        .unwrap();
    assert_ne!(new_op, op1);
    assert_ne!(new_op, op2);
    assert!(!old_pubkeys.contains(&new_pk.to_string()));

    let after_refresh = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(after_refresh.vtxos.len(), 1);
    assert_eq!(after_refresh.vtxos[0].outpoint, new_op);
    assert_eq!(after_refresh.vtxos[0].user_pubkey_hex, new_pk.to_string());
    // Refresh fee (200 sats) lowers spendable balance to 19_800 but leaves spent_sats = 0.
    assert_eq!(after_refresh.balance.spendable_sats, 19_800);
    assert_eq!(after_refresh.session.spent_sats, 0);
    assert!(after_refresh.pending_rounds.is_empty());

    // Retrying the exact same idempotency key now succeeds seamlessly against the rotated vTXO!
    let auth = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "spend-after-refresh".to_string(),
            destination: h.payee.clone(),
            amount_sats: 15_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(auth.requested_sats, 15_000);
    assert_eq!(auth.change_sats, 4_800);
    assert_eq!(
        h.manager
            .get_session(&session.session_id)
            .await
            .unwrap()
            .session
            .spent_sats,
        15_000
    );
}

#[tokio::test]
async fn adversarial_6_pessimistic_topups_pending_boards_excess_cap_and_non_active_isolation() {
    let h = TestHarness::new().await;
    let session = h.create_session(10_000, 1_700_100_000).await;

    // 1. Unconfirmed pending board NEVER activates PENDING_FUNDING and is NOT spendable.
    h.provider
        .fund_pending_board(&session.session_id, 6_000, 900_000);
    let pending = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(pending.session.status, SessionStatus::PendingFunding);
    assert_eq!(pending.balance.spendable_sats, 0);
    assert_eq!(pending.balance.pending_sats, 6_000);
    assert_eq!(pending.balance.effective_spendable_sats, 0);

    // 2. Confirm board -> activates session with 6_000 spendable.
    h.provider.confirm_pending_boards(&session.session_id);
    let active = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(active.session.status, SessionStatus::Active);
    assert_eq!(active.balance.spendable_sats, 6_000);
    assert_eq!(active.balance.effective_spendable_sats, 6_000);

    // 3. Spend 5_000 (remaining_cap = 5_000, spendable = 1_000).
    h.manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "s1".to_string(),
            destination: h.payee.clone(),
            amount_sats: 5_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();

    // 4. Confirmed top-up of 7_000 during ACTIVE -> spendable = 8_000, remaining_cap stays 5_000!
    //    cap_sats is NEVER raised; excess_above_cap_sats = 3_000.
    h.provider
        .fund_spendable(&session.session_id, 7_000, 900_000);
    let topped_up = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(topped_up.session.cap_sats, 10_000);
    assert_eq!(topped_up.balance.spendable_sats, 8_000);
    assert_eq!(topped_up.balance.remaining_cap_sats, 5_000);
    assert_eq!(topped_up.balance.effective_spendable_sats, 5_000);
    assert_eq!(topped_up.balance.excess_above_cap_sats, 3_000);

    // Multi-input spend of 5_000 (hits cap exactly) succeeds across change + top-up!
    let spend2 = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "s2".to_string(),
            destination: h.payee.clone(),
            amount_sats: 5_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(spend2.requested_sats, 5_000);

    // 5. Pause session and top up 4_000 more -> stays PAUSED, effective_spendable == 0.
    let paused = h.manager.pause_session(&session.session_id).await.unwrap();
    assert_eq!(paused.status, SessionStatus::Paused);
    h.provider
        .fund_spendable(&session.session_id, 4_000, 900_000);
    let paused_details = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(paused_details.session.status, SessionStatus::Paused);
    assert_eq!(paused_details.balance.effective_spendable_sats, 0);
    assert_eq!(paused_details.balance.total_sats, 7_000);

    // 6. Close session -> recover drains all 7_000 excess/paused sats strictly to treasury!
    h.manager.close_session(&session.session_id).await.unwrap();
    let rec = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: None,
            idempotency_key: "drain-excess".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(rec.status, RecoveryStatus::Settled);
    assert_eq!(rec.swept_amount_sats, 7_000);
    assert_eq!(rec.remaining_balance_sats, 0);
    assert!(!h.provider.is_wallet_open(&session.session_id));

    // 7. Late top-up after CLOSED never reactivates session, but CAN be swept to treasury!
    h.provider
        .fund_spendable(&session.session_id, 2_500, 900_000);
    let late = h.manager.sync_session(&session.session_id).await.unwrap();
    assert_eq!(late.session.status, SessionStatus::Closed);
    assert_eq!(late.balance.effective_spendable_sats, 0);
    assert_eq!(late.balance.total_sats, 2_500);

    let late_rec = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::CooperativeOffboard,
            fee_rate_sat_vb: None,
            idempotency_key: "drain-late-topup".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(late_rec.status, RecoveryStatus::Settled);
    assert_eq!(late_rec.swept_amount_sats, 2_500);
    assert!(!h.provider.is_wallet_open(&session.session_id));
}

#[tokio::test]
async fn adversarial_7_crash_recovery_reconciles_committed_and_aborted_inflight_spends() {
    let h = TestHarness::new().await;
    let s_committed = h.create_funded_session(10_000, 10_000, 1_700_100_000).await;
    let s_aborted = h.create_funded_session(10_000, 10_000, 1_700_100_000).await;

    // Case A: Crash AFTER Bark sent arkoor, BEFORE SQLite commit_spend_decision.
    let req_hash_a = vtxorun_core::compute_spend_intent_digest_hex(
        &s_committed.session_id,
        &h.payee,
        3_000,
        "crash-after-send",
        false,
    );
    h.store
        .reserve_spend_or_replay(
            &s_committed.session_id,
            "crash-after-send",
            &req_hash_a,
            &h.payee,
            3_000,
            None,
            1_700_000_000,
        )
        .await
        .unwrap();
    // Bark completed the movement before crash:
    h.provider
        .inject_completed_arkoor_movement(&s_committed.session_id, &h.payee, 3_000);

    // Case B: Crash BEFORE Bark sent arkoor (reservation orphaned in SQLite).
    let req_hash_b = vtxorun_core::compute_spend_intent_digest_hex(
        &s_aborted.session_id,
        &h.payee,
        4_000,
        "crash-before-send",
        false,
    );
    h.store
        .reserve_spend_or_replay(
            &s_aborted.session_id,
            "crash-before-send",
            &req_hash_b,
            &h.payee,
            4_000,
            None,
            1_700_000_000,
        )
        .await
        .unwrap();

    // Startup reconciliation fixes both sessions cleanly.
    h.manager.reconcile_on_startup().await.unwrap();

    let after_a = h.manager.get_session(&s_committed.session_id).await.unwrap();
    assert_eq!(after_a.session.spent_sats, 3_000);
    assert_eq!(after_a.session.reserved_sats, 0);
    // Retrying crash-after-send replays without double-spending!
    let replay_a = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s_committed.session_id.clone(),
            idempotency_key: "crash-after-send".to_string(),
            destination: h.payee.clone(),
            amount_sats: 3_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert!(replay_a.replayed);
    assert_eq!(
        h.manager
            .get_session(&s_committed.session_id)
            .await
            .unwrap()
            .balance
            .spendable_sats,
        7_000
    );

    let after_b = h.manager.get_session(&s_aborted.session_id).await.unwrap();
    assert_eq!(after_b.session.spent_sats, 0);
    assert_eq!(after_b.session.reserved_sats, 0);
    // Retrying crash-before-send executes cleanly once.
    let fresh_b = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s_aborted.session_id.clone(),
            idempotency_key: "crash-before-send".to_string(),
            destination: h.payee.clone(),
            amount_sats: 4_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert!(!fresh_b.replayed);
    assert_eq!(
        h.manager
            .get_session(&s_aborted.session_id)
            .await
            .unwrap()
            .session
            .spent_sats,
        4_000
    );
}

#[tokio::test]
async fn adversarial_8_auto_recovery_fallback_to_maturing_unilateral_exit_and_unload() {
    let h = TestHarness::new().await;
    let session = h.create_funded_session(10_000, 10_000, 1_700_001_000).await;

    // Simulate ASP offline for offboard and 6-block unilateral exit maturation.
    h.provider.set_offboard_unavailable(&session.session_id, true);
    h.provider
        .set_unilateral_exit_delay_blocks(&session.session_id, 6);

    // Before expiry -> rejected.
    let early = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "early".to_string(),
        })
        .await
        .unwrap_err();
    assert!(matches!(early, VtxorunError::InvalidRequest(_)));

    // Expire session.
    h.advance(1, 2_000);

    // 1st attempt: falls back to UNILATERAL_EXIT, starts exit, returns EXITING / exit_maturing=true.
    let step1 = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-auto-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(step1.mode_used, RecoveryMode::UnilateralExit);
    assert_eq!(step1.status, RecoveryStatus::Exiting);
    assert!(step1.exit_maturing);
    assert_eq!(step1.remaining_balance_sats, 10_000);

    // Conflicting idempotency key while exit is in flight is rejected!
    let conflict = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-auto-other".to_string(),
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict, VtxorunError::IdempotencyConflict(_)));

    // Advance 6 blocks so unilateral exit becomes claimable.
    h.advance(6, 3_600);
    let step2 = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-auto-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(step2.status, RecoveryStatus::Settled);
    assert!(!step2.exit_maturing);
    assert_eq!(step2.swept_amount_sats, 10_000);
    assert_eq!(step2.remaining_balance_sats, 0);
    assert!(!step2.sweep_txid.is_empty());

    // Closed + empty wallet is automatically unloaded.
    assert!(!h.provider.is_wallet_open(&session.session_id));

    // Replay returns cached SETTLED authorization without sweeping again.
    let replay = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-auto-1".to_string(),
        })
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.sweep_txid, step2.sweep_txid);
    assert_eq!(h.provider.swept_txids(&session.session_id).len(), 1);
}

#[tokio::test]
async fn adversarial_9_dynamic_exit_floor_and_dust_change_opt_in() {
    let h = TestHarness::new().await;
    h.provider.set_l1_fee_rate(4); // 250 * 4 * 1.5 = 1500 sats floor
    let session = h.create_funded_session(10_000, 2_000, 1_700_010_000).await;

    // Payment below exit floor (1_499 < 1_500) rejected even with allow_dust_change.
    let too_small = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "dust-pay".to_string(),
            destination: h.payee.clone(),
            amount_sats: 1_499,
            allow_dust_change: true,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        too_small,
        VtxorunError::Policy(PolicyError::BelowExitFloor {
            amount_sats: 1_499,
            exit_floor_sats: 1_500
        })
    ));

    // Residual change of 500 sats (< 1_500 floor) blocked by default.
    let blocked_change = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "dust-change-blocked".to_string(),
            destination: h.payee.clone(),
            amount_sats: 1_500,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        blocked_change,
        VtxorunError::Policy(PolicyError::BelowExitFloor {
            amount_sats: 500,
            exit_floor_sats: 1_500
        })
    ));

    // Opting in succeeds and persists DustChangeWarning.
    let allowed = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "dust-change-allowed".to_string(),
            destination: h.payee.clone(),
            amount_sats: 1_500,
            allow_dust_change: true,
        })
        .await
        .unwrap();
    assert!(allowed.allow_dust_change);
    assert!(allowed.change_below_exit_floor);
    let warning = allowed.dust_change_warning.expect("warning must be present");
    assert_eq!(warning.remaining_sats, 500);
    assert_eq!(warning.exit_floor_sats, 1_500);
}

#[tokio::test]
async fn adversarial_10_policy_signer_forfeit_requires_verified_replacement_round() {
    let h = TestHarness::new().await;
    let session = h.create_funded_session(50_000, 50_000, 1_700_010_000).await;
    let lock_hex = session.policy_lock.canonical_lock_hex();
    let vtxo = VtxoRecord {
        vtxo_id: VtxoId::new(),
        session_id: session.session_id.clone(),
        outpoint: format!("{}:0", "11".repeat(32)).parse().unwrap(),
        amount_sats: 20_000,
        status: VtxoStatus::Available,
        policy_lock_hex: lock_hex.clone(),
        anchor_height: 850_000,
        expiry_height: 900_000,
        exit_depth: 0,
        reserved_by_decision_id: None,
        spent_by_txid: None,
        created_at: 1_700_000_000,
        updated_at: 1_700_000_000,
    };
    let connector: bitcoin::OutPoint = format!("{}:1", "22".repeat(32)).parse().unwrap();

    // Unpaired forfeit must be refused.
    let refused = h
        .signer
        .sign_forfeit_tx(&SignForfeitTxRequest {
            session: session.clone(),
            forfeited_vtxo: vtxo.clone(),
            forfeit_tx: ForfeitTxSpec {
                connector_outpoint: connector,
                forfeit_amount_sats: 20_000,
                asp_destination: Destination("asp".to_string()),
            },
            replacement_proof: None,
            max_allowed_round_fee_sats: 500,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        refused,
        PolicyError::MissingOrInvalidReplacementProof(_)
    ));

    // Cosign valid round tree, then forfeit with verified cosignature succeeds.
    let leaf = RoundTreeLeaf {
        leaf_index: 0,
        amount_sats: 19_800,
        policy_lock_hex: lock_hex,
        expiry_height: 920_000,
    };
    let cosig = h
        .signer
        .cosign_round_tree(&CosignRoundTreeRequest {
            session: session.clone(),
            round_id: RoundId("round-42".to_string()),
            input_vtxos: vec![vtxo.clone()],
            tree_leaves: vec![leaf.clone()],
            round_fee_sats: 200,
            max_allowed_round_fee_sats: 500,
            tree_root_digest_hex: "aa".repeat(32),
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
                connector_outpoint: connector,
                forfeit_amount_sats: 20_000,
                asp_destination: Destination("asp".to_string()),
            },
            replacement_proof: Some(ReplacementRoundProof {
                round_id: cosig.round_id,
                round_txid: "bb".repeat(32),
                connector_outpoint: connector,
                connector_amount_sats: 330,
                replacement_leaf: leaf,
                tree_root_digest_hex: cosig.tree_root_digest_hex,
                verified_cosign_sig_hex: cosig.policy_partial_sig_hex,
            }),
            max_allowed_round_fee_sats: 500,
        })
        .await
        .unwrap();
    assert!(!forfeit_sig.policy_signature_hex.is_empty());
}

#[tokio::test]
async fn adversarial_11_http_full_lifecycle_signature_auth_and_treasury_derivation() {
    let h = TestHarness::new().await;
    let app = router(h.manager.clone());

    // Rejects legacy treasury override & CSV mismatch.
    let (bad_status, _) = json_request(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "agent_pubkey_hex": h.agent_pk.to_string(),
            "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
            "policy_pubkey_hex": h.policy_pk.to_string(),
            "server_recovery_pubkey_hex": h.recovery_pk.to_string(),
            "treasury_destination": "tb1qoverride",
            "csv_delay_blocks": 144,
            "cap_sats": 10000,
            "allowlisted_destinations": [h.payee.0],
            "expires_at": 1700010000
        })),
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);

    // Create session cleanly.
    let (status, created_val) = json_request(
        &app,
        "POST",
        "/v1/sessions",
        Some(json!({
            "agent_pubkey_hex": h.agent_pk.to_string(),
            "agent_recovery_pubkey_hex": h.agent_recovery_pk.to_string(),
            "policy_pubkey_hex": h.policy_pk.to_string(),
            "server_recovery_pubkey_hex": h.recovery_pk.to_string(),
            "csv_delay_blocks": 144,
            "recovery_csv_blocks": 144,
            "cap_sats": 10000,
            "allowlisted_destinations": [h.payee.0],
            "expires_at": 1700010000,
            "idempotency_key": "http-create-1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let session: Session = serde_json::from_value(created_val).unwrap();
    let expected_treasury = derive_treasury(
        h.agent_recovery_pk,
        h.recovery_pk,
        144,
        bitcoin::Network::Signet,
    )
    .unwrap();
    assert_eq!(session.treasury_address, expected_treasury.treasury_address);

    // Stable funding address is idempotent across repeated GETs.
    let (s1, addr1_val) = json_request(
        &app,
        "GET",
        &format!("/v1/sessions/{}/funding-address", session.session_id),
        None,
    )
    .await;
    assert_eq!(s1, StatusCode::OK);
    let addr1: SessionFundingAddressResponse = serde_json::from_value(addr1_val).unwrap();
    let (_, addr2_val) = json_request(
        &app,
        "GET",
        &format!("/v1/sessions/{}/funding-address", session.session_id),
        None,
    )
    .await;
    let addr2: SessionFundingAddressResponse = serde_json::from_value(addr2_val).unwrap();
    assert_eq!(addr1.address, addr2.address);

    // Fund and sync via HTTP.
    h.provider
        .fund_spendable(&session.session_id, 10_000, 900_000);
    let (sync_status, sync_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/sync", session.session_id),
        None,
    )
    .await;
    assert_eq!(sync_status, StatusCode::OK);
    let details: SessionDetails = serde_json::from_value(sync_val).unwrap();
    assert_eq!(details.session.status, SessionStatus::Active);
    assert_eq!(details.balance.effective_spendable_sats, 10_000);

    // Spend with recovery key instead of agent key -> 400 Bad Request.
    let spend_digest = compute_spend_intent_digest(
        &session.session_id,
        &h.payee,
        3_000,
        "http-spend-1",
        false,
    );
    let wrong_role_sig = h.sign_digest(&h.recovery_sk, spend_digest);
    let (bad_spend_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/spend", session.session_id),
        Some(json!({
            "idempotency_key": "http-spend-1",
            "destination": h.payee.0,
            "amount_sats": 3000,
            "agent_signature_hex": wrong_role_sig
        })),
    )
    .await;
    assert_eq!(bad_spend_status, StatusCode::BAD_REQUEST);

    // Spend with valid agent key -> 200 OK.
    let valid_sig = h.sign_spend(&session.session_id, &h.payee, 3_000, "http-spend-1", false);
    let (spend_status, spend_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/spend", session.session_id),
        Some(json!({
            "idempotency_key": "http-spend-1",
            "destination": h.payee.0,
            "amount_sats": 3000,
            "agent_signature_hex": valid_sig
        })),
    )
    .await;
    assert_eq!(spend_status, StatusCode::OK);
    let spend_auth: SpendAuthorization = serde_json::from_value(spend_val).unwrap();
    assert_eq!(spend_auth.requested_sats, 3_000);
    assert_eq!(spend_auth.change_sats, 7_000);

    // Close session, then test recovery cross-role rejection & valid session-level recovery.
    let (close_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/close", session.session_id),
        Some(json!({"reason": "done"})),
    )
    .await;
    assert_eq!(close_status, StatusCode::OK);

    // Agent key cannot authorize recovery.
    let rec_digest = compute_recovery_intent_digest(
        &session.session_id,
        &Destination(session.treasury_address.clone()),
        RecoveryMode::Auto,
        None,
        "http-rec-1",
    );
    let agent_as_rec = h.sign_digest(&h.agent_sk, rec_digest);
    let (bad_rec_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/recover", session.session_id),
        Some(json!({
            "mode": "AUTO",
            "idempotency_key": "http-rec-1",
            "agent_recovery_signature_hex": agent_as_rec
        })),
    )
    .await;
    assert_eq!(bad_rec_status, StatusCode::BAD_REQUEST);

    // Valid agent recovery key sweeps remaining 7_000 sats to treasury.
    let rec_sig = h.sign_recovery(&session, RecoveryMode::Auto, None, "http-rec-1");
    let (rec_status, rec_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/recover", session.session_id),
        Some(json!({
            "mode": "AUTO",
            "idempotency_key": "http-rec-1",
            "agent_recovery_signature_hex": rec_sig
        })),
    )
    .await;
    assert_eq!(rec_status, StatusCode::OK);
    let rec_auth: RecoverySweepAuthorization = serde_json::from_value(rec_val).unwrap();
    assert_eq!(rec_auth.status, RecoveryStatus::Settled);
    assert_eq!(rec_auth.swept_amount_sats, 7_000);
    assert_eq!(rec_auth.remaining_balance_sats, 0);
    assert!(!h.provider.is_wallet_open(&session.session_id));

    // Close on already-CLOSED session is idempotent.
    let (close2_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/close", session.session_id),
        Some(json!({"reason": "repeat"})),
    )
    .await;
    assert_eq!(close2_status, StatusCode::OK);
}

#[tokio::test]
async fn adversarial_12_cross_session_isolation_under_concurrent_refreshes_and_spends() {
    let h = TestHarness::new().await;
    let s1 = h.create_funded_session(20_000, 12_000, 1_700_100_000).await;
    let s2 = h.create_funded_session(20_000, 15_000, 1_700_100_000).await;

    let addr1 = h.manager.session_funding_address(&s1.session_id).await.unwrap();
    let addr2 = h.manager.session_funding_address(&s2.session_id).await.unwrap();
    assert_ne!(addr1.funding_address, addr2.funding_address);
    assert_ne!(addr1.wallet_dir, addr2.wallet_dir);

    // Refresh s1 while spending on s2; balances and vTXOs remain strictly isolated.
    h.provider
        .simulate_refresh_round(&s1.session_id, 150, 910_000);
    h.manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s2.session_id.clone(),
            idempotency_key: "s2-spend".to_string(),
            destination: h.payee.clone(),
            amount_sats: 5_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();

    let d1 = h.manager.sync_session(&s1.session_id).await.unwrap();
    let d2 = h.manager.sync_session(&s2.session_id).await.unwrap();
    assert_eq!(d1.balance.spendable_sats, 11_850);
    assert_eq!(d1.session.spent_sats, 0);
    assert_eq!(d2.balance.spendable_sats, 10_000);
    assert_eq!(d2.session.spent_sats, 5_000);
}

#[tokio::test]
async fn adversarial_13_parked_offboard_never_splits_into_unilateral_exit_and_clears_failed_recovery() {
    let h = TestHarness::new().await;

    // Part A (Defect #1): Parked Bark offboard checkpoint returns OFFBOARD_PENDING,
    // never falls back to UNILATERAL_EXIT, and blocks explicit UNILATERAL_EXIT split-brain.
    let s1 = h.create_funded_session(20_000, 15_000, 1_700_100_000).await;
    h.manager.close_session(&s1.session_id).await.unwrap();
    h.provider.set_park_next_offboard(&s1.session_id, true);

    let parked = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: s1.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: None,
            idempotency_key: "rec-parked-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(parked.mode_used, RecoveryMode::CooperativeOffboard);
    assert_eq!(parked.status, RecoveryStatus::OffboardPending);
    assert!(!parked.exit_maturing);
    assert_eq!(parked.exits_needing_cpfp, 0);
    assert_eq!(parked.remaining_balance_sats, 15_000);

    // Passive GET reflects OFFBOARD_PENDING with exit_maturing=false (no false unilateral exit).
    let details_parked = h.manager.get_session(&s1.session_id).await.unwrap();
    assert_eq!(details_parked.recovery_status, RecoveryStatus::OffboardPending);
    assert!(!details_parked.exit_maturing);
    assert_eq!(details_parked.balance.pending_sats, 15_000);

    // Explicit UNILATERAL_EXIT while offboard checkpoint is parked must fail closed!
    let split_attempt = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: s1.session_id.clone(),
            mode: RecoveryMode::UnilateralExit,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-split-attempt".to_string(),
        })
        .await
        .unwrap_err();
    assert!(matches!(split_attempt, VtxorunError::InflightConflict(_)));

    // Retrying AUTO with the same idempotency_key re-drives the parked offboard and settles cleanly.
    let settled = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: s1.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: None,
            idempotency_key: "rec-parked-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(settled.mode_used, RecoveryMode::CooperativeOffboard);
    assert_eq!(settled.status, RecoveryStatus::Settled);
    assert!(!settled.exit_maturing);
    assert_eq!(settled.swept_amount_sats, 15_000);
    assert_eq!(settled.remaining_balance_sats, 0);
    assert!(!h.provider.is_wallet_open(&s1.session_id));

    // Part B (Defect #2): Hard COOPERATIVE_OFFBOARD failure before Bark parks anything must clear
    // inflight_operations and NEVER report exit_maturing=true.
    let s2 = h.create_funded_session(20_000, 10_000, 1_700_100_000).await;
    h.manager.close_session(&s2.session_id).await.unwrap();
    h.provider.set_fail_next_offboard(&s2.session_id, true);

    let failed = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: s2.session_id.clone(),
            mode: RecoveryMode::CooperativeOffboard,
            fee_rate_sat_vb: None,
            idempotency_key: "rec-hard-fail".to_string(),
        })
        .await
        .unwrap_err();
    assert!(matches!(failed, VtxorunError::Backend(_)));

    assert!(
        h.store
            .get_inflight_operation(&s2.session_id)
            .await
            .unwrap()
            .is_none(),
        "failed offboard with no pending Bark state must clear inflight_operations"
    );
    let details_after_fail = h.manager.get_session(&s2.session_id).await.unwrap();
    assert_eq!(details_after_fail.recovery_status, RecoveryStatus::None);
    assert!(!details_after_fail.exit_maturing);
}

#[tokio::test]
async fn adversarial_14_unilateral_exit_cpfp_gap_surfaces_warning_and_exposes_cpfp_wallet() {
    let h = TestHarness::new().await;
    let app = router(h.manager.clone());

    // /v1/wallet/address exposes the shared master on-chain CPFP anchor wallet.
    let (w_status, w_val) = json_request(&app, "GET", "/v1/wallet/address", None).await;
    assert_eq!(w_status, StatusCode::OK);
    assert!(w_val["onchain_cpfp_address"]
        .as_str()
        .is_some_and(|a| a.starts_with("tb1p")));
    assert_eq!(w_val["onchain_cpfp_balance_sats"].as_u64(), Some(100_000));

    // Simulate unilateral exit stalled in awaiting-cpfp-broadcast.
    let session = h.create_funded_session(20_000, 10_000, 1_700_100_000).await;
    h.manager.close_session(&session.session_id).await.unwrap();
    h.provider.set_cpfp_required_for_exit(&session.session_id, true);

    let stalled = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::UnilateralExit,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-cpfp-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(stalled.status, RecoveryStatus::Exiting);
    assert!(stalled.exit_maturing);
    assert_eq!(stalled.exits_needing_cpfp, 1);
    assert!(stalled.cpfp_warning.is_some());

    // Even though Bark still counts pre-CPFP vTXOs in spendable_sats, SessionDetails surfaces
    // exit_maturing=true, exits_needing_cpfp=1, cpfp_warning, and effective_spendable_sats=0.
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.recovery_status, RecoveryStatus::Exiting);
    assert!(details.exit_maturing);
    assert_eq!(details.exits_needing_cpfp, 1);
    assert!(details.cpfp_warning.is_some());
    assert_eq!(details.balance.effective_spendable_sats, 0);

    // Once on-chain CPFP wallet is funded, retry settles cleanly.
    h.provider.set_cpfp_required_for_exit(&session.session_id, false);
    let settled = h
        .manager
        .recover_session(RecoverSessionCommand {
            session_id: session.session_id.clone(),
            mode: RecoveryMode::UnilateralExit,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "rec-cpfp-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(settled.status, RecoveryStatus::Settled);
    assert!(!settled.exit_maturing);
    assert_eq!(settled.exits_needing_cpfp, 0);
    assert!(settled.cpfp_warning.is_none());
    assert!(!h.provider.is_wallet_open(&session.session_id));
}

#[test]
fn exit_floor_scales_linearly_with_feerate() {
    let policy = ExitFloorPolicy::default();
    assert_eq!(policy.minimum_exit_floor_sats(1), 546);
    assert_eq!(policy.minimum_exit_floor_sats(2), 750);
    assert_eq!(policy.minimum_exit_floor_sats(10), 3_750);
}
