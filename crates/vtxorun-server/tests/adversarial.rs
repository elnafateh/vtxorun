use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use bitcoin::hashes::{sha256, Hash};
use lightning::offers::offer::OfferBuilder;
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use serde_json::json;
use tower::ServiceExt;
use vtxorun_core::{
    compute_bolt12_offer_pay_intent_digest, compute_lightning_address_pay_intent_digest,
    compute_lightning_pay_intent_digest, compute_lightning_pay_intent_digest_hex,
    compute_recovery_intent_digest, compute_spend_intent_digest, derive_treasury,
    parse_and_verify_bolt12_offer, CosignRoundTreeRequest, Destination, ExitFloorPolicy,
    ForfeitTxSpec, InProcessPolicySigner, L402Scheme, LightningPaymentStatus, MockLightningOutcome,
    MockWalletProvider, PolicyError, PolicyLock, PolicySigner, RecoveryMode, RecoveryStatus,
    ReplacementRoundProof, RoundId, RoundTreeLeaf, Session, SessionId, SessionStatus,
    SessionWalletProvider, SignForfeitTxRequest, VtxoId, VtxoRecord, VtxoStatus, VtxorunError,
};
use vtxorun_server::{
    router, AuthorizeSpendCommand, Clock, CreateSessionCommand, LightningPaymentAuthorization,
    PayLightningCommand, RecoverSessionCommand, RecoverySweepAuthorization, SessionDetails,
    SessionFundingAddressResponse, SessionManager, SpendAuthorization,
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

fn build_bolt11_invoice(
    currency: Currency,
    amount_sats: Option<u64>,
    timestamp_secs: u64,
    expiry_secs: u64,
    payee_sk_byte: u8,
    preimage_byte: u8,
) -> (String, PublicKey, String, String) {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[payee_sk_byte; 32]).unwrap();
    let pk = PublicKey::from_secret_key(&secp, &sk);
    let preimage = [preimage_byte; 32];
    let payment_hash = sha256::Hash::hash(&preimage);
    let payment_secret = PaymentSecret([0x55u8; 32]);

    let mut builder = InvoiceBuilder::new(currency)
        .description("vtxorun L402 adversarial test".to_string())
        .payment_hash(payment_hash)
        .payment_secret(payment_secret)
        .min_final_cltv_expiry_delta(144)
        .duration_since_epoch(Duration::from_secs(timestamp_secs))
        .expiry_time(Duration::from_secs(expiry_secs));
    if let Some(sats) = amount_sats {
        builder = builder.amount_milli_satoshis(sats * 1_000);
    }
    let invoice = builder
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &sk))
        .unwrap();
    (
        invoice.to_string(),
        pk,
        hex_bytes(payment_hash.as_ref()),
        hex_bytes(&preimage),
    )
}

#[tokio::test]
async fn adversarial_15_l402_and_lsat_payment_flow_replay_conflict_and_expired_replay() {
    let h = TestHarness::new().await;
    let app = router(h.manager.clone());

    let (inv1, payee_pk, hash1, preimage1) =
        build_bolt11_invoice(Currency::Signet, Some(250), 1_700_000_000, 600, 0x31, 0xa1);
    let ln_allow = Destination(format!("ln:node:{payee_pk}"));

    let session = h
        .manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: h.policy_lock(144),
                treasury_destination: Destination(String::new()),
                cap_sats: 5_000,
                allowlisted_destinations: vec![ln_allow],
                expires_at: 1_700_100_000,
            },
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    h.provider
        .fund_spendable(&session.session_id, 5_000, 900_000);
    h.provider
        .set_lightning_fee_sats(&session.session_id, 4);
    h.manager.sync_session(&session.session_id).await.unwrap();

    let macaroon1 = "AgELbWFjYXJvb24tMDAx";
    let www_auth = format!(r#"L402 macaroon="{macaroon1}", invoice="{inv1}""#);

    // 1. Missing required max_fee_sats is rejected (422 Unprocessable Entity — no hidden default).
    let (missing_fee_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "l402-1",
            "www_authenticate": www_auth,
            "agent_signature_hex": "00"
        })),
    )
    .await;
    assert_eq!(missing_fee_status, StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Recovery key signature cannot authorize Lightning payments (400 Bad Request).
    let digest1 = compute_lightning_pay_intent_digest(
        &session.session_id,
        &hash1,
        250,
        50,
        Some(macaroon1),
        "l402-1",
    );
    let bad_role_sig = h.sign_digest(&h.agent_recovery_sk, digest1);
    let (bad_role_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "l402-1",
            "www_authenticate": www_auth,
            "max_fee_sats": 50,
            "agent_signature_hex": bad_role_sig
        })),
    )
    .await;
    assert_eq!(bad_role_status, StatusCode::BAD_REQUEST);

    // 3. Valid agent-signed L402 payment succeeds, returns preimage & Authorization header,
    //    and refunds unused fee headroom (50 reserved - 4 actual = 46 sats refunded).
    let valid_sig1 = h.sign_digest(&h.agent_sk, digest1);
    let (pay_status, pay_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "l402-1",
            "www_authenticate": www_auth,
            "max_fee_sats": 50,
            "agent_signature_hex": valid_sig1
        })),
    )
    .await;
    assert_eq!(pay_status, StatusCode::OK, "unexpected response: {pay_val}");
    let auth1: LightningPaymentAuthorization = serde_json::from_value(pay_val).unwrap();
    assert_eq!(auth1.status, LightningPaymentStatus::Paid);
    assert!(!auth1.replayed);
    assert_eq!(auth1.payment_hash_hex, hash1);
    assert_eq!(auth1.payee_pubkey_hex, payee_pk.to_string());
    assert_eq!(auth1.invoice_amount_sats, 250);
    assert_eq!(auth1.fee_sats, 4);
    assert_eq!(auth1.total_spent_sats, 254);
    assert_eq!(auth1.l402_scheme, Some(L402Scheme::L402));
    assert_eq!(auth1.macaroon.as_deref(), Some(macaroon1));
    let returned_preimage = auth1.preimage_hex.as_deref().expect("preimage must be set");
    assert_eq!(returned_preimage.len(), 64);
    assert_ne!(returned_preimage, preimage1); // mock derives deterministic preimage from hash
    assert_eq!(
        auth1.authorization_header.as_deref(),
        Some(format!("L402 {macaroon1}:{returned_preimage}").as_str())
    );

    let after1 = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after1.session.spent_sats, 254);
    assert_eq!(after1.session.reserved_sats, 0);
    assert_eq!(after1.balance.remaining_cap_sats, 5_000 - 254);
    assert_eq!(after1.balance.spendable_sats, 5_000 - 254);

    // 4. Advance clock PAST the BOLT11 invoice expiry and replay with the same idempotency_key:
    //    must still return the cached preimage & L402 Authorization header without double-paying!
    h.clock.advance(1_000);
    let (replay_status, replay_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "l402-1",
            "www_authenticate": www_auth,
            "max_fee_sats": 50,
            "agent_signature_hex": valid_sig1
        })),
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK);
    let replay: LightningPaymentAuthorization = serde_json::from_value(replay_val).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.decision_id, auth1.decision_id);
    assert_eq!(replay.preimage_hex, auth1.preimage_hex);
    assert_eq!(replay.authorization_header, auth1.authorization_header);

    // 5. Conflicting max_fee_sats with same idempotency_key returns 409 Conflict.
    let conflict_digest = compute_lightning_pay_intent_digest(
        &session.session_id,
        &hash1,
        250,
        60,
        Some(macaroon1),
        "l402-1",
    );
    let conflict_sig = h.sign_digest(&h.agent_sk, conflict_digest);
    let (conflict_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "l402-1",
            "www_authenticate": www_auth,
            "max_fee_sats": 60,
            "agent_signature_hex": conflict_sig
        })),
    )
    .await;
    assert_eq!(conflict_status, StatusCode::CONFLICT);

    // 6. Legacy LSAT challenge header returns `LSAT <macaroon>:<preimage>`.
    let (inv2, _, hash2, _) =
        build_bolt11_invoice(Currency::Signet, Some(100), 1_700_001_000, 600, 0x31, 0xa2);
    let macaroon2 = "YWJjZGVmMTIz";
    let lsat_header = format!(r#"LSAT invoice="{inv2}", macaroon="{macaroon2}""#);
    let digest2 = compute_lightning_pay_intent_digest(
        &session.session_id,
        &hash2,
        100,
        20,
        Some(macaroon2),
        "lsat-2",
    );
    let sig2 = h.sign_digest(&h.agent_sk, digest2);
    let (lsat_status, lsat_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "lsat-2",
            "www_authenticate": lsat_header,
            "max_fee_sats": 20,
            "agent_signature_hex": sig2
        })),
    )
    .await;
    assert_eq!(lsat_status, StatusCode::OK);
    let auth2: LightningPaymentAuthorization = serde_json::from_value(lsat_val).unwrap();
    assert_eq!(auth2.l402_scheme, Some(L402Scheme::Lsat));
    assert!(auth2
        .authorization_header
        .as_deref()
        .unwrap()
        .starts_with(&format!("LSAT {macaroon2}:")));
}

#[tokio::test]
async fn adversarial_16_lightning_allowlist_protocol_isolation_micropayment_and_fee_caps() {
    let h = TestHarness::new().await;

    let (inv_allowed, pk1, _, _) =
        build_bolt11_invoice(Currency::Signet, Some(10), 1_700_000_000, 600, 0x41, 0xb1);
    let (inv_other_node, _, _, _) =
        build_bolt11_invoice(Currency::Signet, Some(10), 1_700_000_000, 600, 0x42, 0xb2);
    let (inv_mainnet, _, _, _) =
        build_bolt11_invoice(Currency::Bitcoin, Some(10), 1_700_000_000, 600, 0x41, 0xb3);
    let (inv_expired, _, _, _) =
        build_bolt11_invoice(Currency::Signet, Some(10), 1_699_990_000, 60, 0x41, 0xb4);

    // Session A: allows ONLY ln:node:<pk1>.
    let s_ln = h
        .manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: h.policy_lock(144),
                treasury_destination: Destination(String::new()),
                cap_sats: 10_000,
                allowlisted_destinations: vec![Destination(format!("ln:node:{pk1}"))],
                expires_at: 1_700_100_000,
            },
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    h.provider.fund_spendable(&s_ln.session_id, 10_000, 900_000);
    h.provider.set_lightning_fee_sats(&s_ln.session_id, 5);
    h.manager.sync_session(&s_ln.session_id).await.unwrap();

    // Cross-protocol isolation: ln:node:<pk1> cannot authorize Arkoor spends.
    let ark_on_ln = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s_ln.session_id.clone(),
            idempotency_key: "cross-ark".to_string(),
            destination: Destination(format!("ln:node:{pk1}")),
            amount_sats: 1_000,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        ark_on_ln,
        VtxorunError::Policy(PolicyError::DestinationNotAllowlisted(_))
    ));

    // Wrong Lightning payee rejected.
    let wrong_node = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: s_ln.session_id.clone(),
            idempotency_key: "wrong-node".to_string(),
            www_authenticate: None,
            invoice: Some(inv_other_node.clone()),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 10,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        wrong_node,
        VtxorunError::Policy(PolicyError::LightningPayeeNotAllowlisted(_))
    ));

    // Wrong network (mainnet invoice on signet server) rejected.
    let wrong_net = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: s_ln.session_id.clone(),
            idempotency_key: "wrong-net".to_string(),
            www_authenticate: None,
            invoice: Some(inv_mainnet),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 10,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        wrong_net,
        VtxorunError::Policy(PolicyError::InvoiceNetworkMismatch { .. })
    ));

    // Expired fresh invoice rejected.
    let expired = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: s_ln.session_id.clone(),
            idempotency_key: "expired-inv".to_string(),
            www_authenticate: None,
            invoice: Some(inv_expired),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 10,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        expired,
        VtxorunError::Policy(PolicyError::InvoiceExpired { .. })
    ));

    // Explicit max_fee_sats below estimated fee (5 sats) rejected without mutating budget.
    let fee_err = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: s_ln.session_id.clone(),
            idempotency_key: "low-fee".to_string(),
            www_authenticate: None,
            invoice: Some(inv_allowed.clone()),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 2,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        fee_err,
        VtxorunError::Policy(PolicyError::FeeExceedsLimit {
            fee_sats: 5,
            max_fee_sats: 2
        })
    ));
    let untouched = h.manager.get_session(&s_ln.session_id).await.unwrap();
    assert_eq!(untouched.session.spent_sats, 0);
    assert_eq!(untouched.session.reserved_sats, 0);

    // Tiny 10-sat L402 micropayment succeeds even though ExitFloorPolicy is 750 sats!
    let micro = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: s_ln.session_id.clone(),
            idempotency_key: "micro-10".to_string(),
            www_authenticate: None,
            invoice: Some(inv_allowed),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 10,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(micro.status, LightningPaymentStatus::Paid);
    assert_eq!(micro.invoice_amount_sats, 10);
    assert_eq!(micro.fee_sats, 5);
    assert_eq!(micro.total_spent_sats, 15);

    // Session B: Ark-only allowlist cannot authorize Lightning payments.
    let s_ark = h.create_funded_session(10_000, 10_000, 1_700_100_000).await;
    let ln_on_ark = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: s_ark.session_id.clone(),
            idempotency_key: "ln-on-ark".to_string(),
            www_authenticate: None,
            invoice: Some(inv_other_node.clone()),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 10,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        ln_on_ark,
        VtxorunError::Policy(PolicyError::LightningPayeeNotAllowlisted(_))
    ));

    // Session C: explicit `ln:any` wildcard allows any Lightning node, but still blocks Arkoor.
    let s_any = h
        .manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: h.policy_lock(144),
                treasury_destination: Destination(String::new()),
                cap_sats: 10_000,
                allowlisted_destinations: vec![Destination("ln:any".to_string())],
                expires_at: 1_700_100_000,
            },
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    h.provider
        .fund_spendable(&s_any.session_id, 10_000, 900_000);
    h.manager.sync_session(&s_any.session_id).await.unwrap();

    let ark_on_any = h
        .manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s_any.session_id.clone(),
            idempotency_key: "ark-on-ln-any".to_string(),
            destination: h.payee.clone(),
            amount_sats: 1_000,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        ark_on_any,
        VtxorunError::Policy(PolicyError::DestinationNotAllowlisted(_))
    ));

    let any_paid = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: s_any.session_id.clone(),
            idempotency_key: "any-node-ok".to_string(),
            www_authenticate: None,
            invoice: Some(inv_other_node),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 10,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(any_paid.status, LightningPaymentStatus::Paid);
}

#[tokio::test]
async fn adversarial_17_lightning_pending_htlc_retry_revocation_and_crash_reconciliation() {
    let h = TestHarness::new().await;

    let session = h
        .manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: h.policy_lock(144),
                treasury_destination: Destination(String::new()),
                cap_sats: 10_000,
                allowlisted_destinations: vec![Destination("ln:any".to_string())],
                expires_at: 1_700_100_000,
            },
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    h.provider
        .fund_spendable(&session.session_id, 10_000, 900_000);
    h.provider.set_lightning_fee_sats(&session.session_id, 6);
    h.manager.sync_session(&session.session_id).await.unwrap();

    // Part A: Pending HTLC locks reserved_sats, blocks overlapping spends, and settles on retry.
    let (inv1, _, hash1, _) =
        build_bolt11_invoice(Currency::Signet, Some(300), 1_700_000_000, 600, 0x51, 0xc1);
    let mac1 = "bWFjLXBlbmRpbmc=";
    h.provider
        .set_next_lightning_outcome(&session.session_id, MockLightningOutcome::Pending);

    let pending = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "pend-1".to_string(),
            www_authenticate: Some(format!(r#"L402 macaroon="{mac1}", invoice="{inv1}""#)),
            invoice: None,
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 40,
            wait: false,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(pending.status, LightningPaymentStatus::Pending);
    assert!(pending.preimage_hex.is_none());
    assert!(pending.authorization_header.is_none());

    let mid = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(mid.session.reserved_sats, 340); // 300 + 40 max_fee
    assert_eq!(mid.session.spent_sats, 0);

    // Overlapping different-key Lightning payment fails with InflightConflict.
    let (inv_other, _, _, _) =
        build_bolt11_invoice(Currency::Signet, Some(50), 1_700_000_000, 600, 0x51, 0xc2);
    let overlap = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "pend-overlap".to_string(),
            www_authenticate: None,
            invoice: Some(inv_other),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 10,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(overlap, VtxorunError::InflightConflict(_)));

    // Settle pending HTLC in Bark and retry with same idempotency_key -> settles & refunds fee headroom.
    let preimage_hex = "ab".repeat(32);
    h.provider
        .settle_pending_lightning(&session.session_id, &hash1, preimage_hex.clone());
    let settled = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "pend-1".to_string(),
            www_authenticate: Some(format!(r#"L402 macaroon="{mac1}", invoice="{inv1}""#)),
            invoice: None,
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 40,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(settled.status, LightningPaymentStatus::Paid);
    assert_eq!(settled.preimage_hex.as_deref(), Some(preimage_hex.as_str()));
    assert_eq!(
        settled.authorization_header.as_deref(),
        Some(format!("L402 {mac1}:{preimage_hex}").as_str())
    );
    let after_a = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_a.session.spent_sats, 306); // 300 + 6 actual fee
    assert_eq!(after_a.session.reserved_sats, 0);

    // Part B: Pending HTLC that fails and revokes releases reserved_sats without poisoning key.
    let (inv2, _, hash2, _) =
        build_bolt11_invoice(Currency::Signet, Some(200), 1_700_000_000, 600, 0x51, 0xc3);
    h.provider
        .set_next_lightning_outcome(&session.session_id, MockLightningOutcome::Pending);
    let p2 = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "revoke-1".to_string(),
            www_authenticate: None,
            invoice: Some(inv2.clone()),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 30,
            wait: false,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(p2.status, LightningPaymentStatus::Pending);

    h.provider
        .fail_and_revoke_pending_lightning(&session.session_id, &hash2);
    h.manager.sync_session(&session.session_id).await.unwrap();
    let after_revoke = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_revoke.session.reserved_sats, 0);
    assert_eq!(after_revoke.session.spent_sats, 306);

    // Same idempotency_key can now succeed cleanly (was not poisoned!).
    let retry_ok = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "revoke-1".to_string(),
            www_authenticate: None,
            invoice: Some(inv2),
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 30,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert_eq!(retry_ok.status, LightningPaymentStatus::Paid);
    assert_eq!(retry_ok.total_spent_sats, 206);

    // Part C: Crash recovery — inflight row left in SQLite while Bark already settled the payment.
    let (inv3, pk3, hash3, _) =
        build_bolt11_invoice(Currency::Signet, Some(150), 1_700_000_000, 600, 0x52, 0xc4);
    let mac3 = "Y3Jhc2gtbWFj";
    let crash_hash = compute_lightning_pay_intent_digest_hex(
        &session.session_id,
        &hash3,
        150,
        25,
        Some(mac3),
        "crash-ln-1",
    );
    h.store
        .reserve_lightning_pay_or_replay(
            &session.session_id,
            "crash-ln-1",
            &crash_hash,
            &Destination(format!("ln:node:{pk3}")),
            175,
            150,
            Some(&hash3),
            Some(L402Scheme::L402),
            Some(mac3),
            None,
            1_700_000_010,
        )
        .await
        .unwrap();
    let crash_preimage = "cd".repeat(32);
    h.provider.inject_paid_lightning(
        &session.session_id,
        &hash3,
        crash_preimage.clone(),
        150,
        4,
    );

    // Daemon startup reconciliation commits actual spend (154), refunds 21 sats, and caches token!
    h.manager.reconcile_on_startup().await.unwrap();
    let after_crash = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_crash.session.reserved_sats, 0);
    assert_eq!(after_crash.session.spent_sats, 306 + 206 + 154);

    // Agent retry returns the recovered preimage & L402 Authorization header with replayed=true!
    let recovered = h
        .manager
        .pay_lightning(PayLightningCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "crash-ln-1".to_string(),
            www_authenticate: Some(format!(r#"L402 macaroon="{mac3}", invoice="{inv3}""#)),
            invoice: None,
            macaroon: None,
            offer: None,
            lightning_address: None,
            comment: None,
            amount_sats: None,
            max_fee_sats: 25,
            wait: true,
            retry_for_secs: None,
        })
        .await
        .unwrap();
    assert!(recovered.replayed);
    assert_eq!(recovered.status, LightningPaymentStatus::Paid);
    assert_eq!(
        recovered.preimage_hex.as_deref(),
        Some(crash_preimage.as_str())
    );
    assert_eq!(
        recovered.authorization_header.as_deref(),
        Some(format!("L402 {mac3}:{crash_preimage}").as_str())
    );
}

#[tokio::test]
async fn adversarial_18_bolt12_offer_and_lightning_address_allowlists_ssrf_and_http_e2e() {
    let h = TestHarness::new().await;
    let app = router(h.manager.clone());

    let issuer_sk = SecretKey::from_slice(&[0x71; 32]).unwrap();
    let issuer_pk = PublicKey::from_secret_key(&h.secp, &issuer_sk);
    let offer_fixed = OfferBuilder::new(issuer_pk)
        .chain(bitcoin::Network::Signet)
        .amount_msats(300_000)
        .absolute_expiry(Duration::from_secs(1_700_050_000))
        .build()
        .unwrap()
        .to_string();
    let parsed_offer = parse_and_verify_bolt12_offer(
        &offer_fixed,
        bitcoin::Network::Signet,
        None,
        1_700_000_000,
    )
    .unwrap();

    // Session allowlists ONLY ln:offer:<id> and ln:domain:example.com.
    let session = h
        .manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: h.policy_lock(144),
                treasury_destination: Destination(String::new()),
                cap_sats: 10_000,
                allowlisted_destinations: vec![
                    Destination(format!("ln:offer:{}", parsed_offer.offer_id_hex)),
                    Destination("ln:domain:example.com".to_string()),
                ],
                expires_at: 1_700_100_000,
            },
            None,
            None,
            Some(h.agent_recovery_pk),
            Some(h.recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    h.provider
        .fund_spendable(&session.session_id, 10_000, 900_000);
    h.provider.set_lightning_fee_sats(&session.session_id, 5);
    h.manager.sync_session(&session.session_id).await.unwrap();

    // 1. BOLT12 Offer payment over HTTP succeeds, refunds unused fee headroom, and replays cleanly.
    let offer_digest = compute_bolt12_offer_pay_intent_digest(
        &session.session_id,
        &parsed_offer.offer_id_hex,
        300,
        50,
        "offer-http-1",
    );
    let offer_sig = h.sign_digest(&h.agent_sk, offer_digest);
    let (offer_status, offer_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "offer-http-1",
            "offer": offer_fixed,
            "max_fee_sats": 50,
            "agent_signature_hex": offer_sig
        })),
    )
    .await;
    assert_eq!(offer_status, StatusCode::OK, "unexpected: {offer_val}");
    let offer_auth: LightningPaymentAuthorization = serde_json::from_value(offer_val).unwrap();
    assert_eq!(offer_auth.status, LightningPaymentStatus::Paid);
    assert_eq!(
        offer_auth.offer_id_hex.as_deref(),
        Some(parsed_offer.offer_id_hex.as_str())
    );
    assert_eq!(offer_auth.invoice_amount_sats, 300);
    assert_eq!(offer_auth.fee_sats, 5);
    assert_eq!(offer_auth.total_spent_sats, 305);
    assert!(offer_auth.preimage_hex.is_some());

    // Replay returns cached preimage without double-paying.
    let (rep_status, rep_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "offer-http-1",
            "offer": offer_fixed,
            "max_fee_sats": 50,
            "agent_signature_hex": offer_sig
        })),
    )
    .await;
    assert_eq!(rep_status, StatusCode::OK);
    let rep: LightningPaymentAuthorization = serde_json::from_value(rep_val).unwrap();
    assert!(rep.replayed);
    assert_eq!(rep.preimage_hex, offer_auth.preimage_hex);

    // 2. Lightning Address matching `ln:domain:example.com` succeeds over HTTP.
    let lnaddr_digest = compute_lightning_address_pay_intent_digest(
        &session.session_id,
        "alice@example.com",
        200,
        40,
        Some("for api"),
        "lnaddr-http-1",
    );
    let lnaddr_sig = h.sign_digest(&h.agent_sk, lnaddr_digest);
    let (addr_status, addr_val) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "lnaddr-http-1",
            "lightning_address": "Alice@EXAMPLE.COM",
            "amount_sats": 200,
            "comment": "for api",
            "max_fee_sats": 40,
            "agent_signature_hex": lnaddr_sig
        })),
    )
    .await;
    assert_eq!(addr_status, StatusCode::OK, "unexpected: {addr_val}");
    let addr_auth: LightningPaymentAuthorization = serde_json::from_value(addr_val).unwrap();
    assert_eq!(addr_auth.status, LightningPaymentStatus::Paid);
    assert_eq!(
        addr_auth.lightning_address.as_deref(),
        Some("alice@example.com")
    );
    assert_eq!(addr_auth.total_spent_sats, 205);

    // 3. Domain isolation: `alice@evilexample.com` is rejected (403).
    let bad_dom_digest = compute_lightning_address_pay_intent_digest(
        &session.session_id,
        "alice@evilexample.com",
        100,
        20,
        None,
        "lnaddr-bad-dom",
    );
    let bad_dom_sig = h.sign_digest(&h.agent_sk, bad_dom_digest);
    let (bad_dom_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "lnaddr-bad-dom",
            "lightning_address": "alice@evilexample.com",
            "amount_sats": 100,
            "max_fee_sats": 20,
            "agent_signature_hex": bad_dom_sig
        })),
    )
    .await;
    assert_eq!(bad_dom_status, StatusCode::FORBIDDEN);

    // 4. Anti-SSRF host rejection (400 Bad Request even before signature/allowlist).
    let (ssrf_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "ssrf-1",
            "lightning_address": "admin@169.254.169.254",
            "amount_sats": 100,
            "max_fee_sats": 20,
            "agent_signature_hex": "00"
        })),
    )
    .await;
    assert_eq!(ssrf_status, StatusCode::BAD_REQUEST);

    // 5. Mutual exclusivity: providing both offer and lightning_address returns 400.
    let (mut_status, _) = json_request(
        &app,
        "POST",
        &format!("/v1/sessions/{}/pay-lightning", session.session_id),
        Some(json!({
            "idempotency_key": "mut-1",
            "offer": offer_fixed,
            "lightning_address": "alice@example.com",
            "amount_sats": 300,
            "max_fee_sats": 20,
            "agent_signature_hex": "00"
        })),
    )
    .await;
    assert_eq!(mut_status, StatusCode::BAD_REQUEST);

    // Verify exact cumulative accounting (305 + 205 = 510 sats spent, 0 reserved).
    let details = h.manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 510);
    assert_eq!(details.session.reserved_sats, 0);
}
