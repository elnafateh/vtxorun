use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use vtxorun_core::{
    ArkOutputLock, ArkOutputSpec, ArkgateError, CosignRoundTreeRequest, Destination,
    ForfeitTxSpec, InProcessPolicySigner, MockArkBackend, PolicyError, PolicyLock, PolicySigner,
    ReplacementRoundProof, RoundId, RoundTreeLeaf, SessionStatus, SignForfeitTxRequest,
    VtxoStatus,
};
use vtxorun_server::{
    router, AuthorizeSpendCommand, Clock, CreateSessionCommand, RecoverySweepAuthorization,
    SessionDetails, SessionManager, WalletAddressResponse,
};
use vtxorun_store::{SessionStore, SqliteStore};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use bitcoin::OutPoint;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use tower::ServiceExt;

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
    agent_pk: PublicKey,
    policy_pk: PublicKey,
    recovery_pk: PublicKey,
    treasury: Destination,
    payee_ok: Destination,
    payee_evil: Destination,
}

impl TestHarness {
    fn advance(&self, blocks: u32, seconds: i64) {
        self.backend.advance_blocks(blocks, seconds);
        self.clock.advance(seconds);
    }
}

async fn setup_harness() -> TestHarness {
    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let policy_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();

    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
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
        agent_pk,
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
        .manager
        .create_session(CreateSessionCommand {
            policy_lock,
            treasury_destination: h.treasury.clone(),
            cap_sats,
            allowlisted_destinations: vec![h.payee_ok.clone()],
            expires_at,
        })
        .await
        .unwrap();

    assert_eq!(session.status, SessionStatus::PendingFunding);

    for &amount in vtxo_amounts {
        let discovered = h.backend.fund_session_vtxo(
            session.session_id.clone(),
            amount,
            lock_hex.clone(),
            900_000,
        );
        h.manager
            .fund_and_activate_session(&session.session_id, discovered)
            .await
            .unwrap();
    }

    h.manager
        .get_session(&session.session_id)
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
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err,
            ArkgateError::Policy(PolicyError::CapExceeded {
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
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err,
            ArkgateError::Policy(PolicyError::DestinationNotAllowlisted(_))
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
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err_external,
            ArkgateError::Policy(PolicyError::InvalidChangePolicyLock { .. })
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
        })
        .await
        .unwrap_err();

    assert!(
        matches!(
            err_forged_lock,
            ArkgateError::Policy(PolicyError::InvalidChangePolicyLock { .. })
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
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict_err, ArkgateError::IdempotencyConflict(_)));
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
        })
        .await
        .unwrap_err();
    assert!(
        matches!(spend_err, ArkgateError::Policy(PolicyError::SessionExpired(..))),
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
            ArkgateError::Policy(PolicyError::CsvTimelockNotMet {
                current_height: 850_050,
                required_height: 850_144,
            })
        ),
        "unexpected error: {early_sweep_err:?}"
    );

    // Advance remaining 94 blocks to reach 850_144 (exact CSV boundary).
    h.advance(94, 56_400);

    // 3) Recovery sweep to a non-treasury address must be rejected.
    let bad_dest_err = h
        .manager
        .recover_expired_vtxo(
            &session.session_id,
            &vtxo_id,
            h.payee_evil.clone(),
            500,
            "sweep-evil".to_string(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            bad_dest_err,
            ArkgateError::Policy(PolicyError::InvalidSweepDestination { .. })
        ),
        "unexpected error: {bad_dest_err:?}"
    );

    // 4) Recovery sweep back to master treasury succeeds after CSV window.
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
        })
        .await
        .unwrap_err();
    assert!(
        matches!(
            dust_err,
            ArkgateError::Policy(PolicyError::BelowExitFloor {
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
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": h.treasury.0,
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
        "fee_sats": 0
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
    assert!(address.address.starts_with("ark1"));
    assert_eq!(address.policy_pubkey_hex, h.policy_pk.to_string());
    assert_eq!(address.recovery_pubkey_hex, h.recovery_pk.to_string());

    let session = h
        .manager
        .create_session(CreateSessionCommand {
            policy_lock: PolicyLock {
                agent_pubkey: h.agent_pk,
                policy_pubkey: h.policy_pk,
                recovery_pubkey: h.recovery_pk,
                csv_delay_blocks: 144,
            },
            treasury_destination: h.treasury.clone(),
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
    let session_address: WalletAddressResponse =
        serde_json::from_slice(&session_addr_bytes).unwrap();
    assert_eq!(session_address.address, address.address);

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
        "policy_pubkey_hex": wrong_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": h.treasury.0,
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
    let session = h
        .store
        .create_session(vtxorun_core::Session {
            session_id: vtxorun_core::SessionId::new(),
            status: SessionStatus::PendingFunding,
            policy_lock,
            treasury_destination: h.treasury.clone(),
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
                        "fee_sats": 0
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
        })
        .await
        .unwrap();
    assert!(!auth_a.replayed);
    assert!(!auth_b.replayed);
    assert_ne!(auth_a.decision_id, auth_b.decision_id);
}

#[tokio::test]
async fn http_create_session_rejects_past_expires_at() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());
    let expired_body = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": h.treasury.0,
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
                        "fee_sats": 0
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
        "idempotency_key": "recover-http-1"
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
                        "idempotency_key": "recover-http-1"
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
                        "idempotency_key": "recover-http-after-settled"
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
                        "destination": h.treasury.0,
                        "fee_sats": 500,
                        "idempotency_key": "recover-too-early"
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
        .manager
        .create_session(CreateSessionCommand {
            policy_lock,
            treasury_destination: h.treasury.clone(),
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
                        "fee_sats": 0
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
        "idempotency_key": "clock-recover-1"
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
                        "idempotency_key": "clock-recover-1"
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
        .manager
        .create_session(CreateSessionCommand {
            policy_lock,
            treasury_destination: h.treasury.clone(),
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
                        "idempotency_key": "multi-recover-1"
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
                        "idempotency_key": "multi-recover-2"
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
    assert!(after_second
        .vtxos
        .iter()
        .all(|v| v.status == VtxoStatus::Settled));
    assert_eq!(h.backend.swept_txids().len(), 2);
}

#[tokio::test]
async fn http_session_agent_binding_valid_invalid_and_round_trip() {
    let h = setup_harness().await;
    let app = router(h.manager.clone());
    let valid_body = serde_json::json!({
        "agent_pubkey_hex": h.agent_pk.to_string(),
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": h.treasury.0,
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
        "policy_pubkey_hex": h.policy_pk.to_string(),
        "recovery_pubkey_hex": h.recovery_pk.to_string(),
        "treasury_destination": h.treasury.0,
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
