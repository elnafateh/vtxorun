use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use serde_json::json;
use tower::ServiceExt;
use vtxorun_core::{
    ConsolidationReceipt, Destination, InProcessPolicySigner, MockWalletProvider, PolicyLock,
    SessionId, SessionStatus,
};
use vtxorun_server::{
    router_with_config_and_metrics, spawn_maintenance_worker, AuthorizeSpendCommand,
    ConsolidationPolicy, CreateSessionCommand, MaintenanceConfig, OperatorToken, ServerMetrics,
    ServerSecurityConfig, SessionManager,
};
use vtxorun_store::{SessionStore, SqliteStore};

async fn send_req(app: &axum::Router, req: Request<Body>) -> (StatusCode, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn manual_http_consolidation_merges_vtxos_preserves_spent_sats_and_requires_operator_auth() {
    let secp = Secp256k1::new();
    let policy_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let agent_sk = SecretKey::from_slice(&[0x31; 32]).unwrap();
    let agent_rec_sk = SecretKey::from_slice(&[0x32; 32]).unwrap();

    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let policy_pk = signer.policy_pubkey();
    let recovery_pk = signer.recovery_pubkey();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_rec_pk = PublicKey::from_secret_key(&secp, &agent_rec_sk);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let provider = Arc::new(MockWalletProvider::new(850_000, now, 2));
    let manager = Arc::new(SessionManager::new(store, signer, provider.clone()));

    let op_token = "operator-consolidate-token-0123456789abcdef012345";
    let mut cfg = ServerSecurityConfig::permissive();
    cfg.operator_token = Some(OperatorToken::new(op_token).unwrap());
    let metrics = Arc::new(ServerMetrics::new());
    let app = router_with_config_and_metrics(manager.clone(), cfg, metrics);

    let sid = SessionId("sess-consolidate-http".to_string());
    manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: PolicyLock {
                    agent_pubkey: agent_pk,
                    policy_pubkey: policy_pk,
                    recovery_pubkey: recovery_pk,
                    csv_delay_blocks: 144,
                },
                treasury_destination: Destination(String::new()),
                cap_sats: 20_000,
                allowlisted_destinations: vec![Destination("tark1-payee".to_string())],
                expires_at: now + 3600,
            },
            Some(sid.clone()),
            Some("create-cons-1".to_string()),
            Some(agent_rec_pk),
            Some(recovery_pk),
            Some(144),
        )
        .await
        .unwrap();

    // Fund 4 fragmented vTXOs totaling 8,000 sats
    for _ in 0..4 {
        provider.fund_spendable_with_depth(&sid, 2_000, 900_000, 6);
    }
    let before = manager.sync_session(&sid).await.unwrap();
    assert_eq!(before.session.status, SessionStatus::Active);
    assert_eq!(before.vtxos.iter().filter(|v| v.state == "SPENDABLE").count(), 4);

    // 1. Unauthenticated consolidate call is rejected (401)
    let (status, _) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions/sess-consolidate-http/consolidate")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Authenticated operator consolidate merges 4 vTXOs -> 1 shallow vTXO
    let (status, body) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions/sess-consolidate-http/consolidate")
            .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "force": true }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "body={body}");
    let receipt: ConsolidationReceipt = serde_json::from_str(&body).unwrap();
    assert!(receipt.triggered);
    assert_eq!(receipt.vtxo_count, 4);
    assert_eq!(receipt.total_sats, 8_000);
    assert_eq!(receipt.max_exit_depth, 6);
    assert!(receipt.round_id.is_some());

    let after = manager.get_session(&sid).await.unwrap();
    let spendable_after: Vec<_> = after
        .vtxos
        .iter()
        .filter(|v| v.state == "SPENDABLE")
        .collect();
    assert_eq!(spendable_after.len(), 1);
    assert_eq!(spendable_after[0].amount_sats, 8_000);
    assert_eq!(spendable_after[0].exit_depth, 2);
    assert_eq!(after.session.spent_sats, 0);
    assert_eq!(after.session.reserved_sats, 0);

    // 3. Repeat forced consolidation on already-consolidated single shallow vTXO is a clean noop
    let (status, body) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions/sess-consolidate-http/consolidate")
            .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let noop: ConsolidationReceipt = serde_json::from_str(&body).unwrap();
    assert!(!noop.triggered);

    // 4. Post-consolidation Arkoor spend succeeds seamlessly
    let spend = manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: sid.clone(),
            idempotency_key: "post-cons-spend-1".to_string(),
            destination: Destination("tark1-payee".to_string()),
            amount_sats: 3_000,
            allow_dust_change: false,
        })
        .await
        .unwrap();
    assert_eq!(spend.requested_sats, 3_000);

    // 5. Closing session refuses consolidation (400)
    manager.close_session(&sid).await.unwrap();
    let (status, _) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions/sess-consolidate-http/consolidate")
            .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn background_maintenance_worker_activates_consolidates_by_count_and_depth_and_exports_metrics()
{
    let secp = Secp256k1::new();
    let policy_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let agent_sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
    let agent_rec_sk = SecretKey::from_slice(&[0x34; 32]).unwrap();

    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let policy_pk = signer.policy_pubkey();
    let recovery_pk = signer.recovery_pubkey();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_rec_pk = PublicKey::from_secret_key(&secp, &agent_rec_sk);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let provider = Arc::new(MockWalletProvider::new(850_000, now, 2));
    let manager = Arc::new(SessionManager::new(store, signer, provider.clone()));

    let make_session = |id: &str| {
        let mgr = manager.clone();
        let sid = SessionId(id.to_string());
        let idem = format!("create-{id}");
        async move {
            mgr.create_session_idempotent_with_treasury(
                CreateSessionCommand {
                    policy_lock: PolicyLock {
                        agent_pubkey: agent_pk,
                        policy_pubkey: policy_pk,
                        recovery_pubkey: recovery_pk,
                        csv_delay_blocks: 144,
                    },
                    treasury_destination: Destination(String::new()),
                    cap_sats: 50_000,
                    allowlisted_destinations: vec![Destination("tark1-payee".to_string())],
                    expires_at: now + 3600,
                },
                Some(sid.clone()),
                Some(idem),
                Some(agent_rec_pk),
                Some(recovery_pk),
                Some(144),
            )
            .await
            .unwrap();
            sid
        }
    };

    // Session A: PENDING_FUNDING with 1 shallow vTXO -> should activate without consolidating
    let s_a = make_session("maint-a").await;
    provider.fund_spendable_with_depth(&s_a, 5_000, 900_000, 2);

    // Session B: ACTIVE with 8 fragmented vTXOs -> triggers count-threshold consolidation
    let s_b = make_session("maint-b").await;
    for _ in 0..8 {
        provider.fund_spendable_with_depth(&s_b, 1_000, 900_000, 3);
    }
    manager.sync_session(&s_b).await.unwrap();

    // Session C: ACTIVE with 1 deep vTXO (exit_depth = 12) -> triggers depth-threshold consolidation
    let s_c = make_session("maint-c").await;
    provider.fund_spendable_with_depth(&s_c, 6_000, 900_000, 12);
    manager.sync_session(&s_c).await.unwrap();

    // Start background worker with 25ms interval & shared ServerMetrics
    let metrics = Arc::new(ServerMetrics::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let worker = spawn_maintenance_worker(
        manager.clone(),
        MaintenanceConfig {
            interval: Duration::from_millis(25),
            max_concurrency: 2,
            consolidation: ConsolidationPolicy {
                min_vtxo_count: 8,
                max_exit_depth: 12,
            },
            json_logging: false,
        },
        metrics.clone(),
        async move {
            let _ = shutdown_rx.await;
        },
    );

    // Wait briefly for at least one tick to complete
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = shutdown_tx.send(());
    worker.await.unwrap();

    // Verify Session A activated automatically without unnecessary consolidation
    let det_a = manager.get_session(&s_a).await.unwrap();
    assert_eq!(det_a.session.status, SessionStatus::Active);
    assert_eq!(det_a.balance.spendable_sats, 5_000);

    // Verify Session B consolidated 8 vTXOs -> 1 shallow vTXO (8,000 sats, depth 2, spent=0)
    let det_b = manager.get_session(&s_b).await.unwrap();
    let spendable_b: Vec<_> = det_b
        .vtxos
        .iter()
        .filter(|v| v.state == "SPENDABLE")
        .collect();
    assert_eq!(spendable_b.len(), 1);
    assert_eq!(spendable_b[0].amount_sats, 8_000);
    assert_eq!(spendable_b[0].exit_depth, 2);
    assert_eq!(det_b.session.spent_sats, 0);

    // Verify Session C consolidated deep vTXO (depth 12 -> depth 2, 6,000 sats, spent=0)
    let det_c = manager.get_session(&s_c).await.unwrap();
    let spendable_c: Vec<_> = det_c
        .vtxos
        .iter()
        .filter(|v| v.state == "SPENDABLE")
        .collect();
    assert_eq!(spendable_c.len(), 1);
    assert_eq!(spendable_c[0].amount_sats, 6_000);
    assert_eq!(spendable_c[0].exit_depth, 2);
    assert_eq!(det_c.session.spent_sats, 0);

    // Verify Prometheus /metrics exports maintenance counters cleanly
    let app = router_with_config_and_metrics(
        manager.clone(),
        ServerSecurityConfig::permissive(),
        metrics,
    );
    let (status, metrics_text) = send_req(
        &app,
        Request::builder().uri("/metrics").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(metrics_text.contains("vtxorun_maintenance_ticks_total "));
    assert!(metrics_text.contains("vtxorun_consolidations_triggered_total 2"));
    assert!(metrics_text.contains("vtxorun_maintenance_errors_total 0"));
}

#[tokio::test]
async fn consolidation_skips_immediate_delegated_round_but_ignores_future_expiry_schedule() {
    let secp = Secp256k1::new();
    let policy_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let agent_sk = SecretKey::from_slice(&[0x35; 32]).unwrap();
    let agent_rec_sk = SecretKey::from_slice(&[0x36; 32]).unwrap();

    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let policy_pk = signer.policy_pubkey();
    let recovery_pk = signer.recovery_pubkey();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_rec_pk = PublicKey::from_secret_key(&secp, &agent_rec_sk);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let provider = Arc::new(MockWalletProvider::new(850_000, now, 2));
    let manager = Arc::new(SessionManager::new(store, signer, provider.clone()));

    // 1. Session with an IMMEDIATE delegated round (scheduled_height = None, pending_in_round_sats = 0):
    //    MUST NOT double-schedule/cancel on either maintenance tick or manual force=true!
    let s_imm = SessionId("sess-imm-round".to_string());
    manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: PolicyLock {
                    agent_pubkey: agent_pk,
                    policy_pubkey: policy_pk,
                    recovery_pubkey: recovery_pk,
                    csv_delay_blocks: 144,
                },
                treasury_destination: Destination(String::new()),
                cap_sats: 20_000,
                allowlisted_destinations: vec![Destination("tark1-payee".to_string())],
                expires_at: now + 3600,
            },
            Some(s_imm.clone()),
            Some("create-imm-1".to_string()),
            Some(agent_rec_pk),
            Some(recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    for _ in 0..3 {
        provider.fund_spendable_with_depth(&s_imm, 2_000, 900_000, 14);
    }
    manager.sync_session(&s_imm).await.unwrap();
    provider.add_pending_round(&s_imm, "6", "delegated-pending", None);

    let policy = ConsolidationPolicy {
        min_vtxo_count: 3,
        max_exit_depth: 12,
    };
    let manual_noop = manager
        .consolidate_session(&s_imm, true, policy)
        .await
        .unwrap();
    assert!(!manual_noop.triggered);
    assert_eq!(manual_noop.mode, "noop");
    assert_eq!(manual_noop.round_id.as_deref(), Some("6"));
    assert!(manual_noop
        .reason
        .as_deref()
        .unwrap_or("")
        .contains("already scheduled or in flight"));

    let tick = manager.run_maintenance_tick(policy, 2).await.unwrap();
    assert_eq!(tick.consolidations_triggered, 0);

    // 2. Session with ONLY a future expiry-protection schedule (scheduled_height = Some(future)):
    //    MUST NOT block immediate consolidation!
    let s_fut = SessionId("sess-future-round".to_string());
    manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: PolicyLock {
                    agent_pubkey: agent_pk,
                    policy_pubkey: policy_pk,
                    recovery_pubkey: recovery_pk,
                    csv_delay_blocks: 144,
                },
                treasury_destination: Destination(String::new()),
                cap_sats: 20_000,
                allowlisted_destinations: vec![Destination("tark1-payee".to_string())],
                expires_at: now + 3600,
            },
            Some(s_fut.clone()),
            Some("create-fut-1".to_string()),
            Some(agent_rec_pk),
            Some(recovery_pk),
            Some(144),
        )
        .await
        .unwrap();
    for _ in 0..3 {
        provider.fund_spendable_with_depth(&s_fut, 2_000, 900_000, 14);
    }
    manager.sync_session(&s_fut).await.unwrap();
    provider.add_pending_round(&s_fut, "1", "delegated-pending", Some(899_976));

    let triggered = manager
        .consolidate_session(&s_fut, false, policy)
        .await
        .unwrap();
    assert!(triggered.triggered);
    assert_eq!(triggered.vtxo_count, 3);
    assert_eq!(triggered.total_sats, 6_000);
}

