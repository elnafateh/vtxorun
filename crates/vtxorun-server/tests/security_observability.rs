use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use serde_json::json;
use tower::ServiceExt;
use vtxorun_core::{
    bytes_to_hex, compute_session_read_auth_digest, compute_spend_intent_digest,
    InProcessPolicySigner, MockWalletProvider, SessionId,
};
use vtxorun_server::{
    router_with_config, OperatorToken, RateLimitConfig, ServerSecurityConfig, SessionManager,
    HEADER_AGENT_SIGNATURE, HEADER_AGENT_TIMESTAMP, HEADER_OPERATOR_TOKEN,
};
use vtxorun_store::{SessionStore, SqliteStore};

fn sign_digest(secp: &Secp256k1<secp256k1::All>, sk: &SecretKey, digest: [u8; 32]) -> String {
    let kp = Keypair::from_secret_key(secp, sk);
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &kp);
    bytes_to_hex(sig.as_ref())
}

async fn send_req(
    app: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn operator_auth_agent_read_auth_rate_limits_body_cap_and_prometheus_metrics() {
    let secp = Secp256k1::new();
    let policy_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let agent_a_sk = SecretKey::from_slice(&[0x31; 32]).unwrap();
    let agent_a_rec_sk = SecretKey::from_slice(&[0x32; 32]).unwrap();
    let agent_b_sk = SecretKey::from_slice(&[0x41; 32]).unwrap();

    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let policy_pk = signer.policy_pubkey();
    let recovery_pk = signer.recovery_pubkey();
    let agent_a_pk = PublicKey::from_secret_key(&secp, &agent_a_sk);
    let agent_a_rec_pk = PublicKey::from_secret_key(&secp, &agent_a_rec_sk);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let provider = Arc::new(MockWalletProvider::new(850_000, now, 2));
    let manager = Arc::new(SessionManager::new(store, signer, provider.clone()));

    let op_token = "vtxorun-super-secret-operator-token-0123456789abcdef";
    let security_cfg = ServerSecurityConfig {
        operator_token: Some(OperatorToken::new(op_token).unwrap()),
        max_body_bytes: 4096,
        request_timeout: Duration::from_secs(10),
        rate_limit: Some(RateLimitConfig {
            global_rps: 500.0,
            global_burst: 500,
            sync_per_session_rps: 0.01,
            sync_per_session_burst: 2,
            spend_per_session_rps: 50.0,
            spend_per_session_burst: 50,
        }),
        json_request_logging: false,
        agent_read_clock_skew_secs: 60,
    };
    let app = router_with_config(manager, security_cfg);

    // 1. /health is public & returns defensive security headers
    let (status, headers, _) = send_req(
        &app,
        Request::builder().uri("/health").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");

    // 2. Operator endpoints reject missing or wrong bearer token with 401
    let (status, headers, _) = send_req(
        &app,
        Request::builder()
            .uri("/v1/wallet/address")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key(header::WWW_AUTHENTICATE));

    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/v1/wallet/address")
            .header(header::AUTHORIZATION, "Bearer wrong-token")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Valid operator token works (both Authorization: Bearer and X-Vtxorun-Operator-Token)
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/v1/wallet/address")
            .header(HEADER_OPERATOR_TOKEN, op_token)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create session S_A using operator bearer token
    let create_body = json!({
        "session_id": "sess-sec-a",
        "agent_pubkey_hex": agent_a_pk.to_string(),
        "agent_recovery_pubkey_hex": agent_a_rec_pk.to_string(),
        "policy_pubkey_hex": policy_pk.to_string(),
        "recovery_pubkey_hex": recovery_pk.to_string(),
        "csv_delay_blocks": 144,
        "cap_sats": 10000,
        "allowlisted_destinations": ["tark1-allowed"],
        "expires_at": now + 3600
    });
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
            .body(Body::from(create_body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let sid = SessionId("sess-sec-a".to_string());
    provider.fund_spendable(&sid, 10_000, 900_000);

    // 4. GET /v1/sessions/:id rejects unauthenticated, wrong-agent, and expired timestamps
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/v1/sessions/sess-sec-a")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Cross-session / wrong agent key rejected
    let digest_now = compute_session_read_auth_digest(&sid, now);
    let wrong_agent_sig = sign_digest(&secp, &agent_b_sk, digest_now);
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/v1/sessions/sess-sec-a")
            .header(HEADER_AGENT_TIMESTAMP, now.to_string())
            .header(HEADER_AGENT_SIGNATURE, wrong_agent_sig)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Expired timestamp (>60s skew) rejected
    let stale_ts = now - 120;
    let stale_sig = sign_digest(
        &secp,
        &agent_a_sk,
        compute_session_read_auth_digest(&sid, stale_ts),
    );
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/v1/sessions/sess-sec-a")
            .header(HEADER_AGENT_TIMESTAMP, stale_ts.to_string())
            .header(HEADER_AGENT_SIGNATURE, stale_sig)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Valid agent read-auth signature succeeds WITHOUT operator token (least privilege for MCP!)
    let valid_agent_sig = sign_digest(&secp, &agent_a_sk, digest_now);
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .uri("/v1/sessions/sess-sec-a")
            .header(HEADER_AGENT_TIMESTAMP, now.to_string())
            .header(HEADER_AGENT_SIGNATURE, valid_agent_sig.clone())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Agent CANNOT call operator admin routes like /pause even with agent headers
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions/sess-sec-a/pause")
            .header(HEADER_AGENT_TIMESTAMP, now.to_string())
            .header(HEADER_AGENT_SIGNATURE, valid_agent_sig.clone())
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. Per-session /sync rate limit: burst=2 allows 2 syncs, 3rd returns 429 + Retry-After
    for _ in 0..2 {
        let (status, _, _) = send_req(
            &app,
            Request::builder()
                .method("POST")
                .uri("/v1/sessions/sess-sec-a/sync")
                .header(HEADER_AGENT_TIMESTAMP, now.to_string())
                .header(HEADER_AGENT_SIGNATURE, valid_agent_sig.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, headers, body) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions/sess-sec-a/sync")
            .header(HEADER_AGENT_TIMESTAMP, now.to_string())
            .header(HEADER_AGENT_SIGNATURE, valid_agent_sig)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers.get(header::RETRY_AFTER).unwrap(), "1");
    assert!(body.contains("rate limit exceeded (sync)"));

    // 6. Agent-signed /spend works WITHOUT operator token
    let spend_dest = vtxorun_core::Destination("tark1-allowed".to_string());
    let spend_digest =
        compute_spend_intent_digest(&sid, &spend_dest, 2_000, "sec-spend-1", false);
    let spend_sig = sign_digest(&secp, &agent_a_sk, spend_digest);
    let spend_body = json!({
        "idempotency_key": "sec-spend-1",
        "destination": "tark1-allowed",
        "amount_sats": 2000,
        "agent_signature_hex": spend_sig
    });
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions/sess-sec-a/spend")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(spend_body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 7. Oversized body (> 4096 bytes) rejected with 413 Payload Too Large
    let huge = "x".repeat(8192);
    let (status, _, _) = send_req(
        &app,
        Request::builder()
            .method("POST")
            .uri("/v1/sessions")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
            .body(Body::from(huge))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 8. Prometheus /metrics exports expected counters & SQLite gauges with operator token
    let (status, headers, metrics_text) = send_req(
        &app,
        Request::builder()
            .uri("/metrics")
            .header(header::AUTHORIZATION, format!("Bearer {op_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/plain"));
    assert!(metrics_text.contains("vtxorun_http_requests_total"));
    assert!(metrics_text.contains("vtxorun_http_auth_failures_total{reason=\"missing_token\"}"));
    assert!(metrics_text.contains("vtxorun_http_auth_failures_total{reason=\"invalid_token\"}"));
    assert!(metrics_text.contains("vtxorun_http_auth_failures_total{reason=\"invalid_agent_sig\"}"));
    assert!(metrics_text.contains("vtxorun_http_auth_failures_total{reason=\"expired_agent_sig\"}"));
    assert!(metrics_text.contains("vtxorun_http_rate_limited_total{bucket=\"sync\"} 1"));
    assert!(metrics_text.contains("vtxorun_sessions_total{status=\"ACTIVE\"} 1"));
    assert!(metrics_text.contains("vtxorun_sessions_cap_sats_total 10000"));
    assert!(metrics_text.contains("vtxorun_sessions_spent_sats_total 2000"));
    assert!(metrics_text.contains(
        "vtxorun_policy_decisions_total{action=\"ARKOOR_SPEND\",outcome=\"APPROVED\"} 1"
    ));
}

