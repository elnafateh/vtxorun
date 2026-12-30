use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use secp256k1::SecretKey;
use vtxorun_client::{CreateSessionParams, VtxorunClient};
use vtxorun_core::{InProcessPolicySigner, MockWalletProvider};
use vtxorun_server::{router_with_config, OperatorToken, ServerSecurityConfig, SessionManager};
use vtxorun_store::{SessionStore, SqliteStore};

#[tokio::test]
async fn vtxorun_client_agent_reads_without_operator_token_and_operator_creates_with_token() {
    let policy_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let agent_sk = SecretKey::from_slice(&[0x51; 32]).unwrap();
    let agent_rec_sk = SecretKey::from_slice(&[0x52; 32]).unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let provider = Arc::new(MockWalletProvider::new(850_000, now, 2));
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let manager = Arc::new(SessionManager::new(store, signer, provider.clone()));

    let op_token = "operator-token-for-sdk-e2e-0123456789abcdef0123";
    let mut cfg = ServerSecurityConfig::permissive();
    cfg.operator_token = Some(OperatorToken::new(op_token).unwrap());
    let app = router_with_config(manager, cfg);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. Operator client (with operator token) creates session
    let op_client = VtxorunClient::new(
        format!("http://{addr}"),
        bitcoin::Network::Signet,
        agent_sk,
        Some(agent_rec_sk),
    )
    .with_operator_token(op_token);

    let sess = op_client
        .create_session(CreateSessionParams {
            cap_sats: 5_000,
            allowlisted_destinations: vec!["tark1-sdk-payee".to_string()],
            expires_at: now + 3600,
            csv_delay_blocks: 144,
            session_id: Some("sdk-auth-test".to_string()),
            idempotency_key: Some("sdk-create-1".to_string()),
        })
        .await
        .unwrap();

    provider.fund_spendable(&sess.session_id, 5_000, 900_000);

    // 2. Agent-only client (NO operator token, NO recovery key — exact MCP privilege model!)
    let agent_client = VtxorunClient::new(
        format!("http://{addr}"),
        bitcoin::Network::Signet,
        agent_sk,
        None,
    );

    // Agent can sync & inspect its own session via automatic Schnorr read-auth headers
    let synced = agent_client.sync_session(&sess.session_id.0).await.unwrap();
    assert_eq!(synced.balance.effective_spendable_sats, 5_000);
    let details = agent_client.get_session(&sess.session_id.0).await.unwrap();
    assert_eq!(details.session.session_id, sess.session_id);

    // Agent can spend without operator token
    let spend = agent_client
        .spend_arkoor(&sess.session_id.0, "tark1-sdk-payee", 1_000, false, "sdk-sp-1")
        .await
        .unwrap();
    assert_eq!(spend.requested_sats, 1_000);

    // Agent CANNOT pause or inspect operator wallet address (401)
    let pause_err = agent_client
        .pause_session(&sess.session_id.0)
        .await
        .unwrap_err();
    assert!(pause_err.to_string().contains("401"), "unexpected: {pause_err}");
    let wallet_err = agent_client.wallet_address().await.unwrap_err();
    assert!(
        wallet_err.to_string().contains("401"),
        "unexpected: {wallet_err}"
    );

    srv.abort();
}
