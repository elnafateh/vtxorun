use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::Network;
use lightning::offers::offer::OfferBuilder;
use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
use reqwest::Method;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use vtxorun_client::{CreateSessionParams, L402HttpClient, VtxorunClient};
use vtxorun_core::{
    bytes_to_hex, parse_and_verify_bolt12_offer, InProcessPolicySigner, LightningPaymentStatus,
    MockWalletProvider, RecoveryMode, RecoveryStatus, SessionId,
};
use vtxorun_server::{router, SessionManager};
use vtxorun_store::{SessionStore, SqliteStore};

struct MockL402ApiState {
    www_authenticate: String,
    expected_macaroon: String,
    expected_preimage_hex: String,
    challenge_count: AtomicUsize,
    unlocked_count: AtomicUsize,
}

async fn protected_resource(
    State(state): State<Arc<MockL402ApiState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let expected = format!(
            "L402 {}:{}",
            state.expected_macaroon, state.expected_preimage_hex
        );
        if auth == expected {
            state.unlocked_count.fetch_add(1, Ordering::SeqCst);
            return (
                StatusCode::OK,
                HeaderMap::new(),
                Json(serde_json::json!({
                    "data": "premium-ai-inference-result",
                    "paid": true
                })),
            );
        }
    }

    state.challenge_count.fetch_add(1, Ordering::SeqCst);
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        "www-authenticate",
        HeaderValue::from_str(&state.www_authenticate).unwrap(),
    );
    (
        StatusCode::PAYMENT_REQUIRED,
        resp_headers,
        Json(serde_json::json!({ "error": "payment required" })),
    )
}

#[tokio::test]
async fn l402_sdk_client_end_to_end_auto_402_payment_token_cache_and_all_rails() {
    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let agent_recovery_sk = SecretKey::from_slice(&[0x12; 32]).unwrap();
    let policy_sk = SecretKey::from_slice(&[0x21; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let api_payee_sk = SecretKey::from_slice(&[0x31; 32]).unwrap();
    let api_payee_pk = PublicKey::from_secret_key(&secp, &api_payee_sk);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Start an in-process vtxorun-server on an ephemeral localhost TCP port.
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let provider = Arc::new(MockWalletProvider::new(850_000, now as i64, 2));
    let manager = Arc::new(SessionManager::new(store, signer, provider.clone()));

    let vtxo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vtxo_addr = vtxo_listener.local_addr().unwrap();
    let vtxo_app = router(manager.clone());
    tokio::spawn(async move {
        axum::serve(vtxo_listener, vtxo_app).await.unwrap();
    });

    // 2. Build a real Signet BOLT11 invoice for the mock L402 API server.
    //    Note: MockSessionWallet derives `preimage = SHA256("mock-preimage:" + payment_hash_hex)`.
    let payment_hash = sha256::Hash::hash(b"l402-e2e-challenge-1");
    let payment_hash_hex = bytes_to_hex(payment_hash.as_ref());
    let expected_preimage_bytes: [u8; 32] =
        Sha256::digest(format!("mock-preimage:{payment_hash_hex}").as_bytes()).into();
    let expected_preimage_hex = bytes_to_hex(&expected_preimage_bytes);
    let bolt11 = InvoiceBuilder::new(Currency::Signet)
        .description("L402 API access".to_string())
        .payment_hash(payment_hash)
        .payment_secret(PaymentSecret([0x77u8; 32]))
        .min_final_cltv_expiry_delta(144)
        .duration_since_epoch(Duration::from_secs(now))
        .expiry_time(Duration::from_secs(600))
        .amount_milli_satoshis(100_000) // 100 sats
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &api_payee_sk))
        .unwrap()
        .to_string();

    let macaroon = "AgELc2RrLWw0MDItdGVzdA==".to_string();
    let www_authenticate = format!(r#"L402 macaroon="{macaroon}", invoice="{bolt11}""#);

    let api_state = Arc::new(MockL402ApiState {
        www_authenticate,
        expected_macaroon: macaroon.clone(),
        expected_preimage_hex: expected_preimage_hex.clone(),
        challenge_count: AtomicUsize::new(0),
        unlocked_count: AtomicUsize::new(0),
    });
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_app = Router::new()
        .route("/v1/inference", get(protected_resource))
        .with_state(api_state.clone());
    tokio::spawn(async move {
        axum::serve(api_listener, api_app).await.unwrap();
    });

    // 3. Build a BOLT12 Offer so we can also test offer + lightning_address + arkoor via SDK.
    let offer_raw = OfferBuilder::new(api_payee_pk)
        .chain(Network::Signet)
        .amount_msats(200_000)
        .build()
        .unwrap()
        .to_string();
    let parsed_offer =
        parse_and_verify_bolt12_offer(&offer_raw, Network::Signet, None, now as i64).unwrap();
    let ark_payee = "tark1sdkallowlistedpayee0000000000000000";

    // 4. Create & fund session via VtxorunClient.
    let client = VtxorunClient::new(
        format!("http://{vtxo_addr}"),
        Network::Signet,
        agent_sk,
        Some(agent_recovery_sk),
    );
    let session = client
        .create_session(CreateSessionParams {
            cap_sats: 10_000,
            allowlisted_destinations: vec![
                ark_payee.to_string(),
                format!("ln:node:{api_payee_pk}"),
                format!("ln:offer:{}", parsed_offer.offer_id_hex),
                "ln:addr:merchant@example.com".to_string(),
            ],
            expires_at: (now + 3600) as i64,
            csv_delay_blocks: 144,
            session_id: None,
            idempotency_key: Some("sdk-sess-1".to_string()),
        })
        .await
        .unwrap();
    let sid_str = session.session_id.0.clone();
    let fund_info = client.session_funding_address(&sid_str).await.unwrap();
    assert!(!fund_info.address.is_empty());

    provider.fund_spendable(&SessionId(sid_str.clone()), 10_000, 900_000);
    provider.set_lightning_fee_sats(&SessionId(sid_str.clone()), 4);
    let synced = client.sync_session(&sid_str).await.unwrap();
    assert_eq!(synced.balance.effective_spendable_sats, 10_000);

    // 5. L402HttpClient::fetch hits 402 -> automatically pays via vtxorun-server -> retries with L402 token!
    let l402_client = L402HttpClient::new(client.clone());
    let api_url = format!("http://{api_addr}/v1/inference");
    let first = l402_client
        .fetch(&sid_str, Method::GET, &api_url, None, None, 50, Some("sdk"))
        .await
        .unwrap();
    assert_eq!(first.status, StatusCode::OK);
    assert!(!first.used_cached_token);
    let pay = first.payment.as_ref().expect("first fetch must pay L402");
    assert_eq!(pay.status, LightningPaymentStatus::Paid);
    assert_eq!(pay.invoice_amount_sats, 100);
    assert_eq!(pay.fee_sats, 4);
    assert_eq!(pay.total_spent_sats, 104);
    assert_eq!(
        pay.preimage_hex.as_deref(),
        Some(expected_preimage_hex.as_str())
    );
    assert!(first.body_text().contains("premium-ai-inference-result"));
    assert_eq!(api_state.challenge_count.load(Ordering::SeqCst), 1);
    assert_eq!(api_state.unlocked_count.load(Ordering::SeqCst), 1);

    // 6. Second fetch reuses the cached L402 Authorization token (0 extra challenges, 0 extra sats spent)!
    let second = l402_client
        .fetch(&sid_str, Method::GET, &api_url, None, None, 50, Some("sdk"))
        .await
        .unwrap();
    assert_eq!(second.status, StatusCode::OK);
    assert!(second.used_cached_token);
    assert!(second.payment.is_none());
    assert_eq!(api_state.challenge_count.load(Ordering::SeqCst), 1);
    assert_eq!(api_state.unlocked_count.load(Ordering::SeqCst), 2);

    // 7. BOLT12 Offer payment via SDK.
    let offer_pay = client
        .pay_bolt12_offer(&sid_str, &offer_raw, None, 40, "sdk-offer-1", true)
        .await
        .unwrap();
    assert_eq!(offer_pay.status, LightningPaymentStatus::Paid);
    assert_eq!(offer_pay.total_spent_sats, 204);

    // 8. Lightning Address payment via SDK.
    let lnaddr_pay = client
        .pay_lightning_address(
            &sid_str,
            "merchant@example.com",
            150,
            Some("sdk tip"),
            40,
            "sdk-lnaddr-1",
            true,
        )
        .await
        .unwrap();
    assert_eq!(lnaddr_pay.status, LightningPaymentStatus::Paid);
    assert_eq!(lnaddr_pay.total_spent_sats, 154);

    // 9. Arkoor spend via SDK.
    let ark_spend = client
        .spend_arkoor(&sid_str, ark_payee, 1_000, false, "sdk-ark-1")
        .await
        .unwrap();
    assert_eq!(ark_spend.requested_sats, 1_000);

    // 10. Verify cumulative cap accounting (104 + 204 + 154 + 1000 = 1462) and close + recover.
    let mid = client.get_session(&sid_str).await.unwrap();
    assert_eq!(mid.session.spent_sats, 1_462);
    assert_eq!(mid.session.reserved_sats, 0);

    client.close_session(&sid_str, Some("done")).await.unwrap();
    let rec = client
        .recover_session(&sid_str, RecoveryMode::Auto, None, "sdk-rec-1")
        .await
        .unwrap();
    assert_eq!(rec.status, RecoveryStatus::Settled);
    assert_eq!(rec.swept_amount_sats, 10_000 - 1_462);
    assert_eq!(rec.remaining_balance_sats, 0);
}
