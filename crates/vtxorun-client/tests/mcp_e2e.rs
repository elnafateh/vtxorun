use std::process::Stdio;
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
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use vtxorun_client::mcp::{McpServer, McpServerConfig, MCP_PROTOCOL_VERSION};
use vtxorun_client::{CreateSessionParams, VtxorunClient};
use vtxorun_core::{
    bytes_to_hex, parse_and_verify_bolt12_offer, InProcessPolicySigner, MockWalletProvider,
    SessionId,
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

async fn protected_endpoint(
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
                Json(json!({ "ok": true, "secret": "mcp-l402-unlocked" })),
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
        Json(json!({ "error": "payment required" })),
    )
}

fn extract_tool_json(resp: &Value) -> (bool, Value) {
    let result = resp.get("result").expect("missing jsonrpc result");
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("missing tool content text");
    if is_error {
        (true, Value::String(text.to_string()))
    } else {
        (false, serde_json::from_str(text).expect("valid JSON tool payload"))
    }
}

#[tokio::test]
async fn mcp_server_end_to_end_l402_token_cache_pinning_fee_cap_and_all_rails() {
    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x41; 32]).unwrap();
    let agent_recovery_sk = SecretKey::from_slice(&[0x42; 32]).unwrap();
    let policy_sk = SecretKey::from_slice(&[0x43; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x44; 32]).unwrap();
    let api_payee_sk = SecretKey::from_slice(&[0x45; 32]).unwrap();
    let api_payee_pk = PublicKey::from_secret_key(&secp, &api_payee_sk);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // 1. Start in-process vtxorun-server.
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let provider = Arc::new(MockWalletProvider::new(850_000, now as i64, 2));
    let manager = Arc::new(SessionManager::new(store, signer, provider.clone()));

    let vtxo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vtxo_addr = vtxo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(vtxo_listener, router(manager)).await.unwrap();
    });

    // 2. Start in-process L402-gated HTTP API.
    let payment_hash = sha256::Hash::hash(b"mcp-l402-e2e");
    let payment_hash_hex = bytes_to_hex(payment_hash.as_ref());
    let expected_preimage_bytes: [u8; 32] =
        Sha256::digest(format!("mock-preimage:{payment_hash_hex}").as_bytes()).into();
    let expected_preimage_hex = bytes_to_hex(&expected_preimage_bytes);

    let bolt11 = InvoiceBuilder::new(Currency::Signet)
        .description("MCP L402 resource".to_string())
        .payment_hash(payment_hash)
        .payment_secret(PaymentSecret([0x66u8; 32]))
        .min_final_cltv_expiry_delta(144)
        .duration_since_epoch(Duration::from_secs(now))
        .expiry_time(Duration::from_secs(600))
        .amount_milli_satoshis(100_000)
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &api_payee_sk))
        .unwrap()
        .to_string();
    let macaroon = "AgELbWNwLWw0MDItdG9rZW4=".to_string();
    let www_authenticate = format!(r#"L402 macaroon="{macaroon}", invoice="{bolt11}""#);

    let api_state = Arc::new(MockL402ApiState {
        www_authenticate,
        expected_macaroon: macaroon,
        expected_preimage_hex: expected_preimage_hex.clone(),
        challenge_count: AtomicUsize::new(0),
        unlocked_count: AtomicUsize::new(0),
    });
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let api_app = Router::new()
        .route("/v1/data", get(protected_endpoint))
        .with_state(api_state.clone());
    tokio::spawn(async move {
        axum::serve(api_listener, api_app).await.unwrap();
    });

    // 3. Create & fund session with operator client (recovery key is NOT given to MCP).
    let offer_raw = OfferBuilder::new(api_payee_pk)
        .chain(Network::Signet)
        .amount_msats(200_000)
        .build()
        .unwrap()
        .to_string();
    let parsed_offer =
        parse_and_verify_bolt12_offer(&offer_raw, Network::Signet, None, now as i64).unwrap();
    let ark_payee = "tark1mcpallowlistedpayee0000000000000000";

    let operator_client = VtxorunClient::new(
        format!("http://{vtxo_addr}"),
        Network::Signet,
        agent_sk,
        Some(agent_recovery_sk),
    );
    let session = operator_client
        .create_session(CreateSessionParams {
            cap_sats: 10_000,
            allowlisted_destinations: vec![
                ark_payee.to_string(),
                format!("ln:node:{api_payee_pk}"),
                format!("ln:offer:{}", parsed_offer.offer_id_hex),
                "ln:addr:mcp@example.com".to_string(),
            ],
            expires_at: (now + 3600) as i64,
            csv_delay_blocks: 144,
            session_id: None,
            idempotency_key: Some("mcp-sess-1".to_string()),
        })
        .await
        .unwrap();
    let sid = session.session_id.0.clone();
    provider.fund_spendable(&SessionId(sid.clone()), 10_000, 900_000);
    provider.set_lightning_fee_sats(&SessionId(sid.clone()), 5);

    // 4. Construct McpServer pinned to `sid` with operator max_fee_cap_sats = 100.
    let mcp_client = VtxorunClient::new(
        format!("http://{vtxo_addr}"),
        Network::Signet,
        agent_sk,
        None,
    );
    let mcp = McpServer::new(
        mcp_client,
        McpServerConfig {
            pinned_session_id: Some(sid.clone()),
            max_fee_cap_sats: Some(100),
        },
    );

    // Handshake: initialize, notifications/initialized (must return None), ping, tools/list.
    let init = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
            })
            .to_string(),
        )
        .await
        .unwrap();
    assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(init["result"]["serverInfo"]["name"], "vtxorun-mcp");

    assert!(mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            })
            .to_string(),
        )
        .await
        .is_none());

    let ping = mcp
        .handle_json_line(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}).to_string())
        .await
        .unwrap();
    assert_eq!(ping["result"], json!({}));

    let tools_resp = mcp
        .handle_json_line(&json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).to_string())
        .await
        .unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 7);

    // Session status with sync=true activates session.
    let status_resp = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_session_status",
                    "arguments": { "sync": true }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, status_val) = extract_tool_json(&status_resp);
    assert!(!is_err);
    assert_eq!(status_val["session"]["status"], "ACTIVE");
    assert_eq!(status_val["balance"]["effective_spendable_sats"], 10_000);

    // Pinned session guard rejects switching to another session.
    let switch_resp = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_session_status",
                    "arguments": { "session_id": "other-session" }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, err_msg) = extract_tool_json(&switch_resp);
    assert!(is_err);
    assert!(err_msg.as_str().unwrap().contains("pinned"));

    // Operator max_fee_cap_sats guard rejects max_fee_sats > 100.
    let api_url = format!("http://{api_addr}/v1/data");
    let over_fee_resp = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_fetch_l402",
                    "arguments": { "url": api_url, "max_fee_sats": 150 }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, err_msg) = extract_tool_json(&over_fee_resp);
    assert!(is_err);
    assert!(err_msg.as_str().unwrap().contains("ceiling"));

    // First L402 fetch: 402 -> pays 100 + 5 = 105 sats -> retries with Authorization: L402 -> 200 OK.
    let fetch1 = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_fetch_l402",
                    "arguments": { "url": api_url, "max_fee_sats": 50 }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, f1) = extract_tool_json(&fetch1);
    assert!(!is_err, "unexpected error: {f1}");
    assert_eq!(f1["status"], 200);
    assert_eq!(f1["used_cached_token"], false);
    assert_eq!(f1["payment"]["status"], "PAID");
    assert_eq!(f1["payment"]["total_spent_sats"], 105);
    assert_eq!(
        f1["payment"]["preimage_hex"].as_str(),
        Some(expected_preimage_hex.as_str())
    );
    assert!(f1["body"].as_str().unwrap().contains("mcp-l402-unlocked"));

    // Second L402 fetch reuses cached token across MCP turns (0 extra sats spent!).
    let fetch2 = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_fetch_l402",
                    "arguments": { "url": api_url, "max_fee_sats": 50 }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, f2) = extract_tool_json(&fetch2);
    assert!(!is_err);
    assert_eq!(f2["status"], 200);
    assert_eq!(f2["used_cached_token"], true);
    assert!(f2["payment"].is_null());
    assert_eq!(api_state.challenge_count.load(Ordering::SeqCst), 1);
    assert_eq!(api_state.unlocked_count.load(Ordering::SeqCst), 2);

    // BOLT12 Offer, Lightning Address, and Arkoor spend tools.
    let offer_resp = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_pay_bolt12_offer",
                    "arguments": { "offer": offer_raw, "max_fee_sats": 50 }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, ov) = extract_tool_json(&offer_resp);
    assert!(!is_err, "offer error: {ov}");
    assert_eq!(ov["total_spent_sats"], 205);

    let lnaddr_resp = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_pay_lightning_address",
                    "arguments": {
                        "lightning_address": "mcp@example.com",
                        "amount_sats": 150,
                        "max_fee_sats": 50
                    }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, av) = extract_tool_json(&lnaddr_resp);
    assert!(!is_err, "lnaddr error: {av}");
    assert_eq!(av["total_spent_sats"], 155);

    let ark_resp = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_spend_arkoor",
                    "arguments": {
                        "destination": ark_payee,
                        "amount_sats": 1000
                    }
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, kv) = extract_tool_json(&ark_resp);
    assert!(!is_err, "ark error: {kv}");
    assert_eq!(kv["requested_sats"], 1000);

    // Final session status confirms cumulative accounting (105 + 205 + 155 + 1000 = 1465).
    let final_resp = mcp
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "vtxorun_session_status",
                    "arguments": {}
                }
            })
            .to_string(),
        )
        .await
        .unwrap();
    let (is_err, fv) = extract_tool_json(&final_resp);
    assert!(!is_err);
    assert_eq!(fv["session"]["spent_sats"], 1465);
    assert_eq!(fv["session"]["reserved_sats"], 0);
}

#[tokio::test]
async fn mcp_binary_stdio_framing_handshake_and_clean_eof() {
    let agent_sk_hex = "11".repeat(32);
    let mut child = Command::new(env!("CARGO_BIN_EXE_vtxorun-mcp"))
        .env("VTXORUN_AGENT_SK_HEX", &agent_sk_hex)
        .env("VTXORUN_NETWORK", "signet")
        .env("VTXORUN_SERVER_URL", "http://127.0.0.1:9")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn vtxorun-mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap()).lines();

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-03-26" }
    });
    stdin
        .write_all(format!("{init_req}\n").as_bytes())
        .await
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    stdin
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
        .await
        .unwrap();
    stdin.flush().await.unwrap();
    drop(stdin); // signal EOF

    let line1 = stdout.next_line().await.unwrap().expect("init response");
    let v1: Value = serde_json::from_str(&line1).unwrap();
    assert_eq!(v1["id"], 1);
    assert_eq!(v1["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(v1["result"]["serverInfo"]["name"], "vtxorun-mcp");

    let line2 = stdout.next_line().await.unwrap().expect("tools/list response");
    let v2: Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(v2["id"], 2);
    assert_eq!(v2["result"]["tools"].as_array().unwrap().len(), 7);

    // No extra lines on stdout (notification produced no output) and clean exit 0.
    assert!(stdout.next_line().await.unwrap().is_none());
    let status = child.wait().await.unwrap();
    assert!(status.success(), "vtxorun-mcp exited with {status}");
}
