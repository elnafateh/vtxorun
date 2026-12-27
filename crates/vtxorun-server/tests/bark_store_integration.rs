#![cfg(feature = "bark")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ark::test_util::dummy::DummyTestVtxoSpec;
use ark::VtxoId as ArkVtxoId;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use bitcoin::consensus::encode::serialize;
use bitcoin::{Address, Amount, Network, Transaction, Txid};
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use vtxorun_core::{
    ArkBackend, VtxorunError, BarkImportVtxoArgs, DefaultBarkRecoverySweepDriver, Destination,
    DiscoveredVtxo, InProcessPolicySigner, PolicyAction, PolicyDecision, PolicyLock,
    SessionFunding, SessionStatus, VtxoStatus,
};
use vtxorun_server::{
    AuthorizeSpendCommand, BarkBackendConfig, CreateSessionCommand, SessionManager,
};
use vtxorun_store::{ReserveOutcome, SessionStore, SqliteStore};

#[derive(Clone)]
struct FakeEsploraState {
    tip_height: Arc<AtomicU32>,
    genesis_hash: String,
    txs: Arc<Mutex<HashMap<Txid, Transaction>>>,
}

async fn genesis_hash(State(state): State<FakeEsploraState>) -> String {
    state.genesis_hash
}

async fn block_hash(
    State(state): State<FakeEsploraState>,
    Path(_height): Path<u32>,
) -> String {
    state.genesis_hash
}

async fn tip_height(State(state): State<FakeEsploraState>) -> String {
    state.tip_height.load(Ordering::SeqCst).to_string()
}

async fn fee_estimates() -> Json<serde_json::Value> {
    Json(serde_json::json!({"1": 2.0, "3": 2.0, "6": 2.0}))
}

async fn tx_raw(
    State(state): State<FakeEsploraState>,
    Path(txid): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    let txid: Txid = txid.parse().map_err(|_| StatusCode::NOT_FOUND)?;
    let guard = state.txs.lock().unwrap();
    guard
        .get(&txid)
        .map(serialize)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn broadcast_tx(State(state): State<FakeEsploraState>, body: String) -> StatusCode {
    if let Ok(tx) = bitcoin::consensus::encode::deserialize_hex::<Transaction>(&body) {
        state.txs.lock().unwrap().insert(tx.compute_txid(), tx);
    }
    StatusCode::OK
}

async fn start_fake_esplora(
    tip: u32,
) -> (String, FakeEsploraState, tokio::task::JoinHandle<()>) {
    let params = bitcoin::consensus::Params::new(Network::Regtest);
    let genesis_hash_str = bitcoin::constants::genesis_block(params)
        .block_hash()
        .to_string();
    let state = FakeEsploraState {
        tip_height: Arc::new(AtomicU32::new(tip)),
        genesis_hash: genesis_hash_str,
        txs: Arc::new(Mutex::new(HashMap::new())),
    };
    let app = Router::new()
        .route("/block-height/0", get(genesis_hash))
        .route("/block-height/:height", get(block_hash))
        .route("/blocks/tip/height", get(tip_height))
        .route("/fee-estimates", get(fee_estimates))
        .route("/tx/:txid/raw", get(tx_raw))
        .route("/tx", post(broadcast_tx))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state, handle)
}

fn temp_data_dir(label: &str) -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "vtxorun-{label}-{}-{nonce}",
        std::process::id()
    ))
}

fn regtest_address(secp: &Secp256k1<secp256k1::All>, seed: u8) -> Address {
    let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
    let pk = PublicKey::from_secret_key(secp, &sk);
    Address::p2tr(secp, pk.x_only_public_key().0, None, Network::Regtest)
}

#[tokio::test]
async fn bark_backend_and_default_driver_keep_store_state_consistent_offline() {
    let tip = 850_144;
    let (esplora_url, esplora_state, esplora_handle) = start_fake_esplora(tip).await;

    let data_dir = temp_data_dir("bark-store-integration");
    std::fs::create_dir_all(&data_dir).unwrap();
    let config_path = data_dir.join("bark.toml");
    std::fs::write(
        &config_path,
        format!(
            "esplora_address = \"{esplora_url}\"\nserver_address = \"http://127.0.0.1:1\"\n"
        ),
    )
    .unwrap();

    let config = BarkBackendConfig {
        data_dir: data_dir.clone(),
        network: Network::Regtest,
        seed: [0x55; 64],
        config_path: Some(config_path),
        run_daemon: false,
        create_without_server: true,
        skip_recovery: true,
    };
    let backend = Arc::new(config.open().await.unwrap());
    assert_eq!(backend.wallet().config().auto_refresh_strategy.to_string(), "disabled");

    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();

    let secp = Secp256k1::new();
    let agent_sk = SecretKey::from_slice(&[0x01; 32]).unwrap();
    let policy_sk = SecretKey::from_slice(&[0x02; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x03; 32]).unwrap();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_recovery_pk = PublicKey::from_secret_key(
        &secp,
        &SecretKey::from_slice(&[0x04; 32]).unwrap(),
    );
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));

    let treasury_addr = regtest_address(&secp, 0x31);
    let payee_addr = regtest_address(&secp, 0x32);
    let treasury = Destination(treasury_addr.to_string());
    let payee = Destination(payee_addr.to_string());

    let manager = Arc::new(SessionManager::new(
        store.clone(),
        signer.clone(),
        backend.clone(),
    ));

    let tip = backend.chain_tip().await.unwrap();
    let session = manager
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: PolicyLock {
                    agent_pubkey: agent_pk,
                    policy_pubkey: signer.policy_pubkey(),
                    recovery_pubkey: signer.recovery_pubkey(),
                    csv_delay_blocks: 144,
                },
                treasury_destination: Destination(String::new()),
                cap_sats: 50_000,
                allowlisted_destinations: vec![payee.clone()],
                expires_at: tip.unix_time + 10_000,
            },
            None,
            None,
            Some(agent_recovery_pk),
            Some(signer.recovery_pubkey()),
            Some(144),
        )
        .await
        .unwrap();

    // The offline test has no reachable Ark server, so seed the persisted funding record
    // directly from a wallet-derived keypair instead of calling new_address_with_index().
    let (user_keypair, funding_key_index) = backend
        .wallet()
        .derive_store_next_keypair()
        .await
        .unwrap();
    let funding_pubkey = user_keypair.public_key();
    let funding = store
        .insert_session_funding(SessionFunding {
            session_id: session.session_id.clone(),
            address: format!("tark1offlinefunding{:055}", funding_key_index),
            key_index: funding_key_index,
            user_pubkey: funding_pubkey,
            created_at: tip.unix_time,
        })
        .await
        .unwrap();
    let spec = DummyTestVtxoSpec {
        amount: Amount::from_sat(20_000),
        fee: Amount::from_sat(330),
        user_keypair,
        ..Default::default()
    };
    let (funding_tx, bark_vtxo) = spec.build();
    {
        let mut txs = esplora_state.txs.lock().unwrap();
        txs.insert(funding_tx.compute_txid(), funding_tx.clone());
        txs.insert(bark_vtxo.chain_anchor().txid, funding_tx);
    }
    backend
        .wallet()
        .import_vtxos(
            std::slice::from_ref(&bark_vtxo),
            BarkImportVtxoArgs {
                skip_status_check: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let bark_vtxo_amount = bark_vtxo.amount().to_sat();
    let lock_hex = session.policy_lock.canonical_lock_hex();
    let bark_discovered = DiscoveredVtxo {
        outpoint: bark_vtxo.point(),
        amount_sats: bark_vtxo_amount,
        policy_lock_hex: lock_hex.clone(),
        anchor_height: 850_000,
        expiry_height: 900_001,
        exit_depth: bark_vtxo.exit_depth(),
        user_pubkey: funding.user_pubkey,
    };

    // Second store-only vTXO is used to verify store reservation + idempotency bookkeeping
    // alongside the same Bark-backed session. Bind both transactionally while PENDING_FUNDING.
    let store_only_outpoint: bitcoin::OutPoint =
        format!("{}:1", "bb".repeat(32)).parse().unwrap();
    store
        .bind_pending_funding_vtxos(
            &session.session_id,
            &funding.user_pubkey,
            &lock_hex,
            vec![
                bark_discovered,
                DiscoveredVtxo {
                    outpoint: store_only_outpoint,
                    amount_sats: 5_000,
                    policy_lock_hex: lock_hex.clone(),
                    anchor_height: 850_000,
                    expiry_height: 900_000,
                    exit_depth: 0,
                    user_pubkey: funding.user_pubkey,
                },
            ],
            tip.unix_time,
        )
        .await
        .unwrap();

    // A spend that reaches Bark but is rejected by the wallet must roll back the reservation
    // and must not poison the idempotency key.
    let failed_spend = manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: session.session_id.clone(),
            idempotency_key: "bark-failed-spend".to_string(),
            destination: payee.clone(),
            amount_sats: 10_000,
            fee_sats: 0,
            explicit_outputs: None,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(failed_spend, VtxorunError::Backend(_)), "{failed_spend:?}");
    assert!(store
        .get_decision_by_idempotency_key(&session.session_id, "bark-failed-spend")
        .await
        .unwrap()
        .is_none());
    let details = manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 0);
    assert_eq!(details.session.reserved_sats, 0);
    assert_eq!(
        details
            .vtxos
            .iter()
            .filter(|v| v.status == VtxoStatus::Available)
            .count(),
        2
    );

    // Direct store reservation/commit/replay/conflict checks on the same SQLite store.
    let request_hash = "store-request-hash-1";
    let reservation = match store
        .reserve_spend_or_replay(
            &session.session_id,
            "store-idem-key",
            request_hash,
            4_000,
            0,
            tip.height,
            Vec::new(),
            tip.unix_time,
        )
        .await
        .unwrap()
    {
        ReserveOutcome::Reserved(reservation) => reservation,
        ReserveOutcome::Replayed(_) => panic!("unexpected replay before commit"),
    };
    assert_eq!(reservation.vtxo.outpoint, store_only_outpoint);
    let approved_decision = PolicyDecision {
        decision_id: reservation.decision_id.clone(),
        session_id: session.session_id.clone(),
        idempotency_key: "store-idem-key".to_string(),
        action: PolicyAction::ArkoorSpend,
        outcome: vtxorun_core::DecisionOutcome::Approved,
        requested_sats: 4_000,
        fee_sats: 0,
        destination: Some(payee.clone()),
        vtxo_id: Some(reservation.vtxo.vtxo_id.clone()),
        request_hash: request_hash.to_string(),
        rejection_reason: None,
        decision_payload_json: Some("{}".to_string()),
        created_at: tip.unix_time,
    };
    store
        .commit_spend_decision(
            &session.session_id,
            &reservation.vtxo.vtxo_id,
            4_000,
            "store-spent-txid",
            None,
            approved_decision,
            tip.unix_time,
        )
        .await
        .unwrap();

    match store
        .reserve_spend_or_replay(
            &session.session_id,
            "store-idem-key",
            request_hash,
            4_000,
            0,
            tip.height,
            Vec::new(),
            tip.unix_time + 1,
        )
        .await
        .unwrap()
    {
        ReserveOutcome::Replayed(decision) => {
            assert_eq!(decision.decision_id, reservation.decision_id);
            assert_eq!(decision.requested_sats, 4_000);
        }
        ReserveOutcome::Reserved(_) => panic!("expected cached idempotent replay"),
    }
    let conflict = store
        .reserve_spend_or_replay(
            &session.session_id,
            "store-idem-key",
            "different-request-hash",
            4_000,
            0,
            tip.height,
            Vec::new(),
            tip.unix_time + 1,
        )
        .await
        .unwrap_err();
    assert!(matches!(conflict, VtxorunError::IdempotencyConflict(_)));
    let details = manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(details.session.spent_sats, 4_000);
    assert_eq!(details.session.reserved_sats, 0);

    // Move the session to CLOSING, then exercise the real BarkBackend +
    // DefaultBarkRecoverySweepDriver path. The exit cannot become claimable offline, so the
    // store must remain uncommitted (vTXO still AVAILABLE, session still CLOSING, no decision).
    let closed_or_closing = manager.close_session(&session.session_id).await.unwrap();
    assert_eq!(closed_or_closing.status, SessionStatus::Closing);

    let bark_record = details
        .vtxos
        .iter()
        .find(|v| v.outpoint == bark_vtxo.point())
        .unwrap()
        .clone();
    let sweep_err = manager
        .recover_expired_vtxo(
            &session.session_id,
            &bark_record.vtxo_id,
            treasury,
            500,
            "bark-sweep-key".to_string(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(sweep_err, VtxorunError::Backend(_)),
        "unexpected recovery error: {sweep_err:?}"
    );

    let ark_vtxo_id: ArkVtxoId = bark_vtxo.point().into();
    assert!(
        backend
            .wallet()
            .exit_mgr()
            .get_exit_status(ark_vtxo_id, false, false)
            .await
            .unwrap()
            .is_some(),
        "default driver should have started a Bark unilateral exit; sweep error was: {sweep_err:?}"
    );

    let after_sweep = manager.get_session(&session.session_id).await.unwrap();
    assert_eq!(after_sweep.session.status, SessionStatus::Closing);
    let bark_after = after_sweep
        .vtxos
        .iter()
        .find(|v| v.vtxo_id == bark_record.vtxo_id)
        .unwrap();
    assert_eq!(bark_after.status, VtxoStatus::Sweeping);
    assert_eq!(after_sweep.recovery_status, "SWEEPING");
    assert!(after_sweep.exit_maturing);
    assert!(store
        .get_decision_by_idempotency_key(&session.session_id, "bark-sweep-key")
        .await
        .unwrap()
        .is_none());

    // Keep the type referenced so the test fails if the server drops the default driver export.
    let _default_driver = DefaultBarkRecoverySweepDriver::new();

    drop(manager);
    drop(backend);
    esplora_handle.abort();
    let _ = std::fs::remove_dir_all(&data_dir);
}
