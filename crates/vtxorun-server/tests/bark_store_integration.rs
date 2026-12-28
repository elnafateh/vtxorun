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
    AutoRefreshMode, BarkImportVtxoArgs, Destination, InProcessPolicySigner, PolicyLock,
    RecoveryMode, RecoveryStatus, SessionStatus, SessionWalletProvider, VtxorunError,
};
use vtxorun_server::{
    AuthorizeSpendCommand, BarkBackendConfig, CreateSessionCommand, RecoverSessionCommand,
    SessionManager,
};
use vtxorun_store::{SessionStore, SqliteStore};

#[derive(Clone)]
struct FakeEsploraState {
    tip_height: Arc<AtomicU32>,
    genesis_hash: String,
    txs: Arc<Mutex<HashMap<Txid, Transaction>>>,
}

async fn genesis_hash(State(state): State<FakeEsploraState>) -> String {
    state.genesis_hash
}

async fn block_hash(State(state): State<FakeEsploraState>, Path(_height): Path<u32>) -> String {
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
    std::env::temp_dir().join(format!("vtxorun-{label}-{}-{nonce}", std::process::id()))
}

fn regtest_address(secp: &Secp256k1<secp256k1::All>, seed: u8) -> Address {
    let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
    let pk = PublicKey::from_secret_key(secp, &sk);
    Address::p2tr(secp, pk.x_only_public_key().0, None, Network::Regtest)
}

#[tokio::test]
async fn per_session_bark_wallets_isolate_sessions_and_drive_unilateral_exit_offline() {
    // DummyTestVtxoSpec defaults to expiry_height=10_000, so tip=5_000 keeps it unexpired & spendable.
    let tip = 5_000;
    let (esplora_url, esplora_state, esplora_handle) = start_fake_esplora(tip).await;

    let root_dir = temp_data_dir("bark-v2-integration");
    std::fs::create_dir_all(&root_dir).unwrap();
    let config_path = root_dir.join("bark.toml");
    std::fs::write(
        &config_path,
        format!("esplora_address = \"{esplora_url}\"\nserver_address = \"http://127.0.0.1:1\"\n"),
    )
    .unwrap();

    let config = BarkBackendConfig {
        root_dir: root_dir.clone(),
        network: Network::Regtest,
        master_seed: [0x55; 64],
        config_path: Some(config_path),
        auto_refresh_mode: AutoRefreshMode::Delegated,
        max_open_wallets: 16,
        create_without_server: true,
        skip_recovery: true,
    };
    let provider = Arc::new(config.build_provider().unwrap());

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
    let payee = Destination(regtest_address(&secp, 0x32).to_string());

    let manager = Arc::new(SessionManager::new(
        store.clone(),
        signer.clone(),
        provider.clone(),
    ));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let make_cmd = || CreateSessionCommand {
        policy_lock: PolicyLock {
            agent_pubkey: agent_pk,
            policy_pubkey: signer.policy_pubkey(),
            recovery_pubkey: signer.recovery_pubkey(),
            csv_delay_blocks: 144,
        },
        treasury_destination: Destination(String::new()),
        cap_sats: 15_000,
        allowlisted_destinations: vec![payee.clone()],
        expires_at: now + 10_000,
    };

    let s1 = manager
        .create_session_idempotent_with_treasury(
            make_cmd(),
            None,
            None,
            Some(agent_recovery_pk),
            Some(signer.recovery_pubkey()),
            Some(144),
        )
        .await
        .unwrap();
    let s2 = manager
        .create_session_idempotent_with_treasury(
            make_cmd(),
            None,
            None,
            Some(agent_recovery_pk),
            Some(signer.recovery_pubkey()),
            Some(144),
        )
        .await
        .unwrap();

    // Open both isolated per-session Bark wallets; confirm Delegated strategy & distinct keys.
    let w1 = provider.open_bark_wallet(&s1.session_id).await.unwrap();
    let w2 = provider.open_bark_wallet(&s2.session_id).await.unwrap();
    assert_eq!(
        w1.wallet().config().auto_refresh_strategy.to_string(),
        "delegated"
    );
    assert_ne!(w1.data_dir(), w2.data_dir());

    let (kp1, _) = w1.wallet().derive_store_next_keypair().await.unwrap();
    let (kp2, _) = w2.wallet().derive_store_next_keypair().await.unwrap();
    assert_ne!(
        kp1.public_key(),
        kp2.public_key(),
        "HKDF-derived per-session Bark wallets must derive distinct keys"
    );

    // Import a 20_000 sat vTXO into s1's wallet (above its 15_000 cap -> 5_000 excess).
    let spec = DummyTestVtxoSpec {
        amount: Amount::from_sat(20_000),
        fee: Amount::from_sat(330),
        user_keypair: kp1,
        ..Default::default()
    };
    let (funding_tx, bark_vtxo) = spec.build();
    {
        let mut txs = esplora_state.txs.lock().unwrap();
        txs.insert(funding_tx.compute_txid(), funding_tx.clone());
        txs.insert(bark_vtxo.chain_anchor().txid, funding_tx);
    }
    w1.wallet()
        .import_vtxos(
            std::slice::from_ref(&bark_vtxo),
            BarkImportVtxoArgs {
                skip_status_check: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let vtxo_sats = bark_vtxo.amount().to_sat();
    assert_eq!(vtxo_sats, 19_670);

    // Sync s1 -> activates with pessimistic balance; s2 stays PENDING_FUNDING with 0 balance.
    let d1 = manager.sync_session(&s1.session_id).await.unwrap();
    let d2 = manager.sync_session(&s2.session_id).await.unwrap();
    assert_eq!(d1.session.status, SessionStatus::Active);
    assert_eq!(d1.balance.spendable_sats, vtxo_sats);
    assert_eq!(d1.balance.remaining_cap_sats, 15_000);
    assert_eq!(d1.balance.effective_spendable_sats, 15_000);
    assert_eq!(d1.balance.excess_above_cap_sats, vtxo_sats - 15_000);
    assert_eq!(d1.vtxos.len(), 1);
    assert_eq!(d2.session.status, SessionStatus::PendingFunding);
    assert_eq!(d2.balance.total_sats, 0);

    // Failed arkoor spend (offline/invalid Ark dest) rolls back reservation & does not poison key.
    let failed_spend = manager
        .authorize_spend(AuthorizeSpendCommand {
            session_id: s1.session_id.clone(),
            idempotency_key: "bark-failed-spend".to_string(),
            destination: payee.clone(),
            amount_sats: 10_000,
            allow_dust_change: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(failed_spend, VtxorunError::Backend(_)));
    assert!(store
        .get_decision_by_idempotency_key(&s1.session_id, "bark-failed-spend")
        .await
        .unwrap()
        .is_none());
    let after_fail = manager.get_session(&s1.session_id).await.unwrap();
    assert_eq!(after_fail.session.spent_sats, 0);
    assert_eq!(after_fail.session.reserved_sats, 0);

    // Shared master on-chain CPFP wallet is deterministically derived & exposed.
    let cpfp1 = provider.onchain_cpfp_info().await.unwrap().expect("shared CPFP wallet must be configured");
    let cpfp2 = provider.onchain_cpfp_info().await.unwrap().expect("shared CPFP wallet must be configured");
    assert_eq!(cpfp1.address, cpfp2.address);
    assert!(cpfp1.address.starts_with("bcrt1p"));
    assert_eq!(cpfp1.balance_sats, 0);
    assert!(root_dir.join("onchain-cpfp.sqlite").exists());

    // Close s1 and run session-level recovery (AUTO falls back to UNILATERAL_EXIT offline).
    let closing = manager.close_session(&s1.session_id).await.unwrap();
    assert_eq!(closing.status, SessionStatus::Closing);

    let rec = manager
        .recover_session(RecoverSessionCommand {
            session_id: s1.session_id.clone(),
            mode: RecoveryMode::Auto,
            fee_rate_sat_vb: Some(2),
            idempotency_key: "bark-session-recover".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(rec.mode_used, RecoveryMode::UnilateralExit);
    assert_eq!(rec.status, RecoveryStatus::Exiting);
    assert!(rec.exit_maturing);

    // Verify Bark's real unilateral exit state machine started tracking the vTXO,
    // and SessionDetails accurately reports active exit / CPFP state without false spendable balance.
    let ark_vtxo_id: ArkVtxoId = bark_vtxo.point().into();
    assert!(w1
        .wallet()
        .exit_mgr()
        .get_exit_status(ark_vtxo_id, false, false)
        .await
        .unwrap()
        .is_some());
    let details_exiting = manager.get_session(&s1.session_id).await.unwrap();
    assert_eq!(details_exiting.recovery_status, RecoveryStatus::Exiting);
    assert!(details_exiting.exit_maturing);
    assert_eq!(details_exiting.balance.effective_spendable_sats, 0);

    // Closing empty s2 unloads its Bark wallet from the pool automatically.
    let s2_closed = manager.close_session(&s2.session_id).await.unwrap();
    assert_eq!(s2_closed.status, SessionStatus::Closed);
    assert!(!provider.is_wallet_open(&s2.session_id));

    drop(w1);
    drop(w2);
    drop(manager);
    drop(provider);
    esplora_handle.abort();
    let _ = std::fs::remove_dir_all(&root_dir);
}
