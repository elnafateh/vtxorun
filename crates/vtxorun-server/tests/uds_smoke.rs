#![cfg(all(feature = "grpc-uds", unix))]

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use secp256k1::{PublicKey, Secp256k1, SecretKey};
use tokio::sync::oneshot;
use vtxorun_core::{
    Destination, InProcessPolicySigner, MockArkBackend, PolicyLock, SessionId,
};
use vtxorun_server::grpc_uds::UdsServer;
use vtxorun_server::{Clock, CreateSessionCommand, SessionManager};
use vtxorun_store::{SessionStore, SqliteStore};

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

fn temp_socket_path() -> std::path::PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "vtxorun-uds-smoke-{}-{nonce}.sock",
        std::process::id()
    ))
}

#[tokio::test]
async fn uds_smoke_binary_exercises_full_control_plane_contract() {
    let secp = Secp256k1::new();
    let policy_sk = SecretKey::from_slice(&[0x11; 32]).unwrap();
    let recovery_sk = SecretKey::from_slice(&[0x22; 32]).unwrap();
    let agent_sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
    let agent_recovery_sk = SecretKey::from_slice(&[0x44; 32]).unwrap();
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
    let agent_recovery_pk = PublicKey::from_secret_key(&secp, &agent_recovery_sk);
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let store = Arc::new(SqliteStore::in_memory().unwrap());
    store.migrate().await.unwrap();
    let backend = Arc::new(MockArkBackend::new(850_000, 1_700_000_000, 2));
    let clock = Arc::new(TestClock::new(1_700_000_000));
    let manager = Arc::new(
        SessionManager::new(store.clone(), signer.clone(), backend.clone())
            .with_clock(clock.clone()),
    );

    let lock = PolicyLock {
        agent_pubkey: agent_pk,
        policy_pubkey: signer.policy_pubkey(),
        recovery_pubkey: signer.recovery_pubkey(),
        csv_delay_blocks: 144,
    };
    let lock_hex = lock.canonical_lock_hex();

    let make_session = |expires_at: i64| CreateSessionCommand {
        policy_lock: lock.clone(),
        treasury_destination: Destination(String::new()),
        cap_sats: 50_000,
        allowlisted_destinations: vec![Destination("tark1-smoke-payee".to_string())],
        expires_at,
    };

    let spend_session = manager
        .create_session_idempotent_with_treasury(
            make_session(1_800_000_000),
            None,
            None,
            Some(agent_recovery_pk),
            Some(signer.recovery_pubkey()),
            Some(144),
        )
        .await
        .unwrap();
    let spend_vtxo = backend.fund_session_vtxo(
        spend_session.session_id.clone(),
        10_000,
        lock_hex.clone(),
        900_000,
    );
    manager
        .fund_and_activate_session(&spend_session.session_id, spend_vtxo)
        .await
        .unwrap();

    let recover_session = manager
        .create_session_idempotent_with_treasury(
            make_session(1_700_001_000),
            None,
            None,
            Some(agent_recovery_pk),
            Some(signer.recovery_pubkey()),
            Some(144),
        )
        .await
        .unwrap();
    let recover_vtxo = backend.fund_session_vtxo(
        recover_session.session_id.clone(),
        10_000,
        lock_hex,
        900_000,
    );
    manager
        .fund_and_activate_session(&recover_session.session_id, recover_vtxo)
        .await
        .unwrap();

    backend.advance_blocks(144, 56_400);
    clock.advance(56_400);

    let socket_path = temp_socket_path();
    let server = UdsServer::bind(&socket_path).unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let server_manager = manager.clone();
    let server_task = tokio::spawn(async move {
        server
            .serve(server_manager, async move {
                let _ = shutdown_rx.await;
            })
            .await
    });

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_vtxorun-agent-smoke"))
        .env("VTXORUN_UDS_SOCKET", &socket_path)
        .env("VTXORUN_SMOKE_AGENT_SECRET_HEX", "33".repeat(32))
        .env("VTXORUN_SMOKE_POLICY_SECRET_HEX", "11".repeat(32))
        .env("VTXORUN_SMOKE_RECOVERY_SECRET_HEX", "22".repeat(32))
        .env("VTXORUN_SMOKE_AGENT_RECOVERY_SECRET_HEX", "44".repeat(32))
        .env(
            "VTXORUN_SMOKE_SPEND_SESSION_ID",
            spend_session.session_id.0.clone(),
        )
        .env(
            "VTXORUN_SMOKE_RECOVER_SESSION_ID",
            recover_session.session_id.0.clone(),
        )
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stdout}");
    if !stderr.is_empty() {
        eprintln!("{stderr}");
    }
    assert!(
        output.status.success(),
        "smoke binary failed with status {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );

    assert!(stdout.contains("Spend(cross_role_recovery_sig): code=InvalidArgument"));
    assert!(stdout.contains("Spend(positive):"));
    assert!(stdout.contains("Spend(replay):"));
    assert!(stdout.contains("replayed=true"));
    assert!(stdout.contains("Spend(conflict_payload): code=Aborted"));
    assert!(stdout.contains("Recover(cross_role_agent_sig): code=InvalidArgument"));
    assert!(stdout.contains("Recover(positive):"));
    assert!(stdout.contains("Recover(replay):"));
    assert!(stdout.contains("Recover(conflict_payload): code=Aborted"));
    assert!(stdout.contains("recovery_status=SETTLED"));
    assert!(stdout.contains("exit_maturing=false"));
    assert_eq!(backend.swept_txids().len(), 1);

    let spend_after = manager
        .get_session(&SessionId(spend_session.session_id.0.clone()))
        .await
        .unwrap();
    assert_eq!(spend_after.session.spent_sats, 2_000);

    shutdown_tx.send(()).unwrap();
    server_task.await.unwrap().unwrap();
    assert!(!socket_path.exists());
}
