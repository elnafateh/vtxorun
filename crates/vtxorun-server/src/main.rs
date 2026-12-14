use std::sync::Arc;

use vtxorun_core::{InProcessPolicySigner, MockArkBackend};
use vtxorun_server::{router, SessionManager};
use vtxorun_store::{SessionStore, SqliteStore};
use secp256k1::SecretKey;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = Arc::new(SqliteStore::open("vtxorun.db")?);
    store.migrate().await?;

    // Ephemeral dev keys for local daemon startup; production loads keys from KMS/HSM.
    let policy_sk = SecretKey::from_slice(&[0x11; 32])?;
    let recovery_sk = SecretKey::from_slice(&[0x22; 32])?;
    let signer = Arc::new(InProcessPolicySigner::new(policy_sk, recovery_sk));
    let backend = Arc::new(MockArkBackend::new(850_000, 1_700_000_000, 2));

    let manager = Arc::new(SessionManager::new(store, signer, backend));
    let app = router(manager);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    println!("vtxorun-server listening on http://127.0.0.1:8080");
    axum::serve(listener, app).await?;
    Ok(())
}
