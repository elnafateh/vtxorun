use std::env;
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use tonic::transport::Endpoint;
use tonic::Code;
use vtxorun_core::{
    compute_recovery_intent_digest, compute_spend_intent_digest, Destination, SessionId, VtxoId,
};
use vtxorun_server::grpc_uds::{proto, ControlPlaneClient};

type SmokeResult<T> = Result<T, Box<dyn Error>>;

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_secret_hex(value: &str) -> SmokeResult<SecretKey> {
    let bytes = value.as_bytes();
    if bytes.len() != 64 {
        return Err("secret hex must be 64 characters".into());
    }
    let nibble = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(32);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0]).ok_or("secret hex contains non-hex characters")?;
        let lo = nibble(pair[1]).ok_or("secret hex contains non-hex characters")?;
        out.push((hi << 4) | lo);
    }
    SecretKey::from_slice(&out).map_err(|e| e.into())
}

fn secret_from_env(name: &str, default: [u8; 32]) -> SmokeResult<SecretKey> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => decode_secret_hex(value.trim()),
        _ => Ok(SecretKey::from_slice(&default)?),
    }
}

fn sign_digest(secp: &Secp256k1<secp256k1::All>, secret: &SecretKey, digest: [u8; 32]) -> String {
    let keypair = Keypair::from_secret_key(secp, secret);
    let signature =
        secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
    hex_bytes(signature.as_ref())
}

fn print_details(label: &str, details: &proto::SessionDetailsMessage) {
    let session = details.session.as_ref();
    let session_id = session.map(|s| s.session_id.as_str()).unwrap_or("");
    let status = session.map(|s| s.status.as_str()).unwrap_or("");
    let spent = session.map(|s| s.spent_sats).unwrap_or(0);
    let reserved = session.map(|s| s.reserved_sats).unwrap_or(0);
    let sweep_txid = details.sweep_txid.as_deref().unwrap_or("<none>");
    println!(
        "{label}: session_id={session_id} status={status} spent_sats={spent} reserved_sats={reserved} recovery_status={} sweep_txid={sweep_txid} exit_maturing={} vtxos={}",
        details.recovery_status,
        details.exit_maturing,
        details.vtxos.len()
    );
    for vtxo in &details.vtxos {
        println!(
            "  vtxo: id={} amount_sats={} status={} outpoint={} spent_by_txid={}",
            vtxo.vtxo_id,
            vtxo.amount_sats,
            vtxo.status,
            vtxo.outpoint,
            vtxo.spent_by_txid.as_deref().unwrap_or("<none>")
        );
    }
}

fn expect_code(result: Result<tonic::Response<proto::SpendResponse>, tonic::Status>, expected: Code, label: &str) -> SmokeResult<()>
{
    match result {
        Ok(_) => Err(format!("{label}: expected {expected:?}, got success").into()),
        Err(status) => {
            println!("{label}: code={:?} message={}", status.code(), status.message());
            if status.code() != expected {
                return Err(format!("{label}: expected {expected:?}, got {:?}", status.code()).into());
            }
            Ok(())
        }
    }
}

fn expect_recover_code(
    result: Result<tonic::Response<proto::RecoveryResponse>, tonic::Status>,
    expected: Code,
    label: &str,
) -> SmokeResult<()> {
    match result {
        Ok(_) => Err(format!("{label}: expected {expected:?}, got success").into()),
        Err(status) => {
            println!("{label}: code={:?} message={}", status.code(), status.message());
            if status.code() != expected {
                return Err(format!("{label}: expected {expected:?}, got {:?}", status.code()).into());
            }
            Ok(())
        }
    }
}

fn print_spend(label: &str, response: &proto::SpendResponse) {
    let cosign = response.policy_cosign.as_ref();
    println!(
        "{label}: decision_id={} arkoor_txid={} requested_sats={} fee_sats={} change_sats={} change_vtxo_id={} replayed={} spend_intent_digest_hex={} policy_signature_hex={} cosign_scheme={} cosign_policy_pubkey_hex={} cosign_agent_pubkey_hex={} cosign_policy_digest_hex={}",
        response.decision_id,
        response.arkoor_txid,
        response.requested_sats,
        response.fee_sats,
        response.change_sats,
        response.change_vtxo_id.as_deref().unwrap_or("<none>"),
        response.replayed,
        response.spend_intent_digest_hex,
        response.policy_signature_hex,
        cosign.map(|c| c.scheme.as_str()).unwrap_or(""),
        cosign.map(|c| c.policy_pubkey_hex.as_str()).unwrap_or(""),
        cosign.map(|c| c.agent_pubkey_hex.as_str()).unwrap_or(""),
        cosign.map(|c| c.policy_digest_hex.as_str()).unwrap_or("")
    );
}

fn print_recovery(label: &str, response: &proto::RecoveryResponse) {
    println!(
        "{label}: decision_id={} vtxo_id={} sweep_txid={} sweep_amount_sats={} replayed={} status={} exit_maturing={} recovery_signature_hex={}",
        response.decision_id,
        response.vtxo_id,
        response.sweep_txid,
        response.sweep_amount_sats,
        response.replayed,
        response.status,
        response.exit_maturing,
        response.recovery_signature_hex
    );
}

#[tokio::main]
async fn main() -> SmokeResult<()> {
    let socket_path = env::var("VTXORUN_UDS_SOCKET")?;
    let read_only = matches!(
        env::var("VTXORUN_SMOKE_READ_ONLY").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    );
    let secp = Secp256k1::new();
    let policy_secret = secret_from_env("VTXORUN_SMOKE_POLICY_SECRET_HEX", [0x11; 32])?;
    let recovery_secret = secret_from_env("VTXORUN_SMOKE_RECOVERY_SECRET_HEX", [0x22; 32])?;
    let agent_recovery_secret = secret_from_env(
        "VTXORUN_SMOKE_AGENT_RECOVERY_SECRET_HEX",
        [0x44; 32],
    )?;
    let agent_secret = match env::var("VTXORUN_SMOKE_AGENT_SECRET_HEX") {
        Ok(value) if !value.trim().is_empty() => decode_secret_hex(value.trim())?,
        _ => SecretKey::new(&mut secp256k1::rand::thread_rng()),
    };
    let policy_pk = PublicKey::from_secret_key(&secp, &policy_secret);
    let recovery_pk = PublicKey::from_secret_key(&secp, &recovery_secret);
    let agent_recovery_pk = PublicKey::from_secret_key(&secp, &agent_recovery_secret);
    let agent_pk = PublicKey::from_secret_key(&secp, &agent_secret);

    let endpoint = Endpoint::try_from(format!("unix://{socket_path}"))?;
    let channel = endpoint.connect().await?;
    let mut client = ControlPlaneClient::new(channel);
    println!("UDS connected: socket={socket_path}");

    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let create_key = format!("agent-smoke-create-{}", now.as_nanos());
    let expires_at = i64::try_from(now.as_secs())? + 3600;
    let created = client
        .create_session(proto::CreateSessionRequest {
            agent_pubkey_hex: agent_pk.to_string(),
            policy_pubkey_hex: policy_pk.to_string(),
            recovery_pubkey_hex: recovery_pk.to_string(),
            treasury_destination: String::new(),
            csv_delay_blocks: 144,
            cap_sats: 50_000,
            allowlisted_destinations: vec!["tark1-agent-smoke-payee".to_string()],
            expires_at,
            session_id: String::new(),
            idempotency_key: create_key,
            agent_recovery_pubkey_hex: agent_recovery_pk.to_string(),
            server_recovery_pubkey_hex: recovery_pk.to_string(),
            recovery_csv_blocks: Some(144),
        })
        .await?
        .into_inner();
    println!(
        "CreateSession: session_id={} status={} agent_pubkey_hex={} policy_pubkey_hex={} recovery_pubkey_hex={}",
        created.session_id,
        created.status,
        created.agent_pubkey_hex,
        policy_pk,
        recovery_pk
    );
    let created_details = client
        .get_session(proto::GetSessionRequest {
            session_id: created.session_id.clone(),
        })
        .await?
        .into_inner();
    print_details("GetSession(created)", &created_details);

    // Read-only cross-role / malformed signature checks never reach the sweep driver.
    let probe_destination = "tark1-agent-smoke-probe".to_string();
    let probe_digest = compute_spend_intent_digest(
        &SessionId(created.session_id.clone()),
        &Destination(probe_destination.clone()),
        1_000,
        0,
        "agent-smoke-cross-role-probe",
        None,
        false,
    );
    let recovery_as_agent = sign_digest(&secp, &recovery_secret, probe_digest);
    expect_code(
        client
            .spend(proto::SpendRequest {
                session_id: created.session_id.clone(),
                idempotency_key: "agent-smoke-cross-role-probe".to_string(),
                destination: probe_destination,
                amount_sats: 1_000,
                fee_sats: 0,
                agent_signature_hex: recovery_as_agent,
                explicit_outputs: Vec::new(),
                allow_dust_change: false,
            })
            .await,
        Code::InvalidArgument,
        "Spend(cross_role_recovery_sig)",
    )?;
    let missing_agent_sig = client
        .spend(proto::SpendRequest {
            session_id: created.session_id.clone(),
            idempotency_key: "agent-smoke-missing-agent-sig".to_string(),
            destination: "tark1-agent-smoke-probe2".to_string(),
            amount_sats: 1_000,
            fee_sats: 0,
            agent_signature_hex: String::new(),
            explicit_outputs: Vec::new(),
                allow_dust_change: false,
        })
        .await
        .unwrap_err();
    println!(
        "Spend(missing_agent_signature): code={:?} message={}",
        missing_agent_sig.code(),
        missing_agent_sig.message()
    );
    if missing_agent_sig.code() != Code::InvalidArgument {
        return Err("missing agent signature was not InvalidArgument".into());
    }

    if read_only {
        println!("Read-only smoke complete; skipping funded Spend/Recover actions.");
        return Ok(());
    }

    let spend_session_id = env::var("VTXORUN_SMOKE_SPEND_SESSION_ID")
        .map_err(|_| "VTXORUN_SMOKE_SPEND_SESSION_ID is required for full smoke")?;
    let recover_session_id = env::var("VTXORUN_SMOKE_RECOVER_SESSION_ID")
        .map_err(|_| "VTXORUN_SMOKE_RECOVER_SESSION_ID is required for full smoke")?;

    let spend_details = client
        .get_session(proto::GetSessionRequest {
            session_id: spend_session_id.clone(),
        })
        .await?
        .into_inner();
    print_details("GetSession(spend)", &spend_details);
    let spend_session = spend_details
        .session
        .as_ref()
        .ok_or("spend session missing")?;
    let destination = spend_session
        .allowlisted_destinations
        .first()
        .cloned()
        .ok_or("spend session has no allowlisted destination")?;
    let spend_vtxo = spend_details
        .vtxos
        .iter()
        .find(|vtxo| vtxo.status == "AVAILABLE")
        .ok_or("spend session has no AVAILABLE vtxo")?;
    let spend_amount = 2_000u64.min(spend_vtxo.amount_sats / 2).max(1);
    let spend_idem = "agent-smoke-spend-1";

    let cross_role_spend_digest = compute_spend_intent_digest(
        &SessionId(spend_session_id.clone()),
        &Destination(destination.clone()),
        spend_amount,
        0,
        spend_idem,
        None,
        false,
    );
    let recovery_as_spend_sig = sign_digest(&secp, &recovery_secret, cross_role_spend_digest);
    expect_code(
        client
            .spend(proto::SpendRequest {
                session_id: spend_session_id.clone(),
                idempotency_key: spend_idem.to_string(),
                destination: destination.clone(),
                amount_sats: spend_amount,
                fee_sats: 0,
                agent_signature_hex: recovery_as_spend_sig,
                explicit_outputs: Vec::new(),
                allow_dust_change: false,
            })
            .await,
        Code::InvalidArgument,
        "Spend(cross_role_recovery_sig)",
    )?;

    let spend_sig = sign_digest(&secp, &agent_secret, cross_role_spend_digest);
    let spend_request = proto::SpendRequest {
        session_id: spend_session_id.clone(),
        idempotency_key: spend_idem.to_string(),
        destination: destination.clone(),
        amount_sats: spend_amount,
        fee_sats: 0,
        agent_signature_hex: spend_sig,
        explicit_outputs: Vec::new(),
                allow_dust_change: false,
    };
    let spend = client.spend(spend_request.clone()).await?.into_inner();
    print_spend("Spend(positive)", &spend);
    if spend.replayed {
        return Err("fresh spend unexpectedly reported replayed=true".into());
    }
    let spend_replay = client.spend(spend_request).await?.into_inner();
    print_spend("Spend(replay)", &spend_replay);
    if !spend_replay.replayed
        || spend_replay.decision_id != spend.decision_id
        || spend_replay.arkoor_txid != spend.arkoor_txid
    {
        return Err("spend replay did not match the original decision/txid".into());
    }

    let conflict_amount = spend_amount + 500;
    let conflict_digest = compute_spend_intent_digest(
        &SessionId(spend_session_id.clone()),
        &Destination(destination.clone()),
        conflict_amount,
        0,
        spend_idem,
        None,
        false,
    );
    let conflict_sig = sign_digest(&secp, &agent_secret, conflict_digest);
    expect_code(
        client
            .spend(proto::SpendRequest {
                session_id: spend_session_id.clone(),
                idempotency_key: spend_idem.to_string(),
                destination,
                amount_sats: conflict_amount,
                fee_sats: 0,
                agent_signature_hex: conflict_sig,
                explicit_outputs: Vec::new(),
                allow_dust_change: false,
            })
            .await,
        Code::Aborted,
        "Spend(conflict_payload)",
    )?;
    let spend_after = client
        .get_session(proto::GetSessionRequest {
            session_id: spend_session_id,
        })
        .await?
        .into_inner();
    print_details("GetSession(spend_after)", &spend_after);

    let recover_details = client
        .get_session(proto::GetSessionRequest {
            session_id: recover_session_id.clone(),
        })
        .await?
        .into_inner();
    print_details("GetSession(recover)", &recover_details);
    let recovery_session = recover_details
        .session
        .as_ref()
        .ok_or("recover session missing")?;
    let treasury = recovery_session.treasury_address.clone();
    let recover_vtxo = recover_details
        .vtxos
        .iter()
        .find(|vtxo| vtxo.status == "AVAILABLE")
        .ok_or("recover session has no AVAILABLE vtxo")?;
    let recover_idem = "agent-smoke-recover-1";
    let recover_fee = 500u64;
    let recover_digest = compute_recovery_intent_digest(
        &SessionId(recover_session_id.clone()),
        &VtxoId(recover_vtxo.vtxo_id.clone()),
        &Destination(treasury.clone()),
        recover_fee,
        recover_idem,
    );
    let agent_as_recovery_sig = sign_digest(&secp, &agent_secret, recover_digest);
    expect_recover_code(
        client
            .recover(proto::RecoverRequest {
                session_id: recover_session_id.clone(),
                vtxo_id: recover_vtxo.vtxo_id.clone(),
                fee_sats: recover_fee,
                idempotency_key: recover_idem.to_string(),
                agent_recovery_signature_hex: agent_as_recovery_sig,
            })
            .await,
        Code::InvalidArgument,
        "Recover(cross_role_agent_sig)",
    )?;

    let recover_sig = sign_digest(&secp, &agent_recovery_secret, recover_digest);
    let recover_request = proto::RecoverRequest {
        session_id: recover_session_id.clone(),
        vtxo_id: recover_vtxo.vtxo_id.clone(),
        fee_sats: recover_fee,
        idempotency_key: recover_idem.to_string(),
        agent_recovery_signature_hex: recover_sig,
    };
    let recovery = client.recover(recover_request.clone()).await?.into_inner();
    print_recovery("Recover(positive)", &recovery);
    if recovery.replayed || recovery.status != "SETTLED" {
        return Err("fresh recovery did not settle cleanly".into());
    }
    let recovery_replay = client.recover(recover_request).await?.into_inner();
    print_recovery("Recover(replay)", &recovery_replay);
    if !recovery_replay.replayed
        || recovery_replay.sweep_txid != recovery.sweep_txid
        || recovery_replay.status != recovery.status
    {
        return Err("recovery replay did not return the persisted sweep metadata".into());
    }

    let conflict_recover_digest = compute_recovery_intent_digest(
        &SessionId(recover_session_id.clone()),
        &VtxoId(recover_vtxo.vtxo_id.clone()),
        &Destination(treasury),
        recover_fee - 100,
        recover_idem,
    );
    let conflict_recover_sig = sign_digest(&secp, &agent_recovery_secret, conflict_recover_digest);
    expect_recover_code(
        client
            .recover(proto::RecoverRequest {
                session_id: recover_session_id.clone(),
                vtxo_id: recover_vtxo.vtxo_id.clone(),
                fee_sats: recover_fee - 100,
                idempotency_key: recover_idem.to_string(),
                agent_recovery_signature_hex: conflict_recover_sig,
            })
            .await,
        Code::Aborted,
        "Recover(conflict_payload)",
    )?;

    let recover_after = client
        .get_session(proto::GetSessionRequest {
            session_id: recover_session_id,
        })
        .await?
        .into_inner();
    print_details("GetSession(recover_after)", &recover_after);
    if recover_after.recovery_status != "SETTLED"
        || recover_after.exit_maturing
        || recover_after.sweep_txid.as_deref() != Some(recovery.sweep_txid.as_str())
    {
        return Err("post-recovery metadata mismatch".into());
    }
    Ok(())
}
