use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::Network;
use reqwest::header::HeaderMap;
use reqwest::Method;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use uuid::Uuid;
use vtxorun_client::{
    parse_header_pair, CreateSessionParams, L402HttpClient, VtxorunClient,
};
use vtxorun_core::{bytes_to_hex, RecoveryMode};

fn usage() {
    eprintln!(
        r#"vtxorun-agent — Agent L402 / Lightning / Ark CLI for vtxorun-server

GLOBAL ENV / FLAGS:
  --server <url>             vtxorun-server base URL (env: VTXORUN_SERVER_URL, default: http://127.0.0.1:8080)
  --network <net>            bitcoin|signet|testnet|regtest (env: VTXORUN_NETWORK, default: signet)
  --operator-token <tok>     Operator bearer token for admin commands (env: VTXORUN_OPERATOR_TOKEN)
  --agent-sk <hex>           32-byte agent secret key hex (env: VTXORUN_AGENT_SK_HEX)
  --recovery-sk <hex>        32-byte agent recovery secret key hex (env: VTXORUN_AGENT_RECOVERY_SK_HEX)

COMMANDS:
  keygen
  wallet-address
  session create --cap <sats> --allow <dest> [--allow <dest>...] [--ttl <secs>] [--csv <blocks>] [--session-id <id>] [--idem <key>]
  session get --session <id>
  session funding-address --session <id>
  session sync --session <id>
  session pause --session <id>
  session resume --session <id>
  session consolidate --session <id> [--if-needed]
  session close --session <id> [--reason <text>]
  session recover --session <id> [--mode auto|cooperative_offboard|unilateral_exit] [--fee-rate <sat_vb>] [--idem <key>]
  spend --session <id> --to <tark1...> --amount <sats> [--allow-dust-change] [--idem <key>]
  pay-l402 --session <id> --www-authenticate <header> --max-fee <sats> [--no-wait] [--idem <key>]
  pay-bolt11 --session <id> --invoice <bolt11> --max-fee <sats> [--amount <sats>] [--macaroon <mac>] [--no-wait] [--idem <key>]
  pay-offer --session <id> --offer <lno1...> --max-fee <sats> [--amount <sats>] [--no-wait] [--idem <key>]
  pay-lnaddr --session <id> --address <user@domain> --amount <sats> --max-fee <sats> [--comment <text>] [--no-wait] [--idem <key>]
  fetch --session <id> --url <http://...> --max-fee <sats> [--method GET|POST|...] [--data <body_str>] [--header 'K: V'] [--idem-prefix <prefix>]
"#
    );
}

fn parse_network(raw: &str) -> Result<Network, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bitcoin" | "mainnet" => Ok(Network::Bitcoin),
        "testnet" | "testnet3" => Ok(Network::Testnet),
        "testnet4" => Ok(Network::Testnet4),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unsupported network '{other}'")),
    }
}

fn take_opt(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        i += 1;
    }
    None
}

fn take_all_opts(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn require_opt(args: &[String], flag: &str) -> Result<String, String> {
    take_opt(args, flag).ok_or_else(|| format!("missing required flag {flag}"))
}

fn require_u64(args: &[String], flag: &str) -> Result<u64, String> {
    let raw = require_opt(args, flag)?;
    raw.parse::<u64>()
        .map_err(|e| format!("invalid integer for {flag} ('{raw}'): {e}"))
}

fn build_client(args: &[String]) -> Result<VtxorunClient, String> {
    let server = take_opt(args, "--server")
        .or_else(|| std::env::var("VTXORUN_SERVER_URL").ok())
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    let network_raw = take_opt(args, "--network")
        .or_else(|| std::env::var("VTXORUN_NETWORK").ok())
        .unwrap_or_else(|| "signet".to_string());
    let network = parse_network(&network_raw)?;
    let agent_sk = take_opt(args, "--agent-sk")
        .or_else(|| std::env::var("VTXORUN_AGENT_SK_HEX").ok())
        .ok_or_else(|| "missing --agent-sk or VTXORUN_AGENT_SK_HEX".to_string())?;
    let recovery_sk = take_opt(args, "--recovery-sk")
        .or_else(|| std::env::var("VTXORUN_AGENT_RECOVERY_SK_HEX").ok());
    let operator_token = take_opt(args, "--operator-token")
        .or_else(|| std::env::var("VTXORUN_OPERATOR_TOKEN").ok());

    let mut client =
        VtxorunClient::from_hex_keys(server, network, &agent_sk, recovery_sk.as_deref())
            .map_err(|e| e.to_string())?;
    if let Some(tok) = operator_token {
        client = client.with_operator_token(tok);
    }
    Ok(client)
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || has_flag(&args, "--help") || has_flag(&args, "-h") {
        usage();
        return Ok(());
    }

    // Find the first positional subcommand (skipping leading --flag value pairs).
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with("--") {
            let is_bool = matches!(
                args[i].as_str(),
                "--allow-dust-change" | "--no-wait" | "--if-needed" | "--help"
            );
            i += if is_bool { 1 } else { 2 };
        } else {
            pos.push(args[i].as_str());
            i += 1;
        }
    }

    let cmd = pos.first().copied().ok_or_else(|| {
        usage();
        "no command specified".to_string()
    })?;

    match cmd {
        "keygen" => {
            let secp = Secp256k1::new();
            let mut rng = secp256k1::rand::thread_rng();
            let agent_sk = SecretKey::new(&mut rng);
            let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
            let recovery_sk = SecretKey::new(&mut rng);
            let recovery_pk = PublicKey::from_secret_key(&secp, &recovery_sk);
            let out = serde_json::json!({
                "agent_sk_hex": bytes_to_hex(&agent_sk.secret_bytes()),
                "agent_pubkey_hex": agent_pk.to_string(),
                "agent_recovery_sk_hex": bytes_to_hex(&recovery_sk.secret_bytes()),
                "agent_recovery_pubkey_hex": recovery_pk.to_string(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            Ok(())
        }
        "wallet-address" => {
            let server = take_opt(&args, "--server")
                .or_else(|| std::env::var("VTXORUN_SERVER_URL").ok())
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
            let dummy = SecretKey::from_slice(&[0x01; 32]).unwrap();
            let mut client = VtxorunClient::new(server, Network::Signet, dummy, None);
            if let Some(tok) = take_opt(&args, "--operator-token")
                .or_else(|| std::env::var("VTXORUN_OPERATOR_TOKEN").ok())
            {
                client = client.with_operator_token(tok);
            }
            let info = client.wallet_address().await.map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&info).unwrap());
            Ok(())
        }
        "session" => {
            let sub = pos.get(1).copied().ok_or_else(|| {
                "missing session subcommand (create|get|funding-address|sync|pause|resume|close|recover)".to_string()
            })?;
            let client = build_client(&args)?;
            match sub {
                "create" => {
                    let cap_sats = require_u64(&args, "--cap")?;
                    let allowlisted = take_all_opts(&args, "--allow");
                    let ttl_secs: i64 = take_opt(&args, "--ttl")
                        .map(|s| s.parse::<i64>().map_err(|e| e.to_string()))
                        .transpose()?
                        .unwrap_or(3600);
                    let csv_delay_blocks: u32 = take_opt(&args, "--csv")
                        .map(|s| s.parse::<u32>().map_err(|e| e.to_string()))
                        .transpose()?
                        .unwrap_or(144);
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let session = client
                        .create_session(CreateSessionParams {
                            cap_sats,
                            allowlisted_destinations: allowlisted,
                            expires_at: now + ttl_secs,
                            csv_delay_blocks,
                            session_id: take_opt(&args, "--session-id"),
                            idempotency_key: take_opt(&args, "--idem"),
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&session).unwrap());
                    Ok(())
                }
                "get" => {
                    let sid = require_opt(&args, "--session")?;
                    let details = client.get_session(&sid).await.map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&details).unwrap());
                    Ok(())
                }
                "funding-address" => {
                    let sid = require_opt(&args, "--session")?;
                    let info = client
                        .session_funding_address(&sid)
                        .await
                        .map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&info).unwrap());
                    Ok(())
                }
                "sync" => {
                    let sid = require_opt(&args, "--session")?;
                    let details = client.sync_session(&sid).await.map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&details).unwrap());
                    Ok(())
                }
                "pause" => {
                    let sid = require_opt(&args, "--session")?;
                    let s = client.pause_session(&sid).await.map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&s).unwrap());
                    Ok(())
                }
                "resume" => {
                    let sid = require_opt(&args, "--session")?;
                    let s = client
                        .resume_session(&sid)
                        .await
                        .map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&s).unwrap());
                    Ok(())
                }
                "consolidate" => {
                    let sid = require_opt(&args, "--session")?;
                    let force = !has_flag(&args, "--if-needed");
                    let receipt = client
                        .consolidate_session(&sid, force)
                        .await
                        .map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&receipt).unwrap());
                    Ok(())
                }
                "close" => {
                    let sid = require_opt(&args, "--session")?;
                    let reason = take_opt(&args, "--reason");
                    let s = client
                        .close_session(&sid, reason.as_deref())
                        .await
                        .map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&s).unwrap());
                    Ok(())
                }
                "recover" => {
                    let sid = require_opt(&args, "--session")?;
                    let mode_raw = take_opt(&args, "--mode").unwrap_or_else(|| "AUTO".to_string());
                    let mode = RecoveryMode::from_str(&mode_raw).map_err(|e| e.to_string())?;
                    let fee_rate = take_opt(&args, "--fee-rate")
                        .map(|s| s.parse::<u64>().map_err(|e| e.to_string()))
                        .transpose()?;
                    let idem = take_opt(&args, "--idem")
                        .unwrap_or_else(|| format!("rec-{}", Uuid::new_v4()));
                    let resp = client
                        .recover_session(&sid, mode, fee_rate, &idem)
                        .await
                        .map_err(|e| e.to_string())?;
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                    Ok(())
                }
                other => Err(format!("unknown session subcommand '{other}'")),
            }
        }
        "spend" => {
            let client = build_client(&args)?;
            let sid = require_opt(&args, "--session")?;
            let to = require_opt(&args, "--to")?;
            let amount = require_u64(&args, "--amount")?;
            let allow_dust = has_flag(&args, "--allow-dust-change");
            let idem =
                take_opt(&args, "--idem").unwrap_or_else(|| format!("spend-{}", Uuid::new_v4()));
            let resp = client
                .spend_arkoor(&sid, &to, amount, allow_dust, &idem)
                .await
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        "pay-l402" => {
            let client = build_client(&args)?;
            let sid = require_opt(&args, "--session")?;
            let www_auth = require_opt(&args, "--www-authenticate")?;
            let max_fee = require_u64(&args, "--max-fee")?;
            let wait = !has_flag(&args, "--no-wait");
            let idem =
                take_opt(&args, "--idem").unwrap_or_else(|| format!("l402-{}", Uuid::new_v4()));
            let resp = client
                .pay_l402_challenge(&sid, &www_auth, max_fee, &idem, wait)
                .await
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        "pay-bolt11" => {
            let client = build_client(&args)?;
            let sid = require_opt(&args, "--session")?;
            let invoice = require_opt(&args, "--invoice")?;
            let max_fee = require_u64(&args, "--max-fee")?;
            let amount = take_opt(&args, "--amount")
                .map(|s| s.parse::<u64>().map_err(|e| e.to_string()))
                .transpose()?;
            let macaroon = take_opt(&args, "--macaroon");
            let wait = !has_flag(&args, "--no-wait");
            let idem =
                take_opt(&args, "--idem").unwrap_or_else(|| format!("ln-{}", Uuid::new_v4()));
            let resp = client
                .pay_bolt11(
                    &sid,
                    &invoice,
                    amount,
                    macaroon.as_deref(),
                    max_fee,
                    &idem,
                    wait,
                )
                .await
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        "pay-offer" => {
            let client = build_client(&args)?;
            let sid = require_opt(&args, "--session")?;
            let offer = require_opt(&args, "--offer")?;
            let max_fee = require_u64(&args, "--max-fee")?;
            let amount = take_opt(&args, "--amount")
                .map(|s| s.parse::<u64>().map_err(|e| e.to_string()))
                .transpose()?;
            let wait = !has_flag(&args, "--no-wait");
            let idem =
                take_opt(&args, "--idem").unwrap_or_else(|| format!("offer-{}", Uuid::new_v4()));
            let resp = client
                .pay_bolt12_offer(&sid, &offer, amount, max_fee, &idem, wait)
                .await
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        "pay-lnaddr" => {
            let client = build_client(&args)?;
            let sid = require_opt(&args, "--session")?;
            let address = require_opt(&args, "--address")?;
            let amount = require_u64(&args, "--amount")?;
            let max_fee = require_u64(&args, "--max-fee")?;
            let comment = take_opt(&args, "--comment");
            let wait = !has_flag(&args, "--no-wait");
            let idem =
                take_opt(&args, "--idem").unwrap_or_else(|| format!("lnaddr-{}", Uuid::new_v4()));
            let resp = client
                .pay_lightning_address(&sid, &address, amount, comment.as_deref(), max_fee, &idem, wait)
                .await
                .map_err(|e| e.to_string())?;
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
            Ok(())
        }
        "fetch" => {
            let client = build_client(&args)?;
            let l402_http = L402HttpClient::new(client);
            let sid = require_opt(&args, "--session")?;
            let url = require_opt(&args, "--url")?;
            let max_fee = require_u64(&args, "--max-fee")?;
            let method_raw = take_opt(&args, "--method").unwrap_or_else(|| "GET".to_string());
            let method = Method::from_str(&method_raw.to_ascii_uppercase())
                .map_err(|e| format!("invalid HTTP method '{method_raw}': {e}"))?;
            let body = take_opt(&args, "--data").map(|s| s.into_bytes());
            let mut headers = HeaderMap::new();
            for raw_hdr in take_all_opts(&args, "--header") {
                let (k, v) = parse_header_pair(&raw_hdr).map_err(|e| e.to_string())?;
                headers.insert(k, v);
            }
            let idem_prefix = take_opt(&args, "--idem-prefix");
            let resp = l402_http
                .fetch(
                    &sid,
                    method,
                    &url,
                    if headers.is_empty() {
                        None
                    } else {
                        Some(headers)
                    },
                    body,
                    max_fee,
                    idem_prefix.as_deref(),
                )
                .await
                .map_err(|e| e.to_string())?;

            let summary = serde_json::json!({
                "status": resp.status.as_u16(),
                "used_cached_token": resp.used_cached_token,
                "payment": resp.payment,
                "body": resp.body_text(),
            });
            println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (run with --help)")),
    }
}
