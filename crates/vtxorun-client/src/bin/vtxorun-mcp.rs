use bitcoin::Network;
use vtxorun_client::mcp::{McpServer, McpServerConfig};
use vtxorun_client::VtxorunClient;

fn parse_network(raw: &str) -> Result<Network, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bitcoin" | "mainnet" => Ok(Network::Bitcoin),
        "testnet" | "testnet3" => Ok(Network::Testnet),
        "testnet4" => Ok(Network::Testnet4),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unsupported VTXORUN_NETWORK '{other}'")),
    }
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("vtxorun-mcp error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let server_url = std::env::var("VTXORUN_SERVER_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8080".to_string());
    let network_raw = std::env::var("VTXORUN_NETWORK")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "signet".to_string());
    let network = parse_network(&network_raw)?;
    let agent_sk_hex = std::env::var("VTXORUN_AGENT_SK_HEX")
        .map_err(|_| "VTXORUN_AGENT_SK_HEX env var is required".to_string())?;
    let pinned_session_id = std::env::var("VTXORUN_SESSION_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let max_fee_cap_sats = match std::env::var("VTXORUN_MCP_MAX_FEE_CAP_SATS") {
        Ok(raw) if !raw.trim().is_empty() => Some(
            raw.trim()
                .parse::<u64>()
                .map_err(|e| format!("invalid VTXORUN_MCP_MAX_FEE_CAP_SATS '{raw}': {e}"))?,
        ),
        _ => None,
    };

    // Never load agent_recovery_sk into the MCP server: recovery is an operator privilege.
    let client = VtxorunClient::from_hex_keys(server_url, network, &agent_sk_hex, None)
        .map_err(|e| e.to_string())?;
    let mcp = McpServer::new(
        client,
        McpServerConfig {
            pinned_session_id,
            max_fee_cap_sats,
        },
    );

    mcp.serve_stdio().await.map_err(|e| e.to_string())
}
