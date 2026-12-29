# vtxorun

**Self-custodial Bitcoin, Ark & Lightning payment guardrails for AI agents.**

Give an AI agent a real Bitcoin spending budget—without ever handing it a seed phrase, unlimited wallet access, or recovery keys.

Each agent session runs inside its own isolated, HKDF-derived [Bark](https://second.tech) wallet guarded by `vtxorun-server`, enforcing hard satoshi caps, TTLs, destination allowlists, explicit fee ceilings, and deterministic Taproot recovery.

```text
AI Agent (CLI / SDK / MCP) ──signed intent──▶ vtxorun-server (cap · TTL · allowlist · fee guard)
                                                    │
                                        1 session = 1 Bark wallet
                                                    ▼
                                  Arkoor · Lightning (BOLT11/L402/BOLT12/LN-Addr) · P2TR Recovery
```

> **Status:** Live-tested on Bitcoin Signet (`ark.signet.2nd.dev`). The default `vtxorun-server` binary uses dev in-process policy/recovery keys—plug in a KMS/HSM `PolicySigner` before mainnet use.

---

## Why vtxorun

- **1 Session = 1 Isolated Bark Wallet** — Per-session seeds derived from a master seed + `session_id`; refreshes and pubkey rotations never break session accounting.
- **Hard Policy Guardrails** — Immutable `cap_sats`, TTL expiry, explicit required `max_fee_sats` (unused fee reserve refunded on settlement), and strict protocol-isolated allowlists.
- **All Off-Chain Rails** — Pay **Arkoor**, **BOLT11**, **L402 / LSAT** paywalled APIs, **BOLT12 Offers**, and **Lightning Addresses** (with static + DNS anti-SSRF protection).
- **Zero-Key-Leak Agent Interfaces** — Use via the **`vtxorun-agent` CLI**, **`vtxorun-client` Rust SDK**, **`vtxorun-mcp` stdio MCP server**, or directly over **HTTP/JSON** and **gRPC-UDS**.
- **Trust-Minimized Recovery** — Every session derives a deterministic P2TR recovery treasury (cooperative offboard with unilateral exit fallback + shared on-chain CPFP anchor wallet).

---

## Quickstart (Signet, ~60s)

### 1. Build
```bash
cargo build --workspace --all-features
```

### 2. Start `vtxorun-server`
```bash
VTXORUN_BACKEND=bark \
VTXORUN_NETWORK=signet \
VTXORUN_LISTEN_ADDR=127.0.0.1:8080 \
VTXORUN_BARK_ROOT_DIR=./data/bark \
VTXORUN_STORE_PATH=./data/store.sqlite \
VTXORUN_BARK_AUTO_REFRESH=delegated \
./target/debug/vtxorun-server
```

### 3. Create & Fund a Capped Session
```bash
# Generate separate agent spending & recovery keypairs
./target/debug/vtxorun-agent keygen

export VTXORUN_SERVER_URL=http://127.0.0.1:8080
export VTXORUN_NETWORK=signet
export VTXORUN_AGENT_SK_HEX=<agent_sk_hex>
export VTXORUN_AGENT_RECOVERY_SK_HEX=<agent_recovery_sk_hex>

# Create a 5,000-sat session (valid 1 hour)
./target/debug/vtxorun-agent session create \
  --cap 5000 \
  --allow ln:any \
  --ttl 3600

# Get the session's dedicated Ark funding address (tark1...)
./target/debug/vtxorun-agent session funding-address --session <SESSION_ID>
```
Send Signet Ark sats to that `tark1...` address (e.g. from [signet.2nd.dev](https://signet.2nd.dev)), then activate:
```bash
./target/debug/vtxorun-agent session sync --session <SESSION_ID>
```

### 4. Make Payments
```bash
# Auto-pay any HTTP 402 L402/LSAT API (402 -> pay -> retry with Authorization header)
./target/debug/vtxorun-agent fetch \
  --session <SESSION_ID> \
  --url https://api.example.com/v1/paid-endpoint \
  --max-fee 100

# BOLT11, BOLT12 Offer, Lightning Address, or Arkoor
./target/debug/vtxorun-agent pay-bolt11 --session <SESSION_ID> --invoice <ln...> --max-fee 100
./target/debug/vtxorun-agent pay-offer  --session <SESSION_ID> --offer <lno1...> --max-fee 100
./target/debug/vtxorun-agent pay-lnaddr --session <SESSION_ID> --address user@domain.com --amount 100 --max-fee 100
./target/debug/vtxorun-agent spend      --session <SESSION_ID> --to <tark1...> --amount 1000

# Close session and sweep remaining funds back to the derived P2TR recovery treasury
./target/debug/vtxorun-agent session close   --session <SESSION_ID>
./target/debug/vtxorun-agent session recover --session <SESSION_ID> --mode auto
```

---

## Use with AI Agents (MCP)

Drop `vtxorun-mcp` into **Claude Desktop**, **Claude Code**, **Cursor**, or any MCP client. The agent key stays inside the MCP process (never in the LLM prompt), recovery keys are never loaded, and L402 tokens are cached across turns:

```json
{
  "mcpServers": {
    "vtxorun": {
      "command": "/path/to/target/debug/vtxorun-mcp",
      "env": {
        "VTXORUN_SERVER_URL": "http://127.0.0.1:8080",
        "VTXORUN_NETWORK": "signet",
        "VTXORUN_AGENT_SK_HEX": "<agent_sk_hex>",
        "VTXORUN_SESSION_ID": "<pinned-session-id>",
        "VTXORUN_MCP_MAX_FEE_CAP_SATS": "500"
      }
    }
  }
}
```

**Exposed MCP tools:** `vtxorun_session_status`, `vtxorun_fetch_l402`, `vtxorun_pay_l402_challenge`, `vtxorun_pay_bolt11`, `vtxorun_pay_bolt12_offer`, `vtxorun_pay_lightning_address`, `vtxorun_spend_arkoor`.

---

## Allowlist Rules

Protocols are strictly isolated (`ln:*` entries never authorize Arkoor spends, and Ark addresses never authorize Lightning):

| Entry | Permits |
| --- | --- |
| `ark1...` / `tark1...` | Exact Arkoor destination |
| `ln:node:<66-hex-pubkey>` | BOLT11 invoices & BOLT12 offers signed by that node |
| `ln:offer:<64-hex-offer-id>` | Exact BOLT12 offer |
| `ln:addr:<user@domain>` | Exact public Lightning Address |
| `ln:domain:<domain>` | Any public Lightning Address on `<domain>` |
| `ln:any` | Any valid Lightning target (still bounded by cap, TTL & anti-SSRF) |

---

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/vtxorun-core` | Policy types, HKDF wallet derivation, P2TR treasury, L402/BOLT11/BOLT12/LN-Address parsers, Bark 0.9.1 & mock backends |
| `crates/vtxorun-store` | SQLite persistence, atomic budget reservations, idempotency & crash-recovery journal |
| `crates/vtxorun-server` | Control-plane `SessionManager`, HTTP/JSON API, and `0600` gRPC-UDS server |
| `crates/vtxorun-client` | Rust SDK (`VtxorunClient`, `L402HttpClient`), `vtxorun-agent` CLI, and `vtxorun-mcp` stdio server |

---

## Testing

```bash
# Full test suite (Bark + gRPC-UDS + L402 + MCP)
cargo test --workspace --all-features

# Default-features suite (fast offline mock tests)
cargo test --workspace
```

---

## License

Dual-licensed under `MIT OR Apache-2.0`.
