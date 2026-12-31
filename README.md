# vtxorun

**Self-custodial Bitcoin, Ark & Lightning payment guardrails for AI agents.**

Give an AI agent a real Bitcoin spending budget—without ever handing it a seed phrase, unlimited wallet access, or recovery keys.

Each agent session runs inside its own isolated, HKDF-derived [Bark](https://second.tech) wallet guarded by `vtxorun-server`, enforcing hard satoshi caps, TTLs, destination allowlists, explicit fee ceilings, and deterministic Taproot recovery.

```text
AI Agent (CLI / SDK / MCP) ──signed intent──▶ vtxorun-server ──UDS / mTLS──▶ vtxorun-signer
                                                    │                        (isolated policy_sk
                                        1 session = 1 Bark wallet             & recovery_sk)
                                                    ▼
                                  Arkoor · Lightning (BOLT11/L402/BOLT12/LN-Addr) · P2TR Recovery
```

> **Status:** Live-tested on Bitcoin Signet (`ark.signet.2nd.dev`). Includes isolated `vtxorun-signer`, encrypted-at-rest keystores, operator auth, rate limiting, Prometheus `/metrics`, background maintenance/consolidation, and hard mainnet (`bitcoin`) startup safety guards.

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

# Consolidate fragmented/deep vTXOs, or close & sweep remaining funds back to the P2TR treasury
./target/debug/vtxorun-agent session consolidate --session <SESSION_ID>
./target/debug/vtxorun-agent session close       --session <SESSION_ID>
./target/debug/vtxorun-agent session recover     --session <SESSION_ID> --mode auto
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

## Configuration

> **Mainnet Safety Guards (`VTXORUN_NETWORK=bitcoin`):** `vtxorun-server` hard-fails at boot if hardcoded dev signing keys are active, if `master_mnemonic` would be unencrypted (or a legacy plaintext file exists), if `VTXORUN_OPERATOR_TOKEN` is missing or `< 32` bytes, or if `VTXORUN_SIGNER_ENDPOINT` uses plaintext `http://`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `VTXORUN_BACKEND` | `mock` | `bark` (real Ark/Lightning) or `mock` |
| `VTXORUN_NETWORK` | `signet` | `bitcoin`, `signet`, `testnet`, `testnet4`, `regtest` (`VTXORUN_BARK_NETWORK` alias) |
| `VTXORUN_LISTEN_ADDR` | `127.0.0.1:8080` | HTTP/JSON bind address |
| `VTXORUN_STORE_PATH` | `vtxorun-store.sqlite` | SQLite control-plane database path |
| `VTXORUN_BARK_ROOT_DIR` | `bark-data` | Per-session Bark wallet directory & encrypted master seed |
| `VTXORUN_BARK_AUTO_REFRESH` | `delegated` | `delegated` (default), `self-signed`, or `disabled` |
| `VTXORUN_UDS_SOCKET` | *(unset)* | Optional `0600` gRPC-UDS control-plane socket |
| `VTXORUN_SIGNER_ENDPOINT` | *(unset)* | Remote `vtxorun-signer` URI (`unix:///...` or `https://...` mTLS) |
| `VTXORUN_SIGNER_TLS_{CA,CERT,KEY,DOMAIN}` | *(unset)* | Client mTLS PEM paths + optional SNI domain for `https://` signer |
| `VTXORUN_SIGNER_KEYSTORE_PATH` | *(unset)* | Local encrypted signer keystore (alternative to remote signer) |
| `VTXORUN_MASTER_KEYSTORE_PATH` | `<root>/master_mnemonic.enc.json` | Encrypted Bark master mnemonic keystore path |
| `VTXORUN_KEY_ENCRYPTION_KEY_{HEX,FILE}` | *(unset)* | 32-byte KEK (64-hex or raw) for ChaCha20-Poly1305 keystores |
| `VTXORUN_KMS_UNWRAP_CMD` | *(unset)* | External KMS/HSM unwrap command printing 64-hex KEK to stdout |
| `VTXORUN_KEY_PASSPHRASE{_FILE}` | *(unset)* | Passphrase (PBKDF2-HMAC-SHA256, 600k iters) for keystores |
| `VTXORUN_OPERATOR_TOKEN{_FILE}` | *(unset)* | Bearer token guarding admin routes & `/metrics` (`--operator-token` on CLI) |
| `VTXORUN_HTTP_MAX_BODY_BYTES` / `_TIMEOUT_SECS` | `262144` / `60` | Max JSON body size (`413`) and request timeout (`504`) |
| `VTXORUN_RATE_LIMIT_{RPS,BURST}` | `120` / `240` | Global token-bucket HTTP rate limit (`429`); `/health` exempt |
| `VTXORUN_SYNC_RATE_LIMIT_{RPS,BURST}` | `0.5` / `5` | Per-session `/sync` rate limit (protects ASP/Esplora) |
| `VTXORUN_LOG_FORMAT` | `json` | Structured JSON request & maintenance logs on `stderr` (`off` to disable) |
| `VTXORUN_MAINTENANCE_INTERVAL_SECS` | `60` | Background sync/reconcile/consolidation interval (`0` to disable) |
| `VTXORUN_MAINTENANCE_CONCURRENCY` | `4` | Max session wallets maintained concurrently per tick |
| `VTXORUN_CONSOLIDATE_VTXO_THRESHOLD` | `8` | Auto-consolidate when spendable vTXO count reaches threshold |
| `VTXORUN_CONSOLIDATE_MAX_EXIT_DEPTH` | `12` | Auto-consolidate when any vTXO reaches this `exit_depth` |

Prometheus metrics are exposed at `GET /metrics` (operator-authenticated when `VTXORUN_OPERATOR_TOKEN` is set).

---

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/vtxorun-core` | Policy types, HKDF wallet derivation, ChaCha20-Poly1305 keystores, P2TR treasury, L402/BOLT11/BOLT12/LN-Address parsers, Bark 0.9.1 & mock backends |
| `crates/vtxorun-signer` | Isolated BIP340 Schnorr policy signer daemon (`vtxorun-signer`) & `RemotePolicySigner` (`0600` UDS + strict mTLS) |
| `crates/vtxorun-store` | SQLite persistence, atomic budget reservations, idempotency & crash-recovery journal |
| `crates/vtxorun-server` | Control-plane `SessionManager`, HTTP/JSON API, auth/rate-limiting, `/metrics`, background maintenance worker, and `0600` gRPC-UDS server |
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
