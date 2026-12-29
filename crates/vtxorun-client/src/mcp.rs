use std::str::FromStr;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::Method;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

use crate::{L402HttpClient, VtxorunClient};

pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Configuration options for [`McpServer`].
#[derive(Debug, Clone, Default)]
pub struct McpServerConfig {
    /// If set, every tool call is pinned to this session ID (refusing any attempt by an LLM
    /// to switch to a different session).
    pub pinned_session_id: Option<String>,
    /// Optional operator-side hard ceiling on `max_fee_sats` across all Lightning tool calls.
    pub max_fee_cap_sats: Option<u64>,
}

/// Thin MCP (Model Context Protocol) JSON-RPC 2.0 stdio adapter wrapping [`VtxorunClient`]
/// and [`L402HttpClient`].
///
/// Holds `agent_sk` strictly in-process (never exposing private keys or recovery keys to the LLM),
/// persists L402 token caching across turns, and enforces explicit `max_fee_sats` on every
/// Lightning tool call.
pub struct McpServer {
    l402: L402HttpClient,
    config: McpServerConfig,
}

impl McpServer {
    pub fn new(client: VtxorunClient, config: McpServerConfig) -> Self {
        Self {
            l402: L402HttpClient::new(client),
            config,
        }
    }

    pub fn client(&self) -> &VtxorunClient {
        self.l402.vtxorun()
    }

    /// Serves newline-delimited JSON-RPC 2.0 messages over stdio until EOF.
    /// All JSON-RPC responses go exclusively to stdout; diagnostics must go to stderr.
    pub async fn serve_stdio(&self) -> std::io::Result<()> {
        let stdin = BufReader::new(tokio::io::stdin());
        let mut lines = stdin.lines();
        let mut stdout = tokio::io::stdout();

        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(resp) = self.handle_json_line(trimmed).await {
                let mut encoded = serde_json::to_string(&resp)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                encoded.push('\n');
                stdout.write_all(encoded.as_bytes()).await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }

    /// Processes a single JSON-RPC 2.0 request or notification line.
    /// Returns `None` for notifications (requests without an `id`).
    pub async fn handle_json_line(&self, raw_line: &str) -> Option<Value> {
        let msg: Value = match serde_json::from_str(raw_line) {
            Ok(v) => v,
            Err(err) => {
                return Some(jsonrpc_error(
                    Value::Null,
                    -32700,
                    format!("parse error: {err}"),
                ));
            }
        };

        let Some(obj) = msg.as_object() else {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "invalid JSON-RPC request: expected object".to_string(),
            ));
        };

        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return id.map(|req_id| {
                jsonrpc_error(req_id, -32600, "missing 'method' field".to_string())
            });
        };
        let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

        // Notifications have no `id` and must not emit a response per JSON-RPC 2.0.
        let Some(req_id) = id else {
            return None;
        };

        match method {
            "initialize" => {
                let requested_version = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or(MCP_PROTOCOL_VERSION);
                let negotiated = match requested_version {
                    "2025-03-26" | "2024-11-05" => requested_version,
                    _ => MCP_PROTOCOL_VERSION,
                };
                Some(jsonrpc_result(
                    req_id,
                    json!({
                        "protocolVersion": negotiated,
                        "capabilities": {
                            "tools": {}
                        },
                        "serverInfo": {
                            "name": "vtxorun-mcp",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }),
                ))
            }
            "ping" => Some(jsonrpc_result(req_id, json!({}))),
            "tools/list" => Some(jsonrpc_result(
                req_id,
                json!({ "tools": self.tool_definitions() }),
            )),
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(jsonrpc_error(
                        req_id,
                        -32602,
                        "tools/call missing required string field 'name'".to_string(),
                    ));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let result = self.dispatch_tool(tool_name, &args).await;
                Some(jsonrpc_result(req_id, result))
            }
            other => Some(jsonrpc_error(
                req_id,
                -32601,
                format!("method not found: {other}"),
            )),
        }
    }

    fn resolve_session_id(&self, args: &Value) -> Result<String, String> {
        let provided = args
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        match (&self.config.pinned_session_id, provided) {
            (Some(pinned), Some(arg)) if arg != pinned => Err(format!(
                "session_id is pinned by operator to '{pinned}'; cannot switch to '{arg}'"
            )),
            (Some(pinned), _) => Ok(pinned.clone()),
            (None, Some(arg)) => Ok(arg.to_string()),
            (None, None) => {
                Err("missing required 'session_id' (and VTXORUN_SESSION_ID is not set)".to_string())
            }
        }
    }

    fn extract_max_fee_sats(&self, args: &Value) -> Result<u64, String> {
        let max_fee_sats = args
            .get("max_fee_sats")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing required integer parameter 'max_fee_sats'".to_string())?;
        if let Some(cap) = self.config.max_fee_cap_sats {
            if max_fee_sats > cap {
                return Err(format!(
                    "requested max_fee_sats ({max_fee_sats}) exceeds operator MCP ceiling ({cap} sats)"
                ));
            }
        }
        Ok(max_fee_sats)
    }

    async fn dispatch_tool(&self, name: &str, args: &Value) -> Value {
        let outcome = match name {
            "vtxorun_session_status" => self.tool_session_status(args).await,
            "vtxorun_fetch_l402" => self.tool_fetch_l402(args).await,
            "vtxorun_pay_l402_challenge" => self.tool_pay_l402_challenge(args).await,
            "vtxorun_pay_bolt11" => self.tool_pay_bolt11(args).await,
            "vtxorun_pay_bolt12_offer" => self.tool_pay_bolt12_offer(args).await,
            "vtxorun_pay_lightning_address" => self.tool_pay_lightning_address(args).await,
            "vtxorun_spend_arkoor" => self.tool_spend_arkoor(args).await,
            other => Err(format!("unknown tool '{other}'")),
        };

        match outcome {
            Ok(payload) => tool_ok(payload),
            Err(err) => tool_err(err),
        }
    }

    async fn tool_session_status(&self, args: &Value) -> Result<Value, String> {
        let sid = self.resolve_session_id(args)?;
        let sync = args.get("sync").and_then(Value::as_bool).unwrap_or(false);
        let details = if sync {
            self.client()
                .sync_session(&sid)
                .await
                .map_err(|e| e.to_string())?
        } else {
            self.client()
                .get_session(&sid)
                .await
                .map_err(|e| e.to_string())?
        };
        serde_json::to_value(details).map_err(|e| e.to_string())
    }

    async fn tool_fetch_l402(&self, args: &Value) -> Result<Value, String> {
        let sid = self.resolve_session_id(args)?;
        let url = require_str(args, "url")?;
        let max_fee_sats = self.extract_max_fee_sats(args)?;
        let method_raw = args.get("method").and_then(Value::as_str).unwrap_or("GET");
        let method = Method::from_str(&method_raw.to_ascii_uppercase())
            .map_err(|e| format!("invalid HTTP method '{method_raw}': {e}"))?;

        let extra_headers = if let Some(hdr_obj) = args.get("headers").and_then(Value::as_object) {
            let mut map = HeaderMap::new();
            for (k, v) in hdr_obj {
                let val_str = v.as_str().ok_or_else(|| {
                    format!("header '{k}' value must be a string")
                })?;
                let name = HeaderName::from_str(k)
                    .map_err(|e| format!("invalid header name '{k}': {e}"))?;
                let val = HeaderValue::from_str(val_str)
                    .map_err(|e| format!("invalid header value for '{k}': {e}"))?;
                map.insert(name, val);
            }
            if map.is_empty() {
                None
            } else {
                Some(map)
            }
        } else {
            None
        };

        let body = args
            .get("body")
            .and_then(Value::as_str)
            .map(|s| s.as_bytes().to_vec());
        let idem_prefix = args.get("idempotency_key_prefix").and_then(Value::as_str);

        let resp = self
            .l402
            .fetch(
                &sid,
                method,
                url,
                extra_headers,
                body,
                max_fee_sats,
                idem_prefix,
            )
            .await
            .map_err(|e| e.to_string())?;

        Ok(json!({
            "status": resp.status.as_u16(),
            "used_cached_token": resp.used_cached_token,
            "payment": resp.payment,
            "body": resp.body_text(),
        }))
    }

    async fn tool_pay_l402_challenge(&self, args: &Value) -> Result<Value, String> {
        let sid = self.resolve_session_id(args)?;
        let www_auth = require_str(args, "www_authenticate")?;
        let max_fee_sats = self.extract_max_fee_sats(args)?;
        let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(true);
        let idem = args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("mcp-l402-{}", Uuid::new_v4()));
        let resp = self
            .client()
            .pay_l402_challenge(&sid, www_auth, max_fee_sats, &idem, wait)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_value(resp).map_err(|e| e.to_string())
    }

    async fn tool_pay_bolt11(&self, args: &Value) -> Result<Value, String> {
        let sid = self.resolve_session_id(args)?;
        let invoice = require_str(args, "invoice")?;
        let max_fee_sats = self.extract_max_fee_sats(args)?;
        let amount_sats = args.get("amount_sats").and_then(Value::as_u64);
        let macaroon = args.get("macaroon").and_then(Value::as_str);
        let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(true);
        let idem = args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("mcp-ln-{}", Uuid::new_v4()));
        let resp = self
            .client()
            .pay_bolt11(&sid, invoice, amount_sats, macaroon, max_fee_sats, &idem, wait)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_value(resp).map_err(|e| e.to_string())
    }

    async fn tool_pay_bolt12_offer(&self, args: &Value) -> Result<Value, String> {
        let sid = self.resolve_session_id(args)?;
        let offer = require_str(args, "offer")?;
        let max_fee_sats = self.extract_max_fee_sats(args)?;
        let amount_sats = args.get("amount_sats").and_then(Value::as_u64);
        let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(true);
        let idem = args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("mcp-offer-{}", Uuid::new_v4()));
        let resp = self
            .client()
            .pay_bolt12_offer(&sid, offer, amount_sats, max_fee_sats, &idem, wait)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_value(resp).map_err(|e| e.to_string())
    }

    async fn tool_pay_lightning_address(&self, args: &Value) -> Result<Value, String> {
        let sid = self.resolve_session_id(args)?;
        let address = require_str(args, "lightning_address")?;
        let amount_sats = require_u64(args, "amount_sats")?;
        let max_fee_sats = self.extract_max_fee_sats(args)?;
        let comment = args.get("comment").and_then(Value::as_str);
        let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(true);
        let idem = args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("mcp-lnaddr-{}", Uuid::new_v4()));
        let resp = self
            .client()
            .pay_lightning_address(&sid, address, amount_sats, comment, max_fee_sats, &idem, wait)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_value(resp).map_err(|e| e.to_string())
    }

    async fn tool_spend_arkoor(&self, args: &Value) -> Result<Value, String> {
        let sid = self.resolve_session_id(args)?;
        let destination = require_str(args, "destination")?;
        let amount_sats = require_u64(args, "amount_sats")?;
        let allow_dust_change = args
            .get("allow_dust_change")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let idem = args
            .get("idempotency_key")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("mcp-ark-{}", Uuid::new_v4()));
        let resp = self
            .client()
            .spend_arkoor(&sid, destination, amount_sats, allow_dust_change, &idem)
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_value(resp).map_err(|e| e.to_string())
    }

    fn tool_definitions(&self) -> Vec<Value> {
        let session_required = self.config.pinned_session_id.is_none();
        let req_with = |base: &[&'static str]| -> Vec<&'static str> {
            let mut v = Vec::new();
            if session_required {
                v.push("session_id");
            }
            v.extend_from_slice(base);
            v
        };
        let session_prop = json!({
            "type": "string",
            "description": if session_required {
                "Target vtxorun session ID."
            } else {
                "Optional session ID (defaults to operator-pinned VTXORUN_SESSION_ID)."
            }
        });

        vec![
            json!({
                "name": "vtxorun_session_status",
                "description": "Inspect the vtxorun session status, remaining cap, spendable balance, allowlist, and funding address.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": session_prop,
                        "sync": {
                            "type": "boolean",
                            "description": "If true, syncs the session's Bark wallet before returning balance (default false)."
                        }
                    },
                    "required": req_with(&[]),
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "vtxorun_fetch_l402",
                "description": "Fetch an HTTP/HTTPS URL and automatically pay HTTP 402 Payment Required L402/LSAT challenges via vtxorun-server, caching the paid Authorization token across calls.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": session_prop,
                        "url": { "type": "string", "description": "Target HTTP/HTTPS URL." },
                        "method": { "type": "string", "description": "HTTP method (default GET)." },
                        "headers": {
                            "type": "object",
                            "additionalProperties": { "type": "string" },
                            "description": "Optional extra HTTP request headers."
                        },
                        "body": { "type": "string", "description": "Optional UTF-8 request body." },
                        "max_fee_sats": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Explicit required maximum Lightning routing + ASP fee in satoshis."
                        },
                        "idempotency_key_prefix": { "type": "string", "description": "Optional prefix for deterministic L402 idempotency keys." }
                    },
                    "required": req_with(&["url", "max_fee_sats"]),
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "vtxorun_pay_l402_challenge",
                "description": "Pay an L402 or LSAT WWW-Authenticate header via vtxorun-server and return the ready-to-use Authorization header and preimage.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": session_prop,
                        "www_authenticate": { "type": "string", "description": "Raw WWW-Authenticate header (L402 or LSAT)." },
                        "max_fee_sats": { "type": "integer", "minimum": 0, "description": "Explicit required max Lightning fee in sats." },
                        "idempotency_key": { "type": "string" },
                        "wait": { "type": "boolean", "description": "Wait for settlement (default true)." }
                    },
                    "required": req_with(&["www_authenticate", "max_fee_sats"]),
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "vtxorun_pay_bolt11",
                "description": "Pay a BOLT11 Lightning invoice from the session's capped Bark wallet.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": session_prop,
                        "invoice": { "type": "string", "description": "BOLT11 invoice string." },
                        "max_fee_sats": { "type": "integer", "minimum": 0, "description": "Explicit required max Lightning fee in sats." },
                        "amount_sats": { "type": "integer", "minimum": 1, "description": "Required only for amountless BOLT11 invoices." },
                        "macaroon": { "type": "string", "description": "Optional L402 macaroon to assemble Authorization header." },
                        "idempotency_key": { "type": "string" },
                        "wait": { "type": "boolean" }
                    },
                    "required": req_with(&["invoice", "max_fee_sats"]),
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "vtxorun_pay_bolt12_offer",
                "description": "Pay a BOLT12 Offer (lno1...) from the session's capped Bark wallet.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": session_prop,
                        "offer": { "type": "string", "description": "BOLT12 offer string (lno1...)." },
                        "max_fee_sats": { "type": "integer", "minimum": 0, "description": "Explicit required max Lightning fee in sats." },
                        "amount_sats": { "type": "integer", "minimum": 1, "description": "Amount in sats (required for amountless offers)." },
                        "idempotency_key": { "type": "string" },
                        "wait": { "type": "boolean" }
                    },
                    "required": req_with(&["offer", "max_fee_sats"]),
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "vtxorun_pay_lightning_address",
                "description": "Pay a public Lightning Address (user@domain) subject to session allowlist and anti-SSRF protections.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": session_prop,
                        "lightning_address": { "type": "string", "description": "Public Lightning Address (user@domain)." },
                        "amount_sats": { "type": "integer", "minimum": 1, "description": "Amount to send in satoshis." },
                        "max_fee_sats": { "type": "integer", "minimum": 0, "description": "Explicit required max Lightning fee in sats." },
                        "comment": { "type": "string", "description": "Optional LNURL-pay comment." },
                        "idempotency_key": { "type": "string" },
                        "wait": { "type": "boolean" }
                    },
                    "required": req_with(&["lightning_address", "amount_sats", "max_fee_sats"]),
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "vtxorun_spend_arkoor",
                "description": "Send an off-chain Arkoor payment to an allowlisted Ark address (ark1.../tark1...).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": session_prop,
                        "destination": { "type": "string", "description": "Allowlisted Ark address." },
                        "amount_sats": { "type": "integer", "minimum": 1, "description": "Amount in satoshis." },
                        "allow_dust_change": { "type": "boolean", "description": "Opt-in if residual balance falls below exit floor (default false)." },
                        "idempotency_key": { "type": "string" }
                    },
                    "required": req_with(&["destination", "amount_sats"]),
                    "additionalProperties": false
                }
            }),
        ]
    }
}

fn require_str<'a>(args: &'a Value, field: &str) -> Result<&'a str, String> {
    args.get(field)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing required string parameter '{field}'"))
}

fn require_u64(args: &Value, field: &str) -> Result<u64, String> {
    args.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing required integer parameter '{field}'"))
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn tool_ok(payload: Value) -> Value {
    let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_err(message: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": message }],
        "isError": true
    })
}
