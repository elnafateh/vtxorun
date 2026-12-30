use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::{MatchedPath, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vtxorun_core::{compute_session_read_auth_digest, SessionId};
use zeroize::Zeroizing;

use crate::manager::SessionManager;
use crate::observability::{emit_http_json_log, ServerMetrics};
use crate::{verify_agent_spend_signature, ApiErrorBody};

/// Minimum operator bearer token length required on Bitcoin mainnet.
pub const MIN_MAINNET_OPERATOR_TOKEN_BYTES: usize = 32;
/// Default maximum HTTP JSON request body size (256 KiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
/// Default per-request HTTP timeout (60s; allows live Bark sync & HTLC settlement).
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 60;
/// Default clock skew window (±60s) for agent-signed read/sync auth headers.
pub const DEFAULT_AGENT_READ_CLOCK_SKEW_SECS: i64 = 60;

/// Header carrying the agent's unix timestamp for session read/sync auth.
pub const HEADER_AGENT_TIMESTAMP: &str = "x-vtxorun-agent-timestamp";
/// Header carrying the agent's BIP340 Schnorr signature over `vtxorun:session_read_auth:v1:`.
pub const HEADER_AGENT_SIGNATURE: &str = "x-vtxorun-agent-signature";
/// Alternate header for passing the operator bearer token.
pub const HEADER_OPERATOR_TOKEN: &str = "x-vtxorun-operator-token";

/// Constant-time operator authentication token stored as a SHA-256 digest + length metadata
/// so timing attacks cannot leak token contents or length.
#[derive(Clone)]
pub struct OperatorToken {
    sha256_digest: Zeroizing<[u8; 32]>,
    raw_len: usize,
}

impl std::fmt::Debug for OperatorToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorToken")
            .field("raw_len", &self.raw_len)
            .field("digest", &"<redacted>")
            .finish()
    }
}

impl OperatorToken {
    pub fn new(raw: impl AsRef<[u8]>) -> Result<Self, String> {
        let bytes = raw.as_ref();
        if bytes.is_empty() {
            return Err("operator token must not be empty".to_string());
        }
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        Ok(Self {
            sha256_digest: Zeroizing::new(digest),
            raw_len: bytes.len(),
        })
    }

    pub fn raw_len(&self) -> usize {
        self.raw_len
    }

    /// Constant-time verification against a candidate token.
    pub fn verify(&self, candidate: &[u8]) -> bool {
        let candidate_digest: [u8; 32] = Sha256::digest(candidate).into();
        bool::from(self.sha256_digest.ct_eq(&candidate_digest))
    }

    /// Loads an operator token from `VTXORUN_OPERATOR_TOKEN_FILE` or `VTXORUN_OPERATOR_TOKEN`.
    pub fn from_env() -> Result<Option<Self>, String> {
        if let Ok(path) = std::env::var("VTXORUN_OPERATOR_TOKEN_FILE") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let raw = Zeroizing::new(
                    std::fs::read_to_string(trimmed)
                        .map_err(|e| format!("failed to read VTXORUN_OPERATOR_TOKEN_FILE '{trimmed}': {e}"))?,
                );
                let token = raw.trim_end_matches(&['\r', '\n'][..]);
                return Ok(Some(Self::new(token.as_bytes())?));
            }
        }
        if let Ok(val) = std::env::var("VTXORUN_OPERATOR_TOKEN") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Some(Self::new(trimmed.as_bytes())?));
            }
        }
        Ok(None)
    }
}

/// Token-bucket rate limit configuration for global requests, per-session `/sync`, and writes.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub global_rps: f64,
    pub global_burst: u32,
    pub sync_per_session_rps: f64,
    pub sync_per_session_burst: u32,
    pub spend_per_session_rps: f64,
    pub spend_per_session_burst: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            global_rps: 120.0,
            global_burst: 240,
            sync_per_session_rps: 0.5,
            sync_per_session_burst: 5,
            spend_per_session_rps: 20.0,
            spend_per_session_burst: 40,
        }
    }
}

/// Production HTTP security, rate limiting, and observability configuration.
#[derive(Debug, Clone)]
pub struct ServerSecurityConfig {
    pub operator_token: Option<OperatorToken>,
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub rate_limit: Option<RateLimitConfig>,
    pub json_request_logging: bool,
    pub agent_read_clock_skew_secs: i64,
}

impl ServerSecurityConfig {
    /// Permissive configuration used by `router(manager)` for unit/adversarial tests
    /// (preserves body limits & security headers, disables auth/rate-limit/stderr logs).
    pub fn permissive() -> Self {
        Self {
            operator_token: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            rate_limit: None,
            json_request_logging: false,
            agent_read_clock_skew_secs: DEFAULT_AGENT_READ_CLOCK_SKEW_SECS,
        }
    }

    /// Loads production HTTP security & observability settings from environment variables.
    pub fn from_env() -> Result<Self, String> {
        let operator_token = OperatorToken::from_env()?;
        let max_body_bytes = parse_env_usize("VTXORUN_HTTP_MAX_BODY_BYTES")?
            .unwrap_or(DEFAULT_MAX_BODY_BYTES);
        let timeout_secs = parse_env_u64("VTXORUN_HTTP_TIMEOUT_SECS")?
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS);
        let mut rl = RateLimitConfig::default();
        if let Some(v) = parse_env_f64("VTXORUN_RATE_LIMIT_RPS")? {
            rl.global_rps = v;
        }
        if let Some(v) = parse_env_u32("VTXORUN_RATE_LIMIT_BURST")? {
            rl.global_burst = v;
        }
        if let Some(v) = parse_env_f64("VTXORUN_SYNC_RATE_LIMIT_RPS")? {
            rl.sync_per_session_rps = v;
        }
        if let Some(v) = parse_env_u32("VTXORUN_SYNC_RATE_LIMIT_BURST")? {
            rl.sync_per_session_burst = v;
        }
        if let Some(v) = parse_env_f64("VTXORUN_SPEND_RATE_LIMIT_RPS")? {
            rl.spend_per_session_rps = v;
        }
        if let Some(v) = parse_env_u32("VTXORUN_SPEND_RATE_LIMIT_BURST")? {
            rl.spend_per_session_burst = v;
        }

        let rate_limit = if matches!(
            std::env::var("VTXORUN_RATE_LIMIT_DISABLED").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        ) {
            None
        } else {
            Some(rl)
        };

        let json_request_logging = !matches!(
            std::env::var("VTXORUN_LOG_FORMAT")
                .as_deref()
                .map(str::trim),
            Ok("off") | Ok("OFF") | Ok("none") | Ok("NONE")
        );

        Ok(Self {
            operator_token,
            max_body_bytes,
            request_timeout: Duration::from_secs(timeout_secs.max(1)),
            rate_limit,
            json_request_logging,
            agent_read_clock_skew_secs: DEFAULT_AGENT_READ_CLOCK_SKEW_SECS,
        })
    }
}

fn parse_env_usize(name: &str) -> Result<Option<usize>, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(|e| format!("invalid {name}='{raw}': {e}")),
        _ => Ok(None),
    }
}

fn parse_env_u64(name: &str) -> Result<Option<u64>, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|e| format!("invalid {name}='{raw}': {e}")),
        _ => Ok(None),
    }
}

fn parse_env_u32(name: &str) -> Result<Option<u32>, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u32>()
            .map(Some)
            .map_err(|e| format!("invalid {name}='{raw}': {e}")),
        _ => Ok(None),
    }
}

fn parse_env_f64(name: &str) -> Result<Option<f64>, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => {
            let val = raw
                .trim()
                .parse::<f64>()
                .map_err(|e| format!("invalid {name}='{raw}': {e}"))?;
            if !val.is_finite() || val <= 0.0 {
                return Err(format!("{name} must be a positive finite number"));
            }
            Ok(Some(val))
        }
        _ => Ok(None),
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: u32, refill_per_sec: f64, now: Instant) -> Self {
        let cap = f64::from(capacity.max(1));
        Self {
            tokens: cap,
            capacity: cap,
            refill_per_sec: refill_per_sec.max(0.001),
            last_refill: now,
        }
    }

    fn try_consume(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct RateLimiterInner {
    global: TokenBucket,
    sync_buckets: HashMap<String, TokenBucket>,
    spend_buckets: HashMap<String, TokenBucket>,
    last_evict: Instant,
}

#[derive(Debug)]
pub struct RateLimiter {
    config: RateLimitConfig,
    inner: Mutex<RateLimiterInner>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        let now = Instant::now();
        let global = TokenBucket::new(config.global_burst, config.global_rps, now);
        Self {
            config,
            inner: Mutex::new(RateLimiterInner {
                global,
                sync_buckets: HashMap::new(),
                spend_buckets: HashMap::new(),
                last_evict: now,
            }),
        }
    }

    /// Checks global and optional per-session bucket; returns `Err(bucket_name)` if rate limited.
    pub fn check(&self, path: &str) -> Result<(), &'static str> {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if now.saturating_duration_since(guard.last_evict) >= Duration::from_secs(300) {
            let cutoff = Duration::from_secs(600);
            guard
                .sync_buckets
                .retain(|_, b| now.saturating_duration_since(b.last_refill) < cutoff);
            guard
                .spend_buckets
                .retain(|_, b| now.saturating_duration_since(b.last_refill) < cutoff);
            guard.last_evict = now;
        }

        if !guard.global.try_consume(now) {
            return Err("global");
        }

        if let Some((session_id, action)) = parse_session_route_action(path) {
            match action {
                "sync" | "activate" => {
                    let bucket = guard
                        .sync_buckets
                        .entry(session_id.to_string())
                        .or_insert_with(|| {
                            TokenBucket::new(
                                self.config.sync_per_session_burst,
                                self.config.sync_per_session_rps,
                                now,
                            )
                        });
                    if !bucket.try_consume(now) {
                        return Err("sync");
                    }
                }
                "spend" | "pay-lightning" | "recover" => {
                    let bucket = guard
                        .spend_buckets
                        .entry(session_id.to_string())
                        .or_insert_with(|| {
                            TokenBucket::new(
                                self.config.spend_per_session_burst,
                                self.config.spend_per_session_rps,
                                now,
                            )
                        });
                    if !bucket.try_consume(now) {
                        return Err("spend");
                    }
                }
                _ => {}
            }
        }

        Ok(())
    }
}

fn parse_session_route_action(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/v1/sessions/")?;
    let mut parts = rest.split('/');
    let session_id = parts.next()?;
    let action = parts.next()?;
    if session_id.is_empty() || action.is_empty() {
        return None;
    }
    Some((session_id, action))
}

/// Shared middleware state attached to security & observability layers.
#[derive(Clone)]
pub struct SecurityState {
    pub manager: Arc<SessionManager>,
    pub config: Arc<ServerSecurityConfig>,
    pub metrics: Arc<ServerMetrics>,
    pub rate_limiter: Option<Arc<RateLimiter>>,
}

impl SecurityState {
    pub fn new(
        manager: Arc<SessionManager>,
        config: ServerSecurityConfig,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        let rate_limiter = config
            .rate_limit
            .clone()
            .map(|cfg| Arc::new(RateLimiter::new(cfg)));
        Self {
            manager,
            config: Arc::new(config),
            metrics,
            rate_limiter,
        }
    }
}

fn extract_operator_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    if let Some(tok) = headers
        .get(HEADER_OPERATOR_TOKEN)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

fn unauthorized_response(message: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(ApiErrorBody {
            error: message.to_string(),
        }),
    )
        .into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"vtxorun-operator\""),
    );
    resp
}

/// Middleware enforcing operator bearer authentication on admin routes
/// (`/v1/sessions`, `/pause`, `/resume`, `/close`, `/funding-address`, `/v1/wallet/address`, `/metrics`).
pub async fn require_operator_auth(
    State(sec): State<SecurityState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = sec.config.operator_token.as_ref() else {
        return next.run(req).await;
    };
    let Some(candidate) = extract_operator_token(req.headers()) else {
        sec.metrics.record_auth_failure("missing_token");
        return unauthorized_response("operator bearer token required");
    };
    if !expected.verify(candidate.as_bytes()) {
        sec.metrics.record_auth_failure("invalid_token");
        return unauthorized_response("invalid operator bearer token");
    }
    next.run(req).await
}

/// Middleware protecting session read/sync endpoints (`GET /v1/sessions/:session_id`,
/// `POST /v1/sessions/:session_id/sync`, `/activate`):
///
/// When operator auth is enabled, accepts EITHER:
/// 1. The operator bearer token, OR
/// 2. A fresh BIP340 Schnorr agent signature (`X-Vtxorun-Agent-Timestamp` +
///    `X-Vtxorun-Agent-Signature`) over `vtxorun:session_read_auth:v1:<session_id>:<ts>`
///    signed by that session's bound `agent_pubkey`.
pub async fn require_operator_or_agent_read_auth(
    State(sec): State<SecurityState>,
    Path(session_id): Path<String>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected) = sec.config.operator_token.as_ref() else {
        return next.run(req).await;
    };

    if let Some(candidate) = extract_operator_token(req.headers()) {
        if expected.verify(candidate.as_bytes()) {
            return next.run(req).await;
        }
        sec.metrics.record_auth_failure("invalid_token");
        return unauthorized_response("invalid operator bearer token");
    }

    let ts_raw = req
        .headers()
        .get(HEADER_AGENT_TIMESTAMP)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let sig_raw = req
        .headers()
        .get(HEADER_AGENT_SIGNATURE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let (Some(ts_str), Some(sig_hex)) = (ts_raw, sig_raw) else {
        sec.metrics.record_auth_failure("missing_token");
        return unauthorized_response(
            "operator bearer token or agent read-auth signature headers required",
        );
    };

    let Ok(ts) = ts_str.parse::<i64>() else {
        sec.metrics.record_auth_failure("invalid_agent_sig");
        return unauthorized_response("invalid X-Vtxorun-Agent-Timestamp header");
    };

    let now = sec.manager.now_unix_secs();
    if (now - ts).abs() > sec.config.agent_read_clock_skew_secs {
        sec.metrics.record_auth_failure("expired_agent_sig");
        return unauthorized_response("agent read-auth timestamp outside allowed clock skew window");
    }

    let sid = SessionId(session_id);
    let session = match sec.manager.get_session_record(&sid).await {
        Ok(Some(s)) => s,
        Ok(None) | Err(_) => {
            sec.metrics.record_auth_failure("invalid_agent_sig");
            return unauthorized_response("invalid agent read-auth credentials");
        }
    };

    let digest = compute_session_read_auth_digest(&sid, ts);
    if verify_agent_spend_signature(&session.policy_lock.agent_pubkey, digest, sig_hex).is_err() {
        sec.metrics.record_auth_failure("invalid_agent_sig");
        return unauthorized_response("invalid agent read-auth signature");
    }

    next.run(req).await
}

/// Outer HTTP hardening & observability middleware:
/// - Rate limits global, per-session `/sync`, and per-session spend traffic (429 + `Retry-After`)
/// - Enforces request timeouts (504 Gateway Timeout)
/// - Attaches defensive HTTP response headers (`nosniff`, `no-store`, `DENY`)
/// - Records Prometheus HTTP metrics & emits structured JSON audit logs (zero secrets).
pub async fn security_and_observability_middleware(
    State(sec): State<SecurityState>,
    req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let raw_path = req.uri().path().to_string();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| raw_path.clone());

    let mut resp = if let Some(limiter) = sec.rate_limiter.as_ref() {
        if raw_path != "/health" {
            if let Err(bucket) = limiter.check(&raw_path) {
                sec.metrics.record_rate_limited(bucket);
                let mut r = (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ApiErrorBody {
                        error: format!("rate limit exceeded ({bucket})"),
                    }),
                )
                    .into_response();
                r.headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
                r
            } else {
                run_with_timeout(next, req, sec.config.request_timeout, &sec.metrics).await
            }
        } else {
            run_with_timeout(next, req, sec.config.request_timeout, &sec.metrics).await
        }
    } else {
        run_with_timeout(next, req, sec.config.request_timeout, &sec.metrics).await
    };

    attach_security_headers(resp.headers_mut());

    let elapsed = started.elapsed();
    let status = resp.status().as_u16();
    sec.metrics.record_http_request(&method, &route, status, elapsed);
    if sec.config.json_request_logging {
        emit_http_json_log(&method, &route, status, elapsed);
    }

    resp
}

async fn run_with_timeout(
    next: Next,
    req: Request,
    timeout: Duration,
    metrics: &ServerMetrics,
) -> Response {
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => {
            metrics.record_timeout();
            (
                StatusCode::GATEWAY_TIMEOUT,
                Json(ApiErrorBody {
                    error: "request timed out".to_string(),
                }),
            )
                .into_response()
        }
    }
}

fn attach_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
}
