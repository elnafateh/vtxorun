pub mod backend;
#[cfg(all(feature = "grpc-uds", unix))]
pub mod grpc_uds;
pub mod maintenance;
pub mod manager;
pub mod observability;
pub mod security;

use std::str::FromStr;
use std::sync::Arc;

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use secp256k1::ecdsa::Signature as EcdsaSignature;
use secp256k1::schnorr::Signature as SchnorrSignature;
use secp256k1::{Message, PublicKey, Secp256k1};
use serde::{Deserialize, Serialize};
use vtxorun_core::{
    compute_recovery_intent_digest, compute_spend_intent_digest, BackendError, Destination,
    PolicyError, PolicyLock, RecoveryMode, SessionId, VtxorunError,
};

#[cfg(feature = "bark")]
pub use backend::BarkBackendConfig;
pub use backend::{BackendConfig, MockBackendConfig};
#[cfg(all(feature = "grpc-uds", unix))]
pub use grpc_uds::{proto as grpc_proto, ControlPlaneClient, ControlPlaneServer, UdsServer};
pub use maintenance::{
    spawn_maintenance_worker, MaintenanceConfig, DEFAULT_MAINTENANCE_CONCURRENCY,
    DEFAULT_MAINTENANCE_INTERVAL_SECS,
};
pub use manager::{
    AuthorizeSpendCommand, Clock, ConsolidationPolicy, CreateSessionCommand,
    LightningPaymentAuthorization, MaintenanceTickReport, PayLightningCommand,
    PolicyCoSignArtifact, RecoverSessionCommand, RecoverySweepAuthorization,
    ResolvedLightningTarget, SessionDetails, SessionManager, SpendAuthorization, SystemClock,
};
pub use observability::ServerMetrics;
pub use security::{
    OperatorToken, RateLimitConfig, SecurityState, ServerSecurityConfig,
    DEFAULT_MAX_BODY_BYTES, DEFAULT_REQUEST_TIMEOUT_SECS, HEADER_AGENT_SIGNATURE,
    HEADER_AGENT_TIMESTAMP, HEADER_OPERATOR_TOKEN, MIN_MAINNET_OPERATOR_TOKEN_BYTES,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSessionRequest {
    #[serde(default)]
    pub agent_pubkey_hex: String,
    #[serde(default)]
    pub agent_recovery_pubkey_hex: String,
    pub policy_pubkey_hex: String,
    #[serde(default)]
    pub recovery_pubkey_hex: String,
    #[serde(default)]
    pub server_recovery_pubkey_hex: String,
    /// Deprecated legacy field: must be empty; treasury is derived from recovery keys.
    #[serde(default)]
    pub treasury_destination: String,
    pub csv_delay_blocks: u32,
    #[serde(default)]
    pub recovery_csv_blocks: Option<u32>,
    pub cap_sats: u64,
    pub allowlisted_destinations: Vec<String>,
    pub expires_at: i64,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizeSpendRequest {
    pub idempotency_key: String,
    pub destination: String,
    pub amount_sats: u64,
    /// Opt-in to allow leaving residual balance below the dynamic exit floor with a warning.
    #[serde(default)]
    pub allow_dust_change: bool,
    #[serde(
        default,
        alias = "agent_signature",
        alias = "agent_sig_hex",
        alias = "signature_hex",
        alias = "signature"
    )]
    pub agent_signature_hex: String,
}

fn default_wait_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayLightningRequest {
    pub idempotency_key: String,
    #[serde(default)]
    pub www_authenticate: Option<String>,
    #[serde(default)]
    pub invoice: Option<String>,
    #[serde(default)]
    pub macaroon: Option<String>,
    #[serde(default)]
    pub offer: Option<String>,
    #[serde(default)]
    pub lightning_address: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub amount_sats: Option<u64>,
    /// Explicit required maximum routing + ASP fee budget in satoshis.
    pub max_fee_sats: u64,
    #[serde(default = "default_wait_true")]
    pub wait: bool,
    #[serde(default)]
    pub retry_for_secs: Option<u64>,
    #[serde(
        default,
        alias = "agent_signature",
        alias = "agent_sig_hex",
        alias = "signature_hex",
        alias = "signature"
    )]
    pub agent_signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseSessionRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsolidateSessionRequest {
    /// Defaults to `true` for manual operator consolidation calls.
    #[serde(default)]
    pub force: Option<bool>,
    #[serde(default)]
    pub min_vtxo_count: Option<usize>,
    #[serde(default)]
    pub max_exit_depth: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverSessionRequest {
    #[serde(default)]
    pub mode: RecoveryMode,
    #[serde(default)]
    pub fee_rate_sat_vb: Option<u64>,
    pub idempotency_key: String,
    #[serde(
        default,
        alias = "recovery_signature_hex",
        alias = "recovery_signature",
        alias = "signature_hex",
        alias = "signature"
    )]
    pub agent_recovery_signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

/// Wallet policy/recovery key and shared on-chain CPFP anchor wallet discovery response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletAddressResponse {
    pub policy_pubkey_hex: String,
    pub recovery_pubkey_hex: String,
    #[serde(default)]
    pub onchain_cpfp_address: Option<String>,
    #[serde(default)]
    pub onchain_cpfp_balance_sats: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFundingAddressResponse {
    pub session_id: String,
    pub address: String,
    pub wallet_dir: String,
    pub policy_pubkey_hex: String,
    pub recovery_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: String,
}

struct ApiError(VtxorunError);

impl From<VtxorunError> for ApiError {
    fn from(value: VtxorunError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            VtxorunError::SessionNotFound(_) => StatusCode::NOT_FOUND,
            VtxorunError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            VtxorunError::IdempotencyConflict(_) => StatusCode::CONFLICT,
            VtxorunError::InsufficientSpendableBalance { .. } => StatusCode::CONFLICT,
            VtxorunError::InflightConflict(_) => StatusCode::CONFLICT,
            VtxorunError::Policy(PolicyError::SigningFailed(_)) => StatusCode::INTERNAL_SERVER_ERROR,
            VtxorunError::Policy(_) => StatusCode::FORBIDDEN,
            VtxorunError::State(_) => StatusCode::CONFLICT,
            VtxorunError::Backend(BackendError::UnsafeDestination(_)) => StatusCode::BAD_REQUEST,
            VtxorunError::Backend(_) | VtxorunError::Storage(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };

        (
            status,
            Json(ApiErrorBody {
                error: self.0.to_string(),
            }),
        )
            .into_response()
    }
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn wallet_address(
    State(mgr): State<Arc<SessionManager>>,
) -> Result<Json<WalletAddressResponse>, ApiError> {
    let cpfp = mgr.onchain_cpfp_info().await.ok().flatten();
    Ok(Json(WalletAddressResponse {
        policy_pubkey_hex: mgr.policy_pubkey_hex().unwrap_or_default(),
        recovery_pubkey_hex: mgr.recovery_pubkey_hex().unwrap_or_default(),
        onchain_cpfp_address: cpfp.as_ref().map(|c| c.address.clone()),
        onchain_cpfp_balance_sats: cpfp.map(|c| c.balance_sats),
    }))
}

async fn session_funding_address(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
) -> Result<Json<SessionFundingAddressResponse>, ApiError> {
    let session_id = SessionId(session_id);
    let record = mgr.session_funding_address(&session_id).await?;
    Ok(Json(SessionFundingAddressResponse {
        session_id: record.session_id.0,
        address: record.funding_address,
        wallet_dir: record.wallet_dir,
        policy_pubkey_hex: mgr.policy_pubkey_hex().unwrap_or_default(),
        recovery_pubkey_hex: mgr.recovery_pubkey_hex().unwrap_or_default(),
    }))
}

async fn sync_session(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
) -> Result<Json<SessionDetails>, ApiError> {
    let details = mgr.sync_session(&SessionId(session_id)).await?;
    Ok(Json(details))
}

async fn pause_session(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
) -> Result<Json<vtxorun_core::Session>, ApiError> {
    let session = mgr.pause_session(&SessionId(session_id)).await?;
    Ok(Json(session))
}

async fn resume_session(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
) -> Result<Json<vtxorun_core::Session>, ApiError> {
    let session = mgr.resume_session(&SessionId(session_id)).await?;
    Ok(Json(session))
}

async fn consolidate_session(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
    body: Option<Json<ConsolidateSessionRequest>>,
) -> Result<Json<vtxorun_core::ConsolidationReceipt>, ApiError> {
    let req = body.map(|Json(v)| v).unwrap_or_default();
    let defaults = ConsolidationPolicy::default();
    let force = req.force.unwrap_or(true);
    let policy = ConsolidationPolicy {
        min_vtxo_count: req.min_vtxo_count.unwrap_or(defaults.min_vtxo_count),
        max_exit_depth: req.max_exit_depth.unwrap_or(defaults.max_exit_depth),
    };
    let receipt = mgr
        .consolidate_session(&SessionId(session_id), force, policy)
        .await?;
    Ok(Json(receipt))
}

async fn create_session(
    State(mgr): State<Arc<SessionManager>>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionRequest>,
) -> Result<(StatusCode, Json<vtxorun_core::Session>), ApiError> {
    let agent_pubkey = parse_compressed_pubkey_hex("agent_pubkey_hex", &req.agent_pubkey_hex)?;
    let agent_recovery_pubkey = if req.agent_recovery_pubkey_hex.trim().is_empty() {
        None
    } else {
        Some(parse_compressed_pubkey_hex(
            "agent_recovery_pubkey_hex",
            &req.agent_recovery_pubkey_hex,
        )?)
    };
    let policy_pubkey = PublicKey::from_str(&req.policy_pubkey_hex)
        .map_err(|e| VtxorunError::InvalidRequest(format!("invalid policy_pubkey_hex: {e}")))?;
    let server_recovery_pubkey = if req.server_recovery_pubkey_hex.trim().is_empty() {
        None
    } else {
        Some(parse_compressed_pubkey_hex(
            "server_recovery_pubkey_hex",
            &req.server_recovery_pubkey_hex,
        )?)
    };
    let recovery_pubkey = if req.recovery_pubkey_hex.trim().is_empty() {
        server_recovery_pubkey.ok_or_else(|| {
            VtxorunError::InvalidRequest(
                "recovery_pubkey_hex or server_recovery_pubkey_hex is required".to_string(),
            )
        })?
    } else {
        PublicKey::from_str(&req.recovery_pubkey_hex)
            .map_err(|e| VtxorunError::InvalidRequest(format!("invalid recovery_pubkey_hex: {e}")))?
    };
    let idempotency_key = req.idempotency_key.or_else(|| {
        headers
            .get("idempotency-key")
            .and_then(|value| value.to_str().ok())
            .map(ToString::to_string)
    });

    let session = mgr
        .create_session_idempotent_with_treasury(
            CreateSessionCommand {
                policy_lock: PolicyLock {
                    agent_pubkey,
                    policy_pubkey,
                    recovery_pubkey,
                    csv_delay_blocks: req.csv_delay_blocks,
                },
                treasury_destination: Destination(req.treasury_destination),
                cap_sats: req.cap_sats,
                allowlisted_destinations: req
                    .allowlisted_destinations
                    .into_iter()
                    .map(Destination)
                    .collect(),
                expires_at: req.expires_at,
            },
            req.session_id.map(SessionId),
            idempotency_key,
            agent_recovery_pubkey,
            server_recovery_pubkey,
            req.recovery_csv_blocks,
        )
        .await?;

    Ok((StatusCode::CREATED, Json(session)))
}

pub(crate) fn parse_compressed_pubkey_hex(
    field: &str,
    value: &str,
) -> Result<PublicKey, VtxorunError> {
    if value.len() != 66
        || !(value.starts_with("02") || value.starts_with("03"))
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(VtxorunError::InvalidRequest(format!(
            "{field} must be a canonical 66-character compressed secp256k1 public key with 02/03 prefix"
        )));
    }
    PublicKey::from_str(value)
        .map_err(|e| VtxorunError::InvalidRequest(format!("invalid {field}: {e}")))
}

async fn get_session(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
) -> Result<Json<SessionDetails>, ApiError> {
    let details = mgr.get_session(&SessionId(session_id)).await?;
    Ok(Json(details))
}

async fn authorize_spend(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
    Json(req): Json<AuthorizeSpendRequest>,
) -> Result<Json<SpendAuthorization>, ApiError> {
    let session_id = SessionId(session_id);
    let session = mgr.get_session(&session_id).await?.session;
    let destination = Destination(req.destination);
    let digest = compute_spend_intent_digest(
        &session_id,
        &destination,
        req.amount_sats,
        &req.idempotency_key,
        req.allow_dust_change,
    );
    verify_agent_spend_signature(
        &session.policy_lock.agent_pubkey,
        digest,
        &req.agent_signature_hex,
    )?;

    let auth = mgr
        .authorize_spend(AuthorizeSpendCommand {
            session_id,
            idempotency_key: req.idempotency_key,
            destination,
            amount_sats: req.amount_sats,
            allow_dust_change: req.allow_dust_change,
        })
        .await?;
    Ok(Json(auth))
}

async fn pay_lightning(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
    Json(req): Json<PayLightningRequest>,
) -> Result<Json<LightningPaymentAuthorization>, ApiError> {
    let session_id = SessionId(session_id);
    let session = mgr.get_session(&session_id).await?.session;
    let target = mgr.resolve_lightning_target(
        req.www_authenticate.as_deref(),
        req.invoice.as_deref(),
        req.macaroon.as_deref(),
        req.offer.as_deref(),
        req.lightning_address.as_deref(),
        req.comment.as_deref(),
        req.amount_sats,
    )?;
    let digest = target.intent_digest(&session_id, req.max_fee_sats, &req.idempotency_key);
    if let Err(err) = verify_agent_spend_signature(
        &session.policy_lock.agent_pubkey,
        digest,
        &req.agent_signature_hex,
    ) {
        if session.policy_lock.agent_pubkey != session.agent_recovery_pubkey
            && verify_secp256k1_signature(
                &session.agent_recovery_pubkey,
                digest,
                &req.agent_signature_hex,
                "agent_recovery_signature_hex",
            )
            .is_ok()
        {
            return Err(VtxorunError::InvalidRequest(
                "recovery key signature cannot authorize lightning payments; agent key signature required"
                    .to_string(),
            )
            .into());
        }
        return Err(err.into());
    }

    let auth = mgr
        .pay_lightning(PayLightningCommand {
            session_id,
            idempotency_key: req.idempotency_key,
            www_authenticate: req.www_authenticate,
            invoice: req.invoice,
            macaroon: req.macaroon,
            offer: req.offer,
            lightning_address: req.lightning_address,
            comment: req.comment,
            amount_sats: req.amount_sats,
            max_fee_sats: req.max_fee_sats,
            wait: req.wait,
            retry_for_secs: req.retry_for_secs,
        })
        .await?;
    Ok(Json(auth))
}

fn decode_hex_bytes(value: &str, field: &str) -> Result<Vec<u8>, VtxorunError> {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return Err(VtxorunError::InvalidRequest(format!(
            "{field} must be a non-empty even-length hex string"
        )));
    }
    let nibble = |byte: u8| -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0]).ok_or_else(|| {
            VtxorunError::InvalidRequest(format!("{field} contains non-hex characters"))
        })?;
        let lo = nibble(pair[1]).ok_or_else(|| {
            VtxorunError::InvalidRequest(format!("{field} contains non-hex characters"))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub(crate) fn verify_secp256k1_signature(
    pubkey: &PublicKey,
    digest: [u8; 32],
    signature_hex: &str,
    field: &str,
) -> Result<(), VtxorunError> {
    let signature_bytes = decode_hex_bytes(signature_hex, field)?;
    let message = Message::from_digest(digest);
    let secp = Secp256k1::verification_only();

    if signature_bytes.len() == 64 {
        if let Ok(signature) = SchnorrSignature::from_slice(&signature_bytes) {
            let (xonly, _) = pubkey.x_only_public_key();
            if secp.verify_schnorr(&signature, &message, &xonly).is_ok() {
                return Ok(());
            }
        }
        if let Ok(signature) = EcdsaSignature::from_compact(&signature_bytes) {
            if secp.verify_ecdsa(&message, &signature, pubkey).is_ok() {
                return Ok(());
            }
        }
    } else if let Ok(signature) = EcdsaSignature::from_der(&signature_bytes) {
        if secp.verify_ecdsa(&message, &signature, pubkey).is_ok() {
            return Ok(());
        }
    }

    Err(VtxorunError::InvalidRequest(format!(
        "{field} is invalid for the bound public key"
    )))
}

pub(crate) fn verify_agent_spend_signature(
    agent_pubkey: &PublicKey,
    digest: [u8; 32],
    signature_hex: &str,
) -> Result<(), VtxorunError> {
    verify_secp256k1_signature(agent_pubkey, digest, signature_hex, "agent_signature_hex")
}

pub(crate) fn verify_recovery_intent_signature(
    recovery_pubkey: &PublicKey,
    digest: [u8; 32],
    signature_hex: &str,
) -> Result<(), VtxorunError> {
    verify_secp256k1_signature(
        recovery_pubkey,
        digest,
        signature_hex,
        "recovery_signature_hex",
    )
}

async fn close_session(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
    Json(_req): Json<CloseSessionRequest>,
) -> Result<Json<vtxorun_core::Session>, ApiError> {
    let session = mgr.close_session(&SessionId(session_id)).await?;
    Ok(Json(session))
}

async fn recover_session(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
    Json(req): Json<RecoverSessionRequest>,
) -> Result<Json<RecoverySweepAuthorization>, ApiError> {
    let session_id = SessionId(session_id);
    let session = mgr.get_session(&session_id).await?.session;
    let sweep_destination = Destination(session.treasury_address.clone());
    let digest = compute_recovery_intent_digest(
        &session_id,
        &sweep_destination,
        req.mode,
        req.fee_rate_sat_vb,
        &req.idempotency_key,
    );
    if let Err(err) = verify_recovery_intent_signature(
        &session.agent_recovery_pubkey,
        digest,
        &req.agent_recovery_signature_hex,
    ) {
        if session.policy_lock.agent_pubkey != session.agent_recovery_pubkey
            && verify_secp256k1_signature(
                &session.policy_lock.agent_pubkey,
                digest,
                &req.agent_recovery_signature_hex,
                "agent_signature_hex",
            )
            .is_ok()
        {
            return Err(VtxorunError::InvalidRequest(
                "agent signature cannot authorize recovery; agent recovery key signature required"
                    .to_string(),
            )
            .into());
        }
        return Err(err.into());
    }
    let auth = mgr
        .recover_session(RecoverSessionCommand {
            session_id,
            mode: req.mode,
            fee_rate_sat_vb: req.fee_rate_sat_vb,
            idempotency_key: req.idempotency_key,
        })
        .await?;
    Ok(Json(auth))
}

async fn prometheus_metrics(State(sec): State<SecurityState>) -> Result<Response, ApiError> {
    let store_snap = sec.manager.store_metrics_snapshot().await?;
    let cpfp = sec.manager.onchain_cpfp_info().await.ok().flatten();
    let body = sec
        .metrics
        .render_prometheus(&store_snap, cpfp.as_ref());
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

/// Builds the vtxorun v2 control-plane HTTP/JSON router with default permissive auth/rate-limit
/// settings (preserving compatibility for unit/integration tests and local dev).
pub fn router(manager: Arc<SessionManager>) -> Router {
    router_with_config(manager, ServerSecurityConfig::permissive())
}

/// Builds the hardened vtxorun control-plane HTTP/JSON router with operator bearer auth,
/// agent-signed session read/sync auth, token-bucket rate limiting, body size limits,
/// request timeouts, security headers, structured JSON logging, and Prometheus `/metrics`.
pub fn router_with_config(manager: Arc<SessionManager>, config: ServerSecurityConfig) -> Router {
    router_with_config_and_metrics(manager, config, Arc::new(ServerMetrics::new()))
}

/// Same as [`router_with_config`], sharing a caller-provided [`ServerMetrics`] instance
/// (e.g. so the background maintenance worker and `/metrics` endpoint report to the same registry).
pub fn router_with_config_and_metrics(
    manager: Arc<SessionManager>,
    config: ServerSecurityConfig,
    metrics: Arc<ServerMetrics>,
) -> Router {
    let max_body_bytes = config.max_body_bytes;
    let sec = SecurityState::new(manager.clone(), config, metrics);

    let public_routes = Router::new().route("/health", get(health));

    let metrics_route = Router::new()
        .route("/metrics", get(prometheus_metrics))
        .with_state(sec.clone())
        .route_layer(middleware::from_fn_with_state(
            sec.clone(),
            security::require_operator_auth,
        ));

    let operator_routes = Router::new()
        .route("/v1/wallet/address", get(wallet_address))
        .route("/v1/sessions", post(create_session))
        .route(
            "/v1/sessions/:session_id/funding-address",
            get(session_funding_address),
        )
        .route("/v1/sessions/:session_id/pause", post(pause_session))
        .route("/v1/sessions/:session_id/resume", post(resume_session))
        .route(
            "/v1/sessions/:session_id/consolidate",
            post(consolidate_session),
        )
        .route("/v1/sessions/:session_id/close", post(close_session))
        .with_state(manager.clone())
        .route_layer(middleware::from_fn_with_state(
            sec.clone(),
            security::require_operator_auth,
        ));

    let session_read_routes = Router::new()
        .route("/v1/sessions/:session_id", get(get_session))
        .route("/v1/sessions/:session_id/sync", post(sync_session))
        .route("/v1/sessions/:session_id/activate", post(sync_session))
        .with_state(manager.clone())
        .route_layer(middleware::from_fn_with_state(
            sec.clone(),
            security::require_operator_or_agent_read_auth,
        ));

    let agent_signed_routes = Router::new()
        .route("/v1/sessions/:session_id/spend", post(authorize_spend))
        .route(
            "/v1/sessions/:session_id/pay-lightning",
            post(pay_lightning),
        )
        .route("/v1/sessions/:session_id/recover", post(recover_session))
        .with_state(manager);

    public_routes
        .merge(metrics_route)
        .merge(operator_routes)
        .merge(session_read_routes)
        .merge(agent_signed_routes)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .route_layer(middleware::from_fn_with_state(
            sec,
            security::security_and_observability_middleware,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    #[test]
    fn compressed_agent_pubkey_validation() {
        let secp = secp256k1::Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[0x01; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let compressed = pk.to_string();
        assert_eq!(
            parse_compressed_pubkey_hex("agent_pubkey_hex", &compressed).unwrap(),
            pk
        );

        let uncompressed = hex(&pk.serialize_uncompressed());
        assert!(parse_compressed_pubkey_hex("agent_pubkey_hex", &uncompressed).is_err());
        assert!(parse_compressed_pubkey_hex("agent_pubkey_hex", "").is_err());
        assert!(parse_compressed_pubkey_hex("agent_pubkey_hex", "zz").is_err());
    }

    #[test]
    fn spend_intent_digest_and_agent_signature_verification() {
        let secp = Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[0x01; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let wrong_sk = secp256k1::SecretKey::from_slice(&[0x02; 32]).unwrap();
        let keypair = secp256k1::Keypair::from_secret_key(&secp, &sk);
        let session_id = SessionId("session-1".to_string());
        let destination = Destination("payee-1".to_string());
        let digest = compute_spend_intent_digest(&session_id, &destination, 1_000, "idem-1", false);
        let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        let signature_hex = hex(signature.as_ref());

        verify_agent_spend_signature(&pk, digest, &signature_hex).unwrap();
        assert!(verify_agent_spend_signature(
            &PublicKey::from_secret_key(&secp, &wrong_sk),
            digest,
            &signature_hex
        )
        .is_err());
        let altered = compute_spend_intent_digest(&session_id, &destination, 1_001, "idem-1", false);
        assert_ne!(digest, altered);
        assert!(verify_agent_spend_signature(&pk, altered, &signature_hex).is_err());
    }

    #[test]
    fn session_recovery_intent_digest_and_signature_verification() {
        let secp = Secp256k1::new();
        let sk = secp256k1::SecretKey::from_slice(&[0x03; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let keypair = secp256k1::Keypair::from_secret_key(&secp, &sk);
        let session_id = SessionId("session-1".to_string());
        let destination = Destination("tb1ptreasury".to_string());
        let digest = compute_recovery_intent_digest(
            &session_id,
            &destination,
            RecoveryMode::Auto,
            Some(2),
            "recover-1",
        );
        let signature = secp.sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        let signature_hex = hex(signature.as_ref());
        verify_recovery_intent_signature(&pk, digest, &signature_hex).unwrap();
        let altered = compute_recovery_intent_digest(
            &session_id,
            &destination,
            RecoveryMode::UnilateralExit,
            Some(2),
            "recover-1",
        );
        assert_ne!(digest, altered);
        assert!(verify_recovery_intent_signature(&pk, altered, &signature_hex).is_err());
    }
}
