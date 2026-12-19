pub mod backend;
pub mod manager;

use std::str::FromStr;
use std::sync::Arc;

use vtxorun_core::{
    ArkOutputSpec, ArkgateError, Destination, PolicyError, PolicyLock, SessionId, VtxoId,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use secp256k1::PublicKey;
use serde::{Deserialize, Serialize};

pub use backend::{BackendConfig, MockBackendConfig};
#[cfg(feature = "bark")]
pub use backend::BarkBackendConfig;
pub use manager::{
    AuthorizeSpendCommand, Clock, CreateSessionCommand, RecoverySweepAuthorization, SessionDetails,
    SessionManager, SpendAuthorization, SystemClock,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    #[serde(default)]
    pub agent_pubkey_hex: String,
    pub policy_pubkey_hex: String,
    pub recovery_pubkey_hex: String,
    pub treasury_destination: String,
    pub csv_delay_blocks: u32,
    pub cap_sats: u64,
    pub allowlisted_destinations: Vec<String>,
    pub expires_at: i64,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizeSpendRequest {
    pub idempotency_key: String,
    pub destination: String,
    pub amount_sats: u64,
    #[serde(default)]
    pub fee_sats: u64,
    #[serde(default)]
    pub explicit_outputs: Option<Vec<ArkOutputSpec>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloseSessionRequest {
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverSessionRequest {
    pub vtxo_id: String,
    #[serde(default)]
    pub destination: Option<String>,
    #[serde(default)]
    pub fee_sats: u64,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletAddressResponse {
    pub address: String,
    pub policy_pubkey_hex: String,
    pub recovery_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: String,
}

struct ApiError(ArkgateError);

impl From<ArkgateError> for ApiError {
    fn from(value: ArkgateError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            ArkgateError::SessionNotFound(_) => StatusCode::NOT_FOUND,
            ArkgateError::InvalidRequest(_) => StatusCode::BAD_REQUEST,
            ArkgateError::IdempotencyConflict(_) => StatusCode::CONFLICT,
            ArkgateError::NoSpendableVtxo(_) => StatusCode::CONFLICT,
            ArkgateError::Policy(PolicyError::SigningFailed(_)) => StatusCode::INTERNAL_SERVER_ERROR,
            ArkgateError::Policy(_) => StatusCode::FORBIDDEN,
            ArkgateError::State(_) => StatusCode::CONFLICT,
            ArkgateError::Backend(_) | ArkgateError::Storage(_) => {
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
    let address = mgr.funding_address().await?;
    Ok(Json(WalletAddressResponse {
        address,
        policy_pubkey_hex: mgr.policy_pubkey_hex().unwrap_or_default(),
        recovery_pubkey_hex: mgr.recovery_pubkey_hex().unwrap_or_default(),
    }))
}

async fn session_funding_address(
    State(mgr): State<Arc<SessionManager>>,
    Path(session_id): Path<String>,
) -> Result<Json<WalletAddressResponse>, ApiError> {
    let _ = mgr.get_session(&SessionId(session_id)).await?;
    let address = mgr.funding_address().await?;
    Ok(Json(WalletAddressResponse {
        address,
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

async fn create_session(
    State(mgr): State<Arc<SessionManager>>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionRequest>,
) -> Result<(StatusCode, Json<vtxorun_core::Session>), ApiError> {
    let agent_pubkey = parse_compressed_pubkey_hex("agent_pubkey_hex", &req.agent_pubkey_hex)?;
    let policy_pubkey = PublicKey::from_str(&req.policy_pubkey_hex)
        .map_err(|e| ArkgateError::InvalidRequest(format!("invalid policy_pubkey_hex: {e}")))?;
    let recovery_pubkey = PublicKey::from_str(&req.recovery_pubkey_hex)
        .map_err(|e| ArkgateError::InvalidRequest(format!("invalid recovery_pubkey_hex: {e}")))?;
    let idempotency_key = req.idempotency_key.or_else(|| {
        headers
            .get("idempotency-key")
            .and_then(|value| value.to_str().ok())
            .map(ToString::to_string)
    });

    let session = mgr
        .create_session_idempotent(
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
        )
        .await?;

    Ok((StatusCode::CREATED, Json(session)))
}

fn parse_compressed_pubkey_hex(
    field: &str,
    value: &str,
) -> Result<PublicKey, ArkgateError> {
    if value.len() != 66
        || !(value.starts_with("02") || value.starts_with("03"))
        || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ArkgateError::InvalidRequest(format!(
            "{field} must be a canonical 66-character compressed secp256k1 public key with 02/03 prefix"
        )));
    }
    PublicKey::from_str(value)
        .map_err(|e| ArkgateError::InvalidRequest(format!("invalid {field}: {e}")))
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
    let auth = mgr
        .authorize_spend(AuthorizeSpendCommand {
            session_id: SessionId(session_id),
            idempotency_key: req.idempotency_key,
            destination: Destination(req.destination),
            amount_sats: req.amount_sats,
            fee_sats: req.fee_sats,
            explicit_outputs: req.explicit_outputs,
        })
        .await?;
    Ok(Json(auth))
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
    let sweep_destination = match req.destination {
        Some(destination) => Destination(destination),
        None => mgr.get_session(&session_id).await?.session.treasury_destination,
    };
    let auth = mgr
        .recover_expired_vtxo(
            &session_id,
            &VtxoId(req.vtxo_id),
            sweep_destination,
            req.fee_sats,
            req.idempotency_key,
        )
        .await?;
    Ok(Json(auth))
}

/// Builds the minimal Arkgate control-plane HTTP/JSON router exposing
/// session creation, funding address/sync, spend authorization, recovery, and close.
pub fn router(manager: Arc<SessionManager>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/wallet/address", get(wallet_address))
        .route("/v1/sessions", post(create_session))
        .route("/v1/sessions/:session_id", get(get_session))
        .route(
            "/v1/sessions/:session_id/funding-address",
            get(session_funding_address),
        )
        .route("/v1/sessions/:session_id/sync", post(sync_session))
        .route("/v1/sessions/:session_id/activate", post(sync_session))
        .route("/v1/sessions/:session_id/spend", post(authorize_spend))
        .route("/v1/sessions/:session_id/recover", post(recover_session))
        .route("/v1/sessions/:session_id/close", post(close_session))
        .with_state(manager)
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
        assert_eq!(parse_compressed_pubkey_hex("agent_pubkey_hex", &compressed).unwrap(), pk);

        let uncompressed = hex(&pk.serialize_uncompressed());
        assert!(parse_compressed_pubkey_hex("agent_pubkey_hex", &uncompressed).is_err());
        assert!(parse_compressed_pubkey_hex("agent_pubkey_hex", "").is_err());
        assert!(parse_compressed_pubkey_hex("agent_pubkey_hex", "zz").is_err());
        assert!(parse_compressed_pubkey_hex(
            "agent_pubkey_hex",
            &format!("04{}", "00".repeat(32))
        )
        .is_err());
        assert!(parse_compressed_pubkey_hex(
            "agent_pubkey_hex",
            &format!("02{}", "ff".repeat(32))
        )
        .is_err());
    }
}
