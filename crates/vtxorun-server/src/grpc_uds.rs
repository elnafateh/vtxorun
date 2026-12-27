use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use vtxorun_core::{
    compute_recovery_intent_digest, compute_spend_intent_digest, ArkOutputLock, ArkOutputSpec,
    ArkgateError, Destination, PolicyError, PolicyLock, Session, SessionId, VtxoId, VtxoRecord,
};

use crate::manager::{
    AuthorizeSpendCommand, CreateSessionCommand, PolicyCoSignArtifact, RecoverySweepAuthorization,
    SessionDetails, SessionManager, SpendAuthorization,
};
use crate::{
    parse_compressed_pubkey_hex, verify_agent_spend_signature, verify_recovery_intent_signature,
    verify_secp256k1_signature,
};

pub mod proto {
    tonic::include_proto!("vtxorun");
}

pub use proto::control_plane_client::ControlPlaneClient;
pub use proto::control_plane_server::{ControlPlane, ControlPlaneServer};

#[derive(Debug)]
pub struct UdsServer {
    listener: Option<std::os::unix::net::UnixListener>,
    path: PathBuf,
}

impl UdsServer {
    /// Binds a Unix domain socket at `path`, cleaning up a stale socket safely and setting 0600.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        if std::fs::symlink_metadata(&path).is_ok() {
            let metadata = std::fs::symlink_metadata(&path)?;
            if !metadata.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to remove non-socket path {}",
                        path.display()
                    ),
                ));
            }
            match std::os::unix::net::UnixStream::connect(&path) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("socket {} is already in use", path.display()),
                    ));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    std::fs::remove_file(&path)?;
                }
                Err(err) => return Err(err),
            }
        }

        let listener = std::os::unix::net::UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        if let Err(err) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            drop(listener);
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        Ok(Self {
            listener: Some(listener),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serves the UDS gRPC control plane until `shutdown` resolves.
    pub async fn serve<F>(
        mut self,
        manager: Arc<SessionManager>,
        shutdown: F,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let std_listener = self
            .listener
            .take()
            .expect("UdsServer::serve called after listener was taken");
        let listener = tokio::net::UnixListener::from_std(std_listener)?;
        let incoming = UnixListenerStream::new(listener);
        let service = ControlPlaneServer::new(ControlPlaneService { manager });
        tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await?;
        Ok(())
    }
}

impl Drop for UdsServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[derive(Clone)]
pub struct ControlPlaneService {
    manager: Arc<SessionManager>,
}

fn arkgate_status(err: ArkgateError) -> Status {
    match err {
        ArkgateError::SessionNotFound(message) => Status::not_found(message),
        ArkgateError::InvalidRequest(message) => Status::invalid_argument(message),
        ArkgateError::IdempotencyConflict(message) => Status::aborted(message),
        ArkgateError::NoSpendableVtxo(amount) => {
            Status::aborted(format!("no available vTXO can cover {amount} sats"))
        }
        ArkgateError::PendingRefreshConflict { .. } => {
            Status::aborted(err.to_string())
        }
        ArkgateError::Policy(PolicyError::SigningFailed(message)) => Status::internal(message),
        ArkgateError::Policy(err) => Status::permission_denied(err.to_string()),
        ArkgateError::State(err) => Status::aborted(err.to_string()),
        ArkgateError::Backend(err) => Status::internal(err.to_string()),
        ArkgateError::Storage(err) => Status::internal(err),
    }
}

fn policy_lock_message(policy_lock: &PolicyLock) -> proto::PolicyLockMessage {
    proto::PolicyLockMessage {
        agent_pubkey_hex: policy_lock.agent_pubkey.to_string(),
        policy_pubkey_hex: policy_lock.policy_pubkey.to_string(),
        recovery_pubkey_hex: policy_lock.recovery_pubkey.to_string(),
        csv_delay_blocks: policy_lock.csv_delay_blocks,
    }
}

fn session_message(session: Session) -> proto::SessionMessage {
    let agent_pubkey_hex = session.agent_pubkey_hex();
    let agent_recovery_pubkey_hex = session.agent_recovery_pubkey_hex();
    let server_recovery_pubkey_hex = session.server_recovery_pubkey_hex();
    proto::SessionMessage {
        session_id: session.session_id.0,
        status: session.status.as_str().to_string(),
        policy_lock: Some(policy_lock_message(&session.policy_lock)),
        agent_pubkey_hex,
        treasury_destination: session.treasury_destination.0,
        cap_sats: session.cap_sats,
        spent_sats: session.spent_sats,
        reserved_sats: session.reserved_sats,
        allowlisted_destinations: session
            .allowlisted_destinations
            .into_iter()
            .map(|destination| destination.0)
            .collect(),
        expires_at: session.expires_at,
        created_at: session.created_at,
        updated_at: session.updated_at,
        agent_recovery_pubkey_hex,
        server_recovery_pubkey_hex,
        recovery_csv_blocks: session.recovery_csv_blocks,
        treasury_address: session.treasury_address,
        treasury_internal_key_hex: session.treasury_internal_key_hex,
    }
}

fn vtxo_message(vtxo: VtxoRecord) -> proto::VtxoMessage {
    proto::VtxoMessage {
        vtxo_id: vtxo.vtxo_id.0,
        session_id: vtxo.session_id.0,
        outpoint: vtxo.outpoint.to_string(),
        amount_sats: vtxo.amount_sats,
        status: vtxo.status.as_str().to_string(),
        policy_lock_hex: vtxo.policy_lock_hex,
        anchor_height: vtxo.anchor_height,
        expiry_height: vtxo.expiry_height,
        exit_depth: vtxo.exit_depth.into(),
        reserved_by_decision_id: vtxo.reserved_by_decision_id.map(|id| id.0),
        spent_by_txid: vtxo.spent_by_txid,
        created_at: vtxo.created_at,
        updated_at: vtxo.updated_at,
    }
}

fn unassigned_funding_message(late: vtxorun_core::UnassignedFunding) -> proto::UnassignedFundingMessage {
    proto::UnassignedFundingMessage {
        outpoint: late.outpoint.to_string(),
        session_id: late.session_id.0,
        address: late.address,
        user_pubkey_hex: late.user_pubkey.to_string(),
        amount_sats: late.amount_sats,
        anchor_height: late.anchor_height,
        expiry_height: late.expiry_height,
        exit_depth: late.exit_depth.into(),
        reason: late.reason,
        discovered_at: late.discovered_at,
    }
}

fn session_details_message(details: SessionDetails) -> proto::SessionDetailsMessage {
    proto::SessionDetailsMessage {
        session: Some(session_message(details.session)),
        vtxos: details.vtxos.into_iter().map(vtxo_message).collect(),
        recovery_status: details.recovery_status,
        sweep_txid: details.sweep_txid,
        exit_maturing: details.exit_maturing,
        funding_address: details.funding_address.unwrap_or_default(),
        late_vtxos: details
            .late_vtxos
            .into_iter()
            .map(unassigned_funding_message)
            .collect(),
    }
}

fn co_sign_message(artifact: PolicyCoSignArtifact) -> proto::PolicyCoSignArtifactMessage {
    proto::PolicyCoSignArtifactMessage {
        scheme: artifact.scheme,
        spend_intent_digest_hex: artifact.spend_intent_digest_hex,
        policy_digest_hex: artifact.policy_digest_hex,
        agent_pubkey_hex: artifact.agent_pubkey_hex,
        policy_pubkey_hex: artifact.policy_pubkey_hex,
        policy_signature_hex: artifact.policy_signature_hex,
    }
}

fn spend_response(auth: SpendAuthorization) -> proto::SpendResponse {
    proto::SpendResponse {
        decision_id: auth.decision_id.0,
        session_id: auth.session_id.0,
        idempotency_key: auth.idempotency_key,
        input_vtxo_id: auth.input_vtxo_id.0,
        arkoor_txid: auth.arkoor_txid,
        requested_sats: auth.requested_sats,
        fee_sats: auth.fee_sats,
        change_sats: auth.change_sats,
        change_vtxo_id: auth.change_vtxo_id.map(|id| id.0),
        policy_signature_hex: auth.policy_signature_hex,
        replayed: auth.replayed,
        spend_intent_digest_hex: auth.spend_intent_digest_hex,
        policy_cosign: Some(co_sign_message(auth.policy_cosign)),
        allow_dust_change: auth.allow_dust_change,
        change_below_exit_floor: auth.change_below_exit_floor,
        dust_change_warning: auth.dust_change_warning.is_some(),
        exit_floor_sats: auth.exit_floor_sats,
    }
}

fn recovery_response(auth: RecoverySweepAuthorization) -> proto::RecoveryResponse {
    proto::RecoveryResponse {
        decision_id: auth.decision_id.0,
        session_id: auth.session_id.0,
        vtxo_id: auth.vtxo_id.0,
        sweep_txid: auth.sweep_txid,
        sweep_amount_sats: auth.sweep_amount_sats,
        recovery_signature_hex: auth.recovery_signature_hex,
        replayed: auth.replayed,
        status: auth.status,
        exit_maturing: auth.exit_maturing,
    }
}

fn convert_ark_outputs(
    outputs: Vec<proto::ArkOutputSpecMessage>,
) -> Result<Vec<ArkOutputSpec>, Status> {
    outputs
        .into_iter()
        .map(|output| {
            let lock_type = proto::ArkOutputLockType::try_from(output.lock_type).map_err(|_| {
                Status::invalid_argument("invalid ArkOutputSpec lock_type".to_string())
            })?;
            let lock = match lock_type {
                proto::ArkOutputLockType::ArkOutputLockUnspecified => {
                    return Err(Status::invalid_argument(
                        "ArkOutputSpec lock_type must be specified".to_string(),
                    ));
                }
                proto::ArkOutputLockType::ArkOutputLockSessionPolicy => {
                    ArkOutputLock::SessionPolicy {
                        policy_lock_hex: output.policy_lock_hex,
                    }
                }
                proto::ArkOutputLockType::ArkOutputLockExternalDestination => {
                    ArkOutputLock::ExternalDestination {
                        destination: Destination(output.destination),
                    }
                }
            };
            Ok(ArkOutputSpec {
                amount_sats: output.amount_sats,
                lock,
            })
        })
        .collect()
}

#[tonic::async_trait]
impl ControlPlane for ControlPlaneService {
    async fn create_session(
        &self,
        request: Request<proto::CreateSessionRequest>,
    ) -> Result<Response<proto::SessionMessage>, Status> {
        let req = request.into_inner();
        let agent_pubkey =
            parse_compressed_pubkey_hex("agent_pubkey_hex", &req.agent_pubkey_hex)
                .map_err(arkgate_status)?;
        let agent_recovery_pubkey = if req.agent_recovery_pubkey_hex.trim().is_empty() {
            None
        } else {
            Some(
                parse_compressed_pubkey_hex(
                    "agent_recovery_pubkey_hex",
                    &req.agent_recovery_pubkey_hex,
                )
                .map_err(arkgate_status)?,
            )
        };
        let policy_pubkey = secp256k1::PublicKey::from_str(&req.policy_pubkey_hex)
            .map_err(|e| Status::invalid_argument(format!("invalid policy_pubkey_hex: {e}")))?;
        let server_recovery_pubkey = if req.server_recovery_pubkey_hex.trim().is_empty() {
            None
        } else {
            Some(
                parse_compressed_pubkey_hex(
                    "server_recovery_pubkey_hex",
                    &req.server_recovery_pubkey_hex,
                )
                .map_err(arkgate_status)?,
            )
        };
        let recovery_pubkey = if req.recovery_pubkey_hex.trim().is_empty() {
            server_recovery_pubkey.ok_or_else(|| {
                Status::invalid_argument(
                    "recovery_pubkey_hex or server_recovery_pubkey_hex is required",
                )
            })?
        } else {
            secp256k1::PublicKey::from_str(&req.recovery_pubkey_hex)
                .map_err(|e| Status::invalid_argument(format!("invalid recovery_pubkey_hex: {e}")))?
        };
        let session_id = if req.session_id.trim().is_empty() {
            None
        } else {
            Some(SessionId(req.session_id))
        };
        let idempotency_key = if req.idempotency_key.trim().is_empty() {
            None
        } else {
            Some(req.idempotency_key)
        };
        let session = self
            .manager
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
                session_id,
                idempotency_key,
                agent_recovery_pubkey,
                server_recovery_pubkey,
                req.recovery_csv_blocks,
            )
            .await
            .map_err(arkgate_status)?;
        Ok(Response::new(session_message(session)))
    }

    async fn get_session(
        &self,
        request: Request<proto::GetSessionRequest>,
    ) -> Result<Response<proto::SessionDetailsMessage>, Status> {
        let req = request.into_inner();
        let details = self
            .manager
            .get_session(&SessionId(req.session_id))
            .await
            .map_err(arkgate_status)?;
        Ok(Response::new(session_details_message(details)))
    }

    async fn spend(
        &self,
        request: Request<proto::SpendRequest>,
    ) -> Result<Response<proto::SpendResponse>, Status> {
        let req = request.into_inner();
        let session_id = SessionId(req.session_id);
        let session = self
            .manager
            .get_session(&session_id)
            .await
            .map_err(arkgate_status)?
            .session;
        let destination = Destination(req.destination);
        let explicit_outputs = if req.explicit_outputs.is_empty() {
            None
        } else {
            Some(convert_ark_outputs(req.explicit_outputs)?)
        };
        let digest = compute_spend_intent_digest(
            &session_id,
            &destination,
            req.amount_sats,
            req.fee_sats,
            &req.idempotency_key,
            explicit_outputs.as_deref(),
            req.allow_dust_change,
        );
        verify_agent_spend_signature(
            &session.policy_lock.agent_pubkey,
            digest,
            &req.agent_signature_hex,
        )
        .map_err(arkgate_status)?;

        let auth = self
            .manager
            .authorize_spend(AuthorizeSpendCommand {
                session_id,
                idempotency_key: req.idempotency_key,
                destination,
                amount_sats: req.amount_sats,
                fee_sats: req.fee_sats,
                explicit_outputs,
                allow_dust_change: req.allow_dust_change,
            })
            .await
            .map_err(arkgate_status)?;
        Ok(Response::new(spend_response(auth)))
    }

    async fn recover(
        &self,
        request: Request<proto::RecoverRequest>,
    ) -> Result<Response<proto::RecoveryResponse>, Status> {
        let req = request.into_inner();
        let session_id = SessionId(req.session_id);
        let session = self
            .manager
            .get_session(&session_id)
            .await
            .map_err(arkgate_status)?
            .session;
        let destination = Destination(session.treasury_address.clone());
        let vtxo_id = VtxoId(req.vtxo_id);
        let digest = compute_recovery_intent_digest(
            &session_id,
            &vtxo_id,
            &destination,
            req.fee_sats,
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
                return Err(Status::invalid_argument(
                    "agent signature cannot authorize recovery; agent recovery key signature required",
                ));
            }
            return Err(arkgate_status(err));
        }

        let auth = self
            .manager
            .recover_expired_vtxo_bound(
                &session_id,
                &vtxo_id,
                req.fee_sats,
                req.idempotency_key,
            )
            .await
            .map_err(arkgate_status)?;
        Ok(Response::new(recovery_response(auth)))
    }
}
