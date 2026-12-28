use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};
use vtxorun_core::{
    compute_recovery_intent_digest, compute_spend_intent_digest, BackendError, Destination,
    PendingRoundSummary, PolicyError, PolicyLock, RecoveryMode, Session, SessionBalance, SessionId,
    VtxorunError, WalletVtxoSummary,
};

use crate::manager::{
    AuthorizeSpendCommand, CreateSessionCommand, LightningPaymentAuthorization,
    PayLightningCommand, PolicyCoSignArtifact, RecoverSessionCommand, RecoverySweepAuthorization,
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
                    format!("refusing to remove non-socket path {}", path.display()),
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

fn vtxorun_status(err: VtxorunError) -> Status {
    match err {
        VtxorunError::SessionNotFound(message) => Status::not_found(message),
        VtxorunError::InvalidRequest(message) => Status::invalid_argument(message),
        VtxorunError::IdempotencyConflict(message) => Status::aborted(message),
        VtxorunError::InsufficientSpendableBalance { .. } => Status::aborted(err.to_string()),
        VtxorunError::InflightConflict(message) => Status::aborted(message),
        VtxorunError::Policy(PolicyError::SigningFailed(message)) => Status::internal(message),
        VtxorunError::Policy(err) => Status::permission_denied(err.to_string()),
        VtxorunError::State(err) => Status::aborted(err.to_string()),
        VtxorunError::Backend(BackendError::UnsafeDestination(msg)) => {
            Status::invalid_argument(msg)
        }
        VtxorunError::Backend(err) => Status::internal(err.to_string()),
        VtxorunError::Storage(err) => Status::internal(err),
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

fn balance_message(bal: SessionBalance) -> proto::SessionBalanceMessage {
    proto::SessionBalanceMessage {
        spendable_sats: bal.spendable_sats,
        needs_refresh_sats: bal.needs_refresh_sats,
        pending_sats: bal.pending_sats,
        total_sats: bal.total_sats,
        remaining_cap_sats: bal.remaining_cap_sats,
        effective_spendable_sats: bal.effective_spendable_sats,
        excess_above_cap_sats: bal.excess_above_cap_sats,
    }
}

fn wallet_vtxo_message(vtxo: WalletVtxoSummary) -> proto::WalletVtxoMessage {
    proto::WalletVtxoMessage {
        outpoint: vtxo.outpoint.to_string(),
        amount_sats: vtxo.amount_sats,
        state: vtxo.state,
        expiry_height: vtxo.expiry_height,
        exit_depth: vtxo.exit_depth.into(),
        user_pubkey_hex: vtxo.user_pubkey_hex,
        needs_refresh: vtxo.needs_refresh,
    }
}

fn pending_round_message(round: PendingRoundSummary) -> proto::PendingRoundMessage {
    proto::PendingRoundMessage {
        round_id: round.round_id,
        flow_kind: round.flow_kind,
        scheduled_height: round.scheduled_height,
        input_outpoints: round
            .input_outpoints
            .into_iter()
            .map(|op| op.to_string())
            .collect(),
        movement_id: round.movement_id,
    }
}

fn session_details_message(details: SessionDetails) -> proto::SessionDetailsMessage {
    proto::SessionDetailsMessage {
        session: Some(session_message(details.session)),
        balance: Some(balance_message(details.balance)),
        vtxos: details.vtxos.into_iter().map(wallet_vtxo_message).collect(),
        pending_rounds: details
            .pending_rounds
            .into_iter()
            .map(pending_round_message)
            .collect(),
        recovery_status: details.recovery_status.as_str().to_string(),
        sweep_txid: details.sweep_txid,
        exit_maturing: details.exit_maturing,
        funding_address: details.funding_address.unwrap_or_default(),
        exits_needing_cpfp: details.exits_needing_cpfp as u32,
        cpfp_warning: details.cpfp_warning,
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
        movement_id: auth.movement_id,
        arkoor_txid: auth.arkoor_txid,
        requested_sats: auth.requested_sats,
        change_sats: auth.change_sats,
        input_count: auth.input_count as u32,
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

fn pay_lightning_response(auth: LightningPaymentAuthorization) -> proto::PayLightningResponse {
    proto::PayLightningResponse {
        decision_id: auth.decision_id.0,
        session_id: auth.session_id.0,
        idempotency_key: auth.idempotency_key,
        status: auth.status.as_str().to_string(),
        payment_hash_hex: auth.payment_hash_hex,
        payee_pubkey_hex: auth.payee_pubkey_hex,
        preimage_hex: auth.preimage_hex,
        invoice_amount_sats: auth.invoice_amount_sats,
        fee_sats: auth.fee_sats,
        total_spent_sats: auth.total_spent_sats,
        movement_id: auth.movement_id,
        l402_scheme: auth.l402_scheme.map(|s| s.as_str().to_string()),
        macaroon: auth.macaroon,
        authorization_header: auth.authorization_header,
        replayed: auth.replayed,
        payment_intent_digest_hex: auth.payment_intent_digest_hex,
        policy_cosign: Some(co_sign_message(auth.policy_cosign)),
        offer_id_hex: auth.offer_id_hex,
        lightning_address: auth.lightning_address,
    }
}

fn recovery_response(auth: RecoverySweepAuthorization) -> proto::RecoveryResponse {
    proto::RecoveryResponse {
        decision_id: auth.decision_id.0,
        session_id: auth.session_id.0,
        mode_used: auth.mode_used.as_str().to_string(),
        sweep_txids: auth.sweep_txids,
        sweep_txid: auth.sweep_txid,
        swept_amount_sats: auth.swept_amount_sats,
        remaining_balance_sats: auth.remaining_balance_sats,
        recovery_signature_hex: auth.recovery_signature_hex,
        replayed: auth.replayed,
        status: auth.status.as_str().to_string(),
        exit_maturing: auth.exit_maturing,
        exits_needing_cpfp: auth.exits_needing_cpfp as u32,
        cpfp_warning: auth.cpfp_warning,
    }
}

#[tonic::async_trait]
impl ControlPlane for ControlPlaneService {
    async fn create_session(
        &self,
        request: Request<proto::CreateSessionRequest>,
    ) -> Result<Response<proto::SessionMessage>, Status> {
        let req = request.into_inner();
        let agent_pubkey = parse_compressed_pubkey_hex("agent_pubkey_hex", &req.agent_pubkey_hex)
            .map_err(vtxorun_status)?;
        let agent_recovery_pubkey = if req.agent_recovery_pubkey_hex.trim().is_empty() {
            None
        } else {
            Some(
                parse_compressed_pubkey_hex(
                    "agent_recovery_pubkey_hex",
                    &req.agent_recovery_pubkey_hex,
                )
                .map_err(vtxorun_status)?,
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
                .map_err(vtxorun_status)?,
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
            .map_err(vtxorun_status)?;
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
            .map_err(vtxorun_status)?;
        Ok(Response::new(session_details_message(details)))
    }

    async fn sync_session(
        &self,
        request: Request<proto::SyncSessionRequest>,
    ) -> Result<Response<proto::SessionDetailsMessage>, Status> {
        let req = request.into_inner();
        let details = self
            .manager
            .sync_session(&SessionId(req.session_id))
            .await
            .map_err(vtxorun_status)?;
        Ok(Response::new(session_details_message(details)))
    }

    async fn close_session(
        &self,
        request: Request<proto::CloseSessionRequest>,
    ) -> Result<Response<proto::SessionMessage>, Status> {
        let req = request.into_inner();
        let session = self
            .manager
            .close_session(&SessionId(req.session_id))
            .await
            .map_err(vtxorun_status)?;
        Ok(Response::new(session_message(session)))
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
            .map_err(vtxorun_status)?
            .session;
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
        )
        .map_err(vtxorun_status)?;

        let auth = self
            .manager
            .authorize_spend(AuthorizeSpendCommand {
                session_id,
                idempotency_key: req.idempotency_key,
                destination,
                amount_sats: req.amount_sats,
                allow_dust_change: req.allow_dust_change,
            })
            .await
            .map_err(vtxorun_status)?;
        Ok(Response::new(spend_response(auth)))
    }

    async fn pay_lightning(
        &self,
        request: Request<proto::PayLightningRequest>,
    ) -> Result<Response<proto::PayLightningResponse>, Status> {
        let req = request.into_inner();
        let max_fee_sats = req.max_fee_sats.ok_or_else(|| {
            Status::invalid_argument("max_fee_sats is explicitly required for PayLightning")
        })?;
        let session_id = SessionId(req.session_id);
        let session = self
            .manager
            .get_session(&session_id)
            .await
            .map_err(vtxorun_status)?
            .session;
        let target = self
            .manager
            .resolve_lightning_target(
                req.www_authenticate.as_deref(),
                req.invoice.as_deref(),
                req.macaroon.as_deref(),
                req.offer.as_deref(),
                req.lightning_address.as_deref(),
                req.comment.as_deref(),
                req.amount_sats,
            )
            .map_err(vtxorun_status)?;
        let digest = target.intent_digest(&session_id, max_fee_sats, &req.idempotency_key);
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
                return Err(Status::invalid_argument(
                    "recovery key signature cannot authorize lightning payments; agent key signature required",
                ));
            }
            return Err(vtxorun_status(err));
        }

        let auth = self
            .manager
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
                max_fee_sats,
                wait: req.wait.unwrap_or(true),
                retry_for_secs: req.retry_for_secs,
            })
            .await
            .map_err(vtxorun_status)?;
        Ok(Response::new(pay_lightning_response(auth)))
    }

    async fn recover(
        &self,
        request: Request<proto::RecoverRequest>,
    ) -> Result<Response<proto::RecoveryResponse>, Status> {
        let req = request.into_inner();
        let session_id = SessionId(req.session_id);
        let mode = RecoveryMode::from_str(&req.mode)
            .map_err(|e| Status::invalid_argument(format!("invalid recovery mode: {e}")))?;
        let session = self
            .manager
            .get_session(&session_id)
            .await
            .map_err(vtxorun_status)?
            .session;
        let destination = Destination(session.treasury_address.clone());
        let digest = compute_recovery_intent_digest(
            &session_id,
            &destination,
            mode,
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
                return Err(Status::invalid_argument(
                    "agent signature cannot authorize recovery; agent recovery key signature required",
                ));
            }
            return Err(vtxorun_status(err));
        }

        let auth = self
            .manager
            .recover_session(RecoverSessionCommand {
                session_id,
                mode,
                fee_rate_sat_vb: req.fee_rate_sat_vb,
                idempotency_key: req.idempotency_key,
            })
            .await
            .map_err(vtxorun_status)?;
        Ok(Response::new(recovery_response(auth)))
    }
}
