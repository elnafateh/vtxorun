use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{de::DeserializeOwned, Serialize};
use tokio_stream::wrappers::TcpListenerStream;
#[cfg(unix)]
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::{Certificate, Identity, ServerTlsConfig};
use tonic::{Request, Response, Status};
use vtxorun_core::{
    CosignRoundTreeRequest, InProcessPolicySigner, PolicyError, PolicySigner,
    SignArkoorSpendRequest, SignForfeitTxRequest, SignLightningPaymentRequest,
    SignSessionRecoveryRequest,
};

use crate::proto;
use crate::proto::policy_signer_service_server::{
    PolicySignerService, PolicySignerServiceServer,
};

/// gRPC service exposing an isolated [`InProcessPolicySigner`] over UDS or strict mTLS.
#[derive(Clone)]
pub struct SignerService {
    inner: Arc<InProcessPolicySigner>,
}

impl SignerService {
    pub fn new(inner: Arc<InProcessPolicySigner>) -> Self {
        Self { inner }
    }

    pub fn into_server(self) -> PolicySignerServiceServer<Self> {
        PolicySignerServiceServer::new(self)
    }
}

fn parse_request_json<T: DeserializeOwned>(raw: &str) -> Result<T, Status> {
    serde_json::from_str(raw)
        .map_err(|err| Status::invalid_argument(format!("invalid signer request JSON: {err}")))
}

fn encode_sign_result<T: Serialize>(
    result: Result<T, PolicyError>,
) -> Result<Response<proto::JsonSignResponse>, Status> {
    match result {
        Ok(sig) => {
            let payload_json = serde_json::to_string(&sig)
                .map_err(|err| Status::internal(format!("failed to serialize signature: {err}")))?;
            Ok(Response::new(proto::JsonSignResponse {
                ok: true,
                payload_json,
                policy_error_json: String::new(),
            }))
        }
        Err(policy_err) => {
            let policy_error_json = serde_json::to_string(&policy_err).map_err(|err| {
                Status::internal(format!("failed to serialize policy error: {err}"))
            })?;
            Ok(Response::new(proto::JsonSignResponse {
                ok: false,
                payload_json: String::new(),
                policy_error_json,
            }))
        }
    }
}

#[tonic::async_trait]
impl PolicySignerService for SignerService {
    async fn get_public_keys(
        &self,
        _request: Request<proto::GetPublicKeysRequest>,
    ) -> Result<Response<proto::GetPublicKeysResponse>, Status> {
        let policy_pubkey = self.inner.policy_pubkey();
        let recovery_pubkey = self.inner.recovery_pubkey();
        Ok(Response::new(proto::GetPublicKeysResponse {
            policy_pubkey_hex: policy_pubkey.to_string(),
            recovery_pubkey_hex: recovery_pubkey.to_string(),
        }))
    }

    async fn sign_arkoor_spend(
        &self,
        request: Request<proto::JsonSignRequest>,
    ) -> Result<Response<proto::JsonSignResponse>, Status> {
        let req: SignArkoorSpendRequest = parse_request_json(&request.into_inner().payload_json)?;
        encode_sign_result(self.inner.sign_arkoor_spend(&req).await)
    }

    async fn sign_lightning_payment(
        &self,
        request: Request<proto::JsonSignRequest>,
    ) -> Result<Response<proto::JsonSignResponse>, Status> {
        let req: SignLightningPaymentRequest =
            parse_request_json(&request.into_inner().payload_json)?;
        encode_sign_result(self.inner.sign_lightning_payment(&req).await)
    }

    async fn cosign_round_tree(
        &self,
        request: Request<proto::JsonSignRequest>,
    ) -> Result<Response<proto::JsonSignResponse>, Status> {
        let req: CosignRoundTreeRequest = parse_request_json(&request.into_inner().payload_json)?;
        encode_sign_result(self.inner.cosign_round_tree(&req).await)
    }

    async fn sign_forfeit_tx(
        &self,
        request: Request<proto::JsonSignRequest>,
    ) -> Result<Response<proto::JsonSignResponse>, Status> {
        let req: SignForfeitTxRequest = parse_request_json(&request.into_inner().payload_json)?;
        encode_sign_result(self.inner.sign_forfeit_tx(&req).await)
    }

    async fn sign_session_recovery(
        &self,
        request: Request<proto::JsonSignRequest>,
    ) -> Result<Response<proto::JsonSignResponse>, Status> {
        let req: SignSessionRecoveryRequest =
            parse_request_json(&request.into_inner().payload_json)?;
        encode_sign_result(self.inner.sign_session_recovery(&req).await)
    }
}

/// `0600` Unix Domain Socket server for local process-isolated signing.
#[cfg(unix)]
#[derive(Debug)]
pub struct UdsSignerServer {
    listener: Option<std::os::unix::net::UnixListener>,
    path: PathBuf,
}

#[cfg(unix)]
impl UdsSignerServer {
    /// Binds a Unix domain socket at `path`, safely cleaning up stale sockets and setting `0600`.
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
                        format!("signer socket {} is already in use", path.display()),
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

    /// Serves the remote signer over UDS until `shutdown` resolves.
    pub async fn serve<F>(
        mut self,
        signer: Arc<InProcessPolicySigner>,
        shutdown: F,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let std_listener = self
            .listener
            .take()
            .expect("UdsSignerServer::serve called after listener was taken");
        let listener = tokio::net::UnixListener::from_std(std_listener)?;
        let incoming = UnixListenerStream::new(listener);
        tonic::transport::Server::builder()
            .add_service(SignerService::new(signer).into_server())
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await?;
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for UdsSignerServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Strict mutual-TLS server configuration for cross-host / container / enclave signing.
#[derive(Clone)]
pub struct MtlsServerConfig {
    pub listen_addr: SocketAddr,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_cert_pem: Vec<u8>,
}

impl std::fmt::Debug for MtlsServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsServerConfig")
            .field("listen_addr", &self.listen_addr)
            .field("server_cert_pem_len", &self.server_cert_pem.len())
            .field("server_key_pem", &"<redacted>")
            .field("client_ca_cert_pem_len", &self.client_ca_cert_pem.len())
            .finish()
    }
}

impl MtlsServerConfig {
    /// Loads PEM files from disk for strict mTLS serving.
    pub fn from_pem_files(
        listen_addr: SocketAddr,
        server_cert_path: impl AsRef<Path>,
        server_key_path: impl AsRef<Path>,
        client_ca_cert_path: impl AsRef<Path>,
    ) -> io::Result<Self> {
        Ok(Self {
            listen_addr,
            server_cert_pem: std::fs::read(server_cert_path)?,
            server_key_pem: std::fs::read(server_key_path)?,
            client_ca_cert_pem: std::fs::read(client_ca_cert_path)?,
        })
    }
}

/// Strict mTLS TCP signer server (requires verified client certificates).
pub struct MtlsSignerServer {
    listener: tokio::net::TcpListener,
    local_addr: SocketAddr,
    tls_config: ServerTlsConfig,
}

impl MtlsSignerServer {
    /// Binds a TCP listener and validates the mTLS identity + client CA configuration.
    pub async fn bind(
        config: MtlsServerConfig,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if config.server_cert_pem.is_empty()
            || config.server_key_pem.is_empty()
            || config.client_ca_cert_pem.is_empty()
        {
            return Err(
                "mTLS server requires non-empty server cert, server key, and client CA cert".into(),
            );
        }
        let tls_config = ServerTlsConfig::new()
            .identity(Identity::from_pem(
                config.server_cert_pem,
                config.server_key_pem,
            ))
            .client_ca_root(Certificate::from_pem(config.client_ca_cert_pem))
            .client_auth_optional(false);

        let listener = tokio::net::TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            tls_config,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Serves the mTLS remote signer until `shutdown` resolves.
    pub async fn serve<F>(
        self,
        signer: Arc<InProcessPolicySigner>,
        shutdown: F,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let incoming = TcpListenerStream::new(self.listener);
        tonic::transport::Server::builder()
            .tls_config(self.tls_config)?
            .add_service(SignerService::new(signer).into_server())
            .serve_with_incoming_shutdown(incoming, shutdown)
            .await?;
        Ok(())
    }
}
