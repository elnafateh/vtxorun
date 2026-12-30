use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use secp256k1::PublicKey;
use serde::{de::DeserializeOwned, Serialize};
use thiserror::Error;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use vtxorun_core::{
    ArkoorSpendSignature, CosignRoundTreeRequest, ForfeitSignature, LightningPaymentSignature,
    PolicyError, PolicySigner, RoundTreeCosignature, SessionRecoverySignature,
    SignArkoorSpendRequest, SignForfeitTxRequest, SignLightningPaymentRequest,
    SignSessionRecoveryRequest,
};

use crate::proto;
use crate::proto::policy_signer_service_client::PolicySignerServiceClient;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Errors returned when configuring or connecting a [`RemotePolicySigner`].
#[derive(Debug, Error)]
pub enum SignerClientError {
    #[error("invalid signer endpoint '{0}': use unix:///path/to.sock or https://host:port (plaintext http:// is forbidden)")]
    InvalidEndpoint(String),

    #[error("mTLS configuration error: {0}")]
    TlsConfig(String),

    #[error("failed to connect to remote signer: {0}")]
    Transport(String),

    #[error("remote signer returned invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("I/O error reading TLS material: {0}")]
    Io(#[from] std::io::Error),
}

/// Mutual-TLS configuration for connecting to a remote `vtxorun-signer` over TCP.
#[derive(Clone)]
pub struct MtlsClientConfig {
    pub endpoint_url: String,
    pub ca_cert_pem: Vec<u8>,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub domain_name: Option<String>,
}

impl std::fmt::Debug for MtlsClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsClientConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("ca_cert_pem_len", &self.ca_cert_pem.len())
            .field("client_cert_pem_len", &self.client_cert_pem.len())
            .field("client_key_pem", &"<redacted>")
            .field("domain_name", &self.domain_name)
            .finish()
    }
}

impl MtlsClientConfig {
    pub fn from_pem_files(
        endpoint_url: impl Into<String>,
        ca_cert_path: impl AsRef<Path>,
        client_cert_path: impl AsRef<Path>,
        client_key_path: impl AsRef<Path>,
        domain_name: Option<String>,
    ) -> Result<Self, SignerClientError> {
        Ok(Self {
            endpoint_url: endpoint_url.into(),
            ca_cert_pem: std::fs::read(ca_cert_path)?,
            client_cert_pem: std::fs::read(client_cert_path)?,
            client_key_pem: std::fs::read(client_key_path)?,
            domain_name,
        })
    }
}

/// High-level endpoint configuration for [`RemotePolicySigner::connect`].
#[derive(Debug, Clone)]
pub enum SignerEndpointConfig {
    Uds(PathBuf),
    Mtls(MtlsClientConfig),
}

impl SignerEndpointConfig {
    /// Parses an endpoint URI (`unix:///path` or `https://host:port`) together with optional
    /// mTLS file paths. Plaintext `http://` is explicitly forbidden.
    pub fn from_endpoint_and_tls_files(
        endpoint: &str,
        ca_cert_path: Option<&Path>,
        client_cert_path: Option<&Path>,
        client_key_path: Option<&Path>,
        domain_name: Option<String>,
    ) -> Result<Self, SignerClientError> {
        let trimmed = endpoint.trim();
        if let Some(raw_path) = trimmed.strip_prefix("unix://") {
            if raw_path.is_empty() {
                return Err(SignerClientError::InvalidEndpoint(trimmed.to_string()));
            }
            return Ok(Self::Uds(PathBuf::from(raw_path)));
        }
        if trimmed.starts_with("https://") {
            let ca = ca_cert_path.ok_or_else(|| {
                SignerClientError::TlsConfig(
                    "VTXORUN_SIGNER_TLS_CA is required for https:// signer endpoints".to_string(),
                )
            })?;
            let cert = client_cert_path.ok_or_else(|| {
                SignerClientError::TlsConfig(
                    "VTXORUN_SIGNER_TLS_CERT is required for https:// signer endpoints".to_string(),
                )
            })?;
            let key = client_key_path.ok_or_else(|| {
                SignerClientError::TlsConfig(
                    "VTXORUN_SIGNER_TLS_KEY is required for https:// signer endpoints".to_string(),
                )
            })?;
            return Ok(Self::Mtls(MtlsClientConfig::from_pem_files(
                trimmed.to_string(),
                ca,
                cert,
                key,
                domain_name,
            )?));
        }
        Err(SignerClientError::InvalidEndpoint(trimmed.to_string()))
    }
}

/// [`PolicySigner`] client that delegates all policy verification and BIP340 Schnorr signing
/// to an isolated `vtxorun-signer` daemon over `0600` UDS or strict mTLS gRPC.
#[derive(Debug, Clone)]
pub struct RemotePolicySigner {
    client: PolicySignerServiceClient<Channel>,
    policy_pubkey: PublicKey,
    recovery_pubkey: PublicKey,
}

impl RemotePolicySigner {
    /// Connects using a parsed [`SignerEndpointConfig`].
    pub async fn connect(config: SignerEndpointConfig) -> Result<Self, SignerClientError> {
        match config {
            SignerEndpointConfig::Uds(path) => Self::connect_uds(path).await,
            SignerEndpointConfig::Mtls(mtls) => Self::connect_mtls(mtls).await,
        }
    }

    /// Connects to a local `vtxorun-signer` listening on a `0600` Unix Domain Socket.
    pub async fn connect_uds(socket_path: impl AsRef<Path>) -> Result<Self, SignerClientError> {
        let path_str = socket_path.as_ref().to_string_lossy();
        let uri = format!("unix://{path_str}");
        let endpoint = Endpoint::try_from(uri)
            .map_err(|err| SignerClientError::InvalidEndpoint(err.to_string()))?
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT);
        let channel = endpoint
            .connect()
            .await
            .map_err(|err| SignerClientError::Transport(err.to_string()))?;
        Self::from_channel(channel).await
    }

    /// Connects to a remote `vtxorun-signer` over strict mutual TLS (`https://`).
    pub async fn connect_mtls(config: MtlsClientConfig) -> Result<Self, SignerClientError> {
        if !config.endpoint_url.starts_with("https://") {
            return Err(SignerClientError::InvalidEndpoint(config.endpoint_url));
        }
        if config.ca_cert_pem.is_empty()
            || config.client_cert_pem.is_empty()
            || config.client_key_pem.is_empty()
        {
            return Err(SignerClientError::TlsConfig(
                "mTLS client requires non-empty CA cert, client cert, and client key".to_string(),
            ));
        }

        let mut tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(config.ca_cert_pem))
            .identity(Identity::from_pem(
                config.client_cert_pem,
                config.client_key_pem,
            ));
        if let Some(domain) = config.domain_name.filter(|d| !d.trim().is_empty()) {
            tls = tls.domain_name(domain);
        }

        let endpoint = Endpoint::try_from(config.endpoint_url)
            .map_err(|err| SignerClientError::InvalidEndpoint(err.to_string()))?
            .tls_config(tls)
            .map_err(|err| SignerClientError::TlsConfig(err.to_string()))?
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT);

        let channel = endpoint
            .connect()
            .await
            .map_err(|err| SignerClientError::Transport(err.to_string()))?;
        Self::from_channel(channel).await
    }

    async fn from_channel(channel: Channel) -> Result<Self, SignerClientError> {
        let mut client = PolicySignerServiceClient::new(channel);
        let resp = client
            .get_public_keys(proto::GetPublicKeysRequest {})
            .await
            .map_err(|err| SignerClientError::Transport(err.to_string()))?
            .into_inner();
        let policy_pubkey = PublicKey::from_str(&resp.policy_pubkey_hex).map_err(|err| {
            SignerClientError::InvalidPublicKey(format!("policy_pubkey_hex: {err}"))
        })?;
        let recovery_pubkey = PublicKey::from_str(&resp.recovery_pubkey_hex).map_err(|err| {
            SignerClientError::InvalidPublicKey(format!("recovery_pubkey_hex: {err}"))
        })?;
        Ok(Self {
            client,
            policy_pubkey,
            recovery_pubkey,
        })
    }

    fn decode_response<T: DeserializeOwned>(
        resp: proto::JsonSignResponse,
    ) -> Result<T, PolicyError> {
        if resp.ok {
            serde_json::from_str(&resp.payload_json).map_err(|err| {
                PolicyError::SigningFailed(format!("invalid signature payload from signer: {err}"))
            })
        } else {
            let policy_err: PolicyError =
                serde_json::from_str(&resp.policy_error_json).map_err(|err| {
                    PolicyError::SigningFailed(format!(
                        "invalid policy error payload from signer: {err}"
                    ))
                })?;
            Err(policy_err)
        }
    }

    fn encode_request<T: Serialize>(req: &T) -> Result<proto::JsonSignRequest, PolicyError> {
        let payload_json = serde_json::to_string(req).map_err(|err| {
            PolicyError::SigningFailed(format!("failed to serialize signing request: {err}"))
        })?;
        Ok(proto::JsonSignRequest { payload_json })
    }
}

#[async_trait]
impl PolicySigner for RemotePolicySigner {
    fn policy_pubkey(&self) -> Option<PublicKey> {
        Some(self.policy_pubkey)
    }

    fn recovery_pubkey(&self) -> Option<PublicKey> {
        Some(self.recovery_pubkey)
    }

    async fn sign_arkoor_spend(
        &self,
        req: &SignArkoorSpendRequest,
    ) -> Result<ArkoorSpendSignature, PolicyError> {
        let mut client = self.client.clone();
        let resp = client
            .sign_arkoor_spend(Self::encode_request(req)?)
            .await
            .map_err(|err| PolicyError::SigningFailed(format!("remote signer RPC failed: {err}")))?
            .into_inner();
        Self::decode_response(resp)
    }

    async fn sign_lightning_payment(
        &self,
        req: &SignLightningPaymentRequest,
    ) -> Result<LightningPaymentSignature, PolicyError> {
        let mut client = self.client.clone();
        let resp = client
            .sign_lightning_payment(Self::encode_request(req)?)
            .await
            .map_err(|err| PolicyError::SigningFailed(format!("remote signer RPC failed: {err}")))?
            .into_inner();
        Self::decode_response(resp)
    }

    async fn cosign_round_tree(
        &self,
        req: &CosignRoundTreeRequest,
    ) -> Result<RoundTreeCosignature, PolicyError> {
        let mut client = self.client.clone();
        let resp = client
            .cosign_round_tree(Self::encode_request(req)?)
            .await
            .map_err(|err| PolicyError::SigningFailed(format!("remote signer RPC failed: {err}")))?
            .into_inner();
        Self::decode_response(resp)
    }

    async fn sign_forfeit_tx(
        &self,
        req: &SignForfeitTxRequest,
    ) -> Result<ForfeitSignature, PolicyError> {
        let mut client = self.client.clone();
        let resp = client
            .sign_forfeit_tx(Self::encode_request(req)?)
            .await
            .map_err(|err| PolicyError::SigningFailed(format!("remote signer RPC failed: {err}")))?
            .into_inner();
        Self::decode_response(resp)
    }

    async fn sign_session_recovery(
        &self,
        req: &SignSessionRecoveryRequest,
    ) -> Result<SessionRecoverySignature, PolicyError> {
        let mut client = self.client.clone();
        let resp = client
            .sign_session_recovery(Self::encode_request(req)?)
            .await
            .map_err(|err| PolicyError::SigningFailed(format!("remote signer RPC failed: {err}")))?
            .into_inner();
        Self::decode_response(resp)
    }
}
