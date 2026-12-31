pub mod mcp;

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bitcoin::Network;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode};
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use vtxorun_core::{
    bytes_to_hex, compute_bolt12_offer_pay_intent_digest,
    compute_lightning_address_pay_intent_digest, compute_lightning_pay_intent_digest,
    compute_recovery_intent_digest, compute_session_read_auth_digest, compute_spend_intent_digest,
    parse_and_verify_bolt11_ignoring_expiry, parse_and_verify_bolt12_offer_ignoring_expiry,
    parse_and_verify_lightning_address, parse_www_authenticate, ConsolidationReceipt, Destination,
    DustChangeWarning, L402Scheme, LightningPaymentStatus, PendingRoundSummary, RecoveryMode,
    RecoveryStatus, Session, SessionBalance, SessionId, WalletVtxoSummary,
};

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("http transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("vtxorun server error ({status}): {message}")]
    Server { status: u16, message: String },
    #[error("invalid client input: {0}")]
    InvalidInput(String),
    #[error("core validation error: {0}")]
    Core(#[from] vtxorun_core::VtxorunError),
    #[error("missing agent_recovery_sk for recovery operation")]
    MissingRecoveryKey,
    #[error("L402 payment remained pending (payment_hash={payment_hash_hex}); retry with same idempotency_key")]
    PaymentPending { payment_hash_hex: String },
    #[error("L402 challenge missing or malformed on 402 response: {0}")]
    InvalidL402Challenge(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletAddressInfo {
    pub policy_pubkey_hex: String,
    pub recovery_pubkey_hex: String,
    #[serde(default)]
    pub onchain_cpfp_address: Option<String>,
    #[serde(default)]
    pub onchain_cpfp_balance_sats: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFundingAddressInfo {
    pub session_id: String,
    pub address: String,
    pub wallet_dir: String,
    pub policy_pubkey_hex: String,
    pub recovery_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDetailsResponse {
    pub session: Session,
    pub balance: SessionBalance,
    pub vtxos: Vec<WalletVtxoSummary>,
    pub pending_rounds: Vec<PendingRoundSummary>,
    pub recovery_status: RecoveryStatus,
    pub sweep_txid: Option<String>,
    pub exit_maturing: bool,
    #[serde(default)]
    pub exits_needing_cpfp: usize,
    #[serde(default)]
    pub cpfp_warning: Option<String>,
    pub funding_address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyCoSignInfo {
    pub scheme: String,
    pub spend_intent_digest_hex: String,
    pub policy_digest_hex: String,
    pub agent_pubkey_hex: String,
    pub policy_pubkey_hex: String,
    pub policy_signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpendResponse {
    pub decision_id: String,
    pub session_id: String,
    pub idempotency_key: String,
    pub movement_id: String,
    pub arkoor_txid: String,
    pub requested_sats: u64,
    pub change_sats: u64,
    pub input_count: usize,
    pub policy_signature_hex: String,
    pub replayed: bool,
    #[serde(default)]
    pub spend_intent_digest_hex: String,
    #[serde(default)]
    pub policy_cosign: PolicyCoSignInfo,
    #[serde(default)]
    pub allow_dust_change: bool,
    #[serde(default)]
    pub change_below_exit_floor: bool,
    #[serde(default)]
    pub dust_change_warning: Option<DustChangeWarning>,
    #[serde(default)]
    pub exit_floor_sats: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightningPaymentResponse {
    pub decision_id: String,
    pub session_id: String,
    pub idempotency_key: String,
    pub status: LightningPaymentStatus,
    pub payment_hash_hex: String,
    pub payee_pubkey_hex: String,
    #[serde(default)]
    pub preimage_hex: Option<String>,
    pub invoice_amount_sats: u64,
    pub fee_sats: u64,
    pub total_spent_sats: u64,
    #[serde(default)]
    pub movement_id: Option<String>,
    #[serde(default)]
    pub l402_scheme: Option<L402Scheme>,
    #[serde(default)]
    pub macaroon: Option<String>,
    #[serde(default)]
    pub authorization_header: Option<String>,
    #[serde(default)]
    pub offer_id_hex: Option<String>,
    #[serde(default)]
    pub lightning_address: Option<String>,
    pub replayed: bool,
    #[serde(default)]
    pub payment_intent_digest_hex: String,
    #[serde(default)]
    pub policy_cosign: PolicyCoSignInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryResponse {
    pub decision_id: String,
    pub session_id: String,
    pub mode_used: RecoveryMode,
    pub sweep_txids: Vec<String>,
    pub sweep_txid: String,
    pub swept_amount_sats: u64,
    pub remaining_balance_sats: u64,
    pub recovery_signature_hex: String,
    #[serde(default)]
    pub replayed: bool,
    #[serde(default)]
    pub status: RecoveryStatus,
    #[serde(default)]
    pub exit_maturing: bool,
    #[serde(default)]
    pub exits_needing_cpfp: usize,
    #[serde(default)]
    pub cpfp_warning: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateSessionParams {
    pub cap_sats: u64,
    pub allowlisted_destinations: Vec<String>,
    pub expires_at: i64,
    pub csv_delay_blocks: u32,
    pub session_id: Option<String>,
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ErrorBody {
    error: String,
}

/// Cryptographically-signing HTTP client for `vtxorun-server`.
///
/// Automatically computes canonical domain-separated digests (`vtxorun:spend_intent:v2:`,
/// `vtxorun:lightning_pay_intent:v1:`, `vtxorun:bolt12_offer_pay_intent:v1:`,
/// `vtxorun:lightning_address_pay_intent:v1:`, and `vtxorun:session_recovery_sweep:v2:`)
/// and signs them with BIP340 Schnorr using the agent's local secret keys.
#[derive(Clone)]
pub struct VtxorunClient {
    base_url: String,
    network: Network,
    http: reqwest::Client,
    secp: Secp256k1<secp256k1::All>,
    agent_sk: SecretKey,
    agent_pk: PublicKey,
    agent_recovery_sk: Option<SecretKey>,
    agent_recovery_pk: Option<PublicKey>,
    operator_token: Option<String>,
}

impl VtxorunClient {
    pub fn new(
        base_url: impl Into<String>,
        network: Network,
        agent_sk: SecretKey,
        agent_recovery_sk: Option<SecretKey>,
    ) -> Self {
        let secp = Secp256k1::new();
        let agent_pk = PublicKey::from_secret_key(&secp, &agent_sk);
        let agent_recovery_pk =
            agent_recovery_sk.map(|sk| PublicKey::from_secret_key(&secp, &sk));
        let base_url = base_url.into().trim_end_matches('/').to_string();
        Self {
            base_url,
            network,
            http: reqwest::Client::new(),
            secp,
            agent_sk,
            agent_pk,
            agent_recovery_sk,
            agent_recovery_pk,
            operator_token: None,
        }
    }

    /// Configures an operator bearer token for admin endpoints
    /// (`wallet_address`, `create_session`, `session_funding_address`, `pause`, `resume`, `close`).
    ///
    /// Note: `get_session` and `sync_session` automatically sign agent read-auth headers using
    /// `agent_sk`, so agent-only callers (`vtxorun-mcp`) do NOT need an operator token.
    pub fn with_operator_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() {
            self.operator_token = Some(trimmed);
        }
        self
    }

    pub fn from_hex_keys(
        base_url: impl Into<String>,
        network: Network,
        agent_sk_hex: &str,
        agent_recovery_sk_hex: Option<&str>,
    ) -> Result<Self, ClientError> {
        let agent_sk = SecretKey::from_str(agent_sk_hex.trim())
            .map_err(|e| ClientError::InvalidInput(format!("invalid agent_sk_hex: {e}")))?;
        let agent_recovery_sk = match agent_recovery_sk_hex.map(str::trim).filter(|s| !s.is_empty())
        {
            Some(hex) => Some(SecretKey::from_str(hex).map_err(|e| {
                ClientError::InvalidInput(format!("invalid agent_recovery_sk_hex: {e}"))
            })?),
            None => None,
        };
        Ok(Self::new(base_url, network, agent_sk, agent_recovery_sk))
    }

    pub fn agent_pubkey(&self) -> PublicKey {
        self.agent_pk
    }

    pub fn agent_recovery_pubkey(&self) -> Option<PublicKey> {
        self.agent_recovery_pk
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn sign_digest(&self, sk: &SecretKey, digest: [u8; 32]) -> String {
        let keypair = Keypair::from_secret_key(&self.secp, sk);
        let sig = self
            .secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &keypair);
        bytes_to_hex(sig.as_ref())
    }

    fn attach_operator_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.operator_token {
            Some(tok) => req.header(AUTHORIZATION, format!("Bearer {tok}")),
            None => req,
        }
    }

    fn attach_agent_read_auth(
        &self,
        session_id: &str,
        req: reqwest::RequestBuilder,
    ) -> reqwest::RequestBuilder {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let digest = compute_session_read_auth_digest(&SessionId(session_id.to_string()), ts);
        let sig_hex = self.sign_digest(&self.agent_sk, digest);
        req.header("x-vtxorun-agent-timestamp", ts.to_string())
            .header("x-vtxorun-agent-signature", sig_hex)
    }

    async fn parse_response<T: for<'de> Deserialize<'de>>(
        resp: reqwest::Response,
    ) -> Result<T, ClientError> {
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            let message = serde_json::from_str::<ErrorBody>(&text)
                .map(|b| b.error)
                .unwrap_or(text);
            return Err(ClientError::Server {
                status: status.as_u16(),
                message,
            });
        }
        Ok(serde_json::from_str(&text)?)
    }

    pub async fn wallet_address(&self) -> Result<WalletAddressInfo, ClientError> {
        let req = self
            .http
            .get(format!("{}/v1/wallet/address", self.base_url));
        let resp = self.attach_operator_auth(req).send().await?;
        Self::parse_response(resp).await
    }

    pub async fn create_session(&self, params: CreateSessionParams) -> Result<Session, ClientError> {
        let agent_recovery_pk = self
            .agent_recovery_pk
            .ok_or(ClientError::MissingRecoveryKey)?;
        let wallet = self.wallet_address().await?;
        let body = serde_json::json!({
            "agent_pubkey_hex": self.agent_pk.to_string(),
            "agent_recovery_pubkey_hex": agent_recovery_pk.to_string(),
            "policy_pubkey_hex": wallet.policy_pubkey_hex,
            "recovery_pubkey_hex": wallet.recovery_pubkey_hex,
            "server_recovery_pubkey_hex": wallet.recovery_pubkey_hex,
            "csv_delay_blocks": params.csv_delay_blocks,
            "recovery_csv_blocks": params.csv_delay_blocks,
            "cap_sats": params.cap_sats,
            "allowlisted_destinations": params.allowlisted_destinations,
            "expires_at": params.expires_at,
            "session_id": params.session_id,
            "idempotency_key": params.idempotency_key,
        });
        let req = self
            .http
            .post(format!("{}/v1/sessions", self.base_url))
            .json(&body);
        let resp = self.attach_operator_auth(req).send().await?;
        Self::parse_response(resp).await
    }

    pub async fn get_session(&self, session_id: &str) -> Result<SessionDetailsResponse, ClientError> {
        let req = self
            .http
            .get(format!("{}/v1/sessions/{session_id}", self.base_url));
        let req = self.attach_operator_auth(req);
        let req = self.attach_agent_read_auth(session_id, req);
        let resp = req.send().await?;
        Self::parse_response(resp).await
    }

    pub async fn session_funding_address(
        &self,
        session_id: &str,
    ) -> Result<SessionFundingAddressInfo, ClientError> {
        let req = self.http.get(format!(
            "{}/v1/sessions/{session_id}/funding-address",
            self.base_url
        ));
        let resp = self.attach_operator_auth(req).send().await?;
        Self::parse_response(resp).await
    }

    pub async fn sync_session(
        &self,
        session_id: &str,
    ) -> Result<SessionDetailsResponse, ClientError> {
        let req = self
            .http
            .post(format!("{}/v1/sessions/{session_id}/sync", self.base_url));
        let req = self.attach_operator_auth(req);
        let req = self.attach_agent_read_auth(session_id, req);
        let resp = req.send().await?;
        Self::parse_response(resp).await
    }

    pub async fn pause_session(&self, session_id: &str) -> Result<Session, ClientError> {
        let req = self
            .http
            .post(format!("{}/v1/sessions/{session_id}/pause", self.base_url));
        let resp = self.attach_operator_auth(req).send().await?;
        Self::parse_response(resp).await
    }

    pub async fn resume_session(&self, session_id: &str) -> Result<Session, ClientError> {
        let req = self
            .http
            .post(format!("{}/v1/sessions/{session_id}/resume", self.base_url));
        let resp = self.attach_operator_auth(req).send().await?;
        Self::parse_response(resp).await
    }

    pub async fn consolidate_session(
        &self,
        session_id: &str,
        force: bool,
    ) -> Result<ConsolidationReceipt, ClientError> {
        let req = self
            .http
            .post(format!(
                "{}/v1/sessions/{session_id}/consolidate",
                self.base_url
            ))
            .json(&serde_json::json!({ "force": force }));
        let resp = self.attach_operator_auth(req).send().await?;
        Self::parse_response(resp).await
    }

    pub async fn close_session(
        &self,
        session_id: &str,
        reason: Option<&str>,
    ) -> Result<Session, ClientError> {
        let req = self
            .http
            .post(format!("{}/v1/sessions/{session_id}/close", self.base_url))
            .json(&serde_json::json!({ "reason": reason }));
        let resp = self.attach_operator_auth(req).send().await?;
        Self::parse_response(resp).await
    }

    pub async fn spend_arkoor(
        &self,
        session_id: &str,
        destination: &str,
        amount_sats: u64,
        allow_dust_change: bool,
        idempotency_key: &str,
    ) -> Result<SpendResponse, ClientError> {
        let sid = SessionId(session_id.to_string());
        let dest = Destination(destination.to_string());
        let digest = compute_spend_intent_digest(
            &sid,
            &dest,
            amount_sats,
            idempotency_key,
            allow_dust_change,
        );
        let sig_hex = self.sign_digest(&self.agent_sk, digest);
        let body = serde_json::json!({
            "idempotency_key": idempotency_key,
            "destination": destination,
            "amount_sats": amount_sats,
            "allow_dust_change": allow_dust_change,
            "agent_signature_hex": sig_hex,
        });
        let resp = self
            .http
            .post(format!("{}/v1/sessions/{session_id}/spend", self.base_url))
            .json(&body)
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    /// Pays an L402 / LSAT `WWW-Authenticate` challenge header via `vtxorun-server`.
    pub async fn pay_l402_challenge(
        &self,
        session_id: &str,
        www_authenticate: &str,
        max_fee_sats: u64,
        idempotency_key: &str,
        wait: bool,
    ) -> Result<LightningPaymentResponse, ClientError> {
        let challenge = parse_www_authenticate(www_authenticate)?;
        let parsed =
            parse_and_verify_bolt11_ignoring_expiry(&challenge.invoice, self.network, None)?;
        let sid = SessionId(session_id.to_string());
        let digest = compute_lightning_pay_intent_digest(
            &sid,
            &parsed.payment_hash_hex,
            parsed.amount_sats,
            max_fee_sats,
            Some(&challenge.macaroon),
            idempotency_key,
        );
        let sig_hex = self.sign_digest(&self.agent_sk, digest);
        let body = serde_json::json!({
            "idempotency_key": idempotency_key,
            "www_authenticate": www_authenticate,
            "max_fee_sats": max_fee_sats,
            "wait": wait,
            "agent_signature_hex": sig_hex,
        });
        let resp = self
            .http
            .post(format!(
                "{}/v1/sessions/{session_id}/pay-lightning",
                self.base_url
            ))
            .json(&body)
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    /// Pays a raw BOLT11 invoice (with optional L402 macaroon and user amount override).
    #[allow(clippy::too_many_arguments)]
    pub async fn pay_bolt11(
        &self,
        session_id: &str,
        invoice: &str,
        amount_sats: Option<u64>,
        macaroon: Option<&str>,
        max_fee_sats: u64,
        idempotency_key: &str,
        wait: bool,
    ) -> Result<LightningPaymentResponse, ClientError> {
        let parsed =
            parse_and_verify_bolt11_ignoring_expiry(invoice, self.network, amount_sats)?;
        let sid = SessionId(session_id.to_string());
        let digest = compute_lightning_pay_intent_digest(
            &sid,
            &parsed.payment_hash_hex,
            parsed.amount_sats,
            max_fee_sats,
            macaroon,
            idempotency_key,
        );
        let sig_hex = self.sign_digest(&self.agent_sk, digest);
        let body = serde_json::json!({
            "idempotency_key": idempotency_key,
            "invoice": invoice,
            "macaroon": macaroon,
            "amount_sats": amount_sats,
            "max_fee_sats": max_fee_sats,
            "wait": wait,
            "agent_signature_hex": sig_hex,
        });
        let resp = self
            .http
            .post(format!(
                "{}/v1/sessions/{session_id}/pay-lightning",
                self.base_url
            ))
            .json(&body)
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    /// Pays a BOLT12 Offer (`lno1...`).
    pub async fn pay_bolt12_offer(
        &self,
        session_id: &str,
        offer: &str,
        amount_sats: Option<u64>,
        max_fee_sats: u64,
        idempotency_key: &str,
        wait: bool,
    ) -> Result<LightningPaymentResponse, ClientError> {
        let parsed =
            parse_and_verify_bolt12_offer_ignoring_expiry(offer, self.network, amount_sats)?;
        let sid = SessionId(session_id.to_string());
        let digest = compute_bolt12_offer_pay_intent_digest(
            &sid,
            &parsed.offer_id_hex,
            parsed.amount_sats,
            max_fee_sats,
            idempotency_key,
        );
        let sig_hex = self.sign_digest(&self.agent_sk, digest);
        let body = serde_json::json!({
            "idempotency_key": idempotency_key,
            "offer": offer,
            "amount_sats": amount_sats,
            "max_fee_sats": max_fee_sats,
            "wait": wait,
            "agent_signature_hex": sig_hex,
        });
        let resp = self
            .http
            .post(format!(
                "{}/v1/sessions/{session_id}/pay-lightning",
                self.base_url
            ))
            .json(&body)
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    /// Pays a public Lightning Address (`user@domain`).
    #[allow(clippy::too_many_arguments)]
    pub async fn pay_lightning_address(
        &self,
        session_id: &str,
        lightning_address: &str,
        amount_sats: u64,
        comment: Option<&str>,
        max_fee_sats: u64,
        idempotency_key: &str,
        wait: bool,
    ) -> Result<LightningPaymentResponse, ClientError> {
        let parsed =
            parse_and_verify_lightning_address(lightning_address, Some(amount_sats), comment)?;
        let sid = SessionId(session_id.to_string());
        let digest = compute_lightning_address_pay_intent_digest(
            &sid,
            &parsed.normalized,
            parsed.amount_sats,
            max_fee_sats,
            parsed.comment.as_deref(),
            idempotency_key,
        );
        let sig_hex = self.sign_digest(&self.agent_sk, digest);
        let body = serde_json::json!({
            "idempotency_key": idempotency_key,
            "lightning_address": parsed.normalized,
            "amount_sats": amount_sats,
            "comment": parsed.comment,
            "max_fee_sats": max_fee_sats,
            "wait": wait,
            "agent_signature_hex": sig_hex,
        });
        let resp = self
            .http
            .post(format!(
                "{}/v1/sessions/{session_id}/pay-lightning",
                self.base_url
            ))
            .json(&body)
            .send()
            .await?;
        Self::parse_response(resp).await
    }

    pub async fn recover_session(
        &self,
        session_id: &str,
        mode: RecoveryMode,
        fee_rate_sat_vb: Option<u64>,
        idempotency_key: &str,
    ) -> Result<RecoveryResponse, ClientError> {
        let recovery_sk = self
            .agent_recovery_sk
            .ok_or(ClientError::MissingRecoveryKey)?;
        let details = self.get_session(session_id).await?;
        let sid = SessionId(session_id.to_string());
        let dest = Destination(details.session.treasury_address);
        let digest =
            compute_recovery_intent_digest(&sid, &dest, mode, fee_rate_sat_vb, idempotency_key);
        let sig_hex = self.sign_digest(&recovery_sk, digest);
        let body = serde_json::json!({
            "mode": mode,
            "fee_rate_sat_vb": fee_rate_sat_vb,
            "idempotency_key": idempotency_key,
            "agent_recovery_signature_hex": sig_hex,
        });
        let resp = self
            .http
            .post(format!("{}/v1/sessions/{session_id}/recover", self.base_url))
            .json(&body)
            .send()
            .await?;
        Self::parse_response(resp).await
    }
}

/// Response returned by [`L402HttpClient::fetch`].
#[derive(Debug, Clone)]
pub struct L402FetchResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    /// Populated when a fresh L402/LSAT payment was authorized via `vtxorun-server` to unlock this request.
    pub payment: Option<LightningPaymentResponse>,
    /// `true` if a cached L402/LSAT `Authorization` token was reused without paying again.
    pub used_cached_token: bool,
}

impl L402FetchResponse {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// High-level HTTP client for AI agents that transparently handles `402 Payment Required`
/// L402 / LSAT challenges via [`VtxorunClient`], caches paid `Authorization` tokens per URL,
/// and retries automatically without exposing `vtxorun-server` to outbound SSRF.
#[derive(Clone)]
pub struct L402HttpClient {
    vtxorun: VtxorunClient,
    http: reqwest::Client,
    token_cache: Arc<RwLock<HashMap<String, String>>>,
}

impl L402HttpClient {
    pub fn new(vtxorun: VtxorunClient) -> Self {
        Self {
            vtxorun,
            http: reqwest::Client::new(),
            token_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn vtxorun(&self) -> &VtxorunClient {
        &self.vtxorun
    }

    pub fn clear_token_cache(&self) {
        if let Ok(mut guard) = self.token_cache.write() {
            guard.clear();
        }
    }

    fn cache_key(session_id: &str, url: &str) -> String {
        format!("{session_id}:{url}")
    }

    fn deterministic_l402_idem_key(
        session_id: &str,
        www_authenticate: &str,
        prefix: Option<&str>,
    ) -> String {
        let digest: [u8; 32] = Sha256::digest(
            format!("vtxorun:l402_client_idem:{session_id}:{www_authenticate}").as_bytes(),
        )
        .into();
        let short = &bytes_to_hex(&digest)[..24];
        match prefix.filter(|p| !p.trim().is_empty()) {
            Some(p) => format!("{p}-{short}"),
            None => format!("l402-{short}"),
        }
    }

    /// Executes an HTTP request against `url`. If the upstream API responds with
    /// `402 Payment Required` and a valid `WWW-Authenticate: L402|LSAT ...` header:
    /// 1. Pays the challenge through `vtxorun-server` under `session_id` and `max_fee_sats`.
    /// 2. Caches the returned `Authorization: L402|LSAT <macaroon>:<preimage>` header.
    /// 3. Automatically retries the HTTP request with that `Authorization` header.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch(
        &self,
        session_id: &str,
        method: Method,
        url: &str,
        extra_headers: Option<HeaderMap>,
        body: Option<Vec<u8>>,
        max_fee_sats: u64,
        idempotency_key_prefix: Option<&str>,
    ) -> Result<L402FetchResponse, ClientError> {
        let cache_key = Self::cache_key(session_id, url);
        let cached_auth = self
            .token_cache
            .read()
            .ok()
            .and_then(|map| map.get(&cache_key).cloned());

        let send_once = |auth_header: Option<&str>| {
            let mut req = self.http.request(method.clone(), url);
            if let Some(hdrs) = &extra_headers {
                req = req.headers(hdrs.clone());
            }
            if let Some(auth) = auth_header {
                if let Ok(val) = HeaderValue::from_str(auth) {
                    req = req.header(AUTHORIZATION, val);
                }
            }
            if let Some(bytes) = &body {
                req = req.body(bytes.clone());
            }
            req.send()
        };

        // 1. Try with cached token if we have one; if it returns 402 (expired/revoked macaroon),
        //    fall through and pay the fresh challenge.
        let first_resp = send_once(cached_auth.as_deref()).await?;
        if first_resp.status() != StatusCode::PAYMENT_REQUIRED {
            let status = first_resp.status();
            let headers = first_resp.headers().clone();
            let resp_body = first_resp.bytes().await?.to_vec();
            return Ok(L402FetchResponse {
                status,
                headers,
                body: resp_body,
                payment: None,
                used_cached_token: cached_auth.is_some(),
            });
        }

        // 2. Extract WWW-Authenticate L402 / LSAT header from 402 response.
        let www_auth = first_resp
            .headers()
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|raw| parse_www_authenticate(raw).is_ok())
            .ok_or_else(|| {
                ClientError::InvalidL402Challenge(
                    "402 response did not include a valid L402/LSAT WWW-Authenticate header"
                        .to_string(),
                )
            })?
            .to_string();

        // 3. Authorize & pay via vtxorun-server using a deterministic idempotency key for this challenge.
        let idem_key =
            Self::deterministic_l402_idem_key(session_id, &www_auth, idempotency_key_prefix);
        let payment = self
            .vtxorun
            .pay_l402_challenge(session_id, &www_auth, max_fee_sats, &idem_key, true)
            .await?;

        if payment.status != LightningPaymentStatus::Paid {
            return Err(ClientError::PaymentPending {
                payment_hash_hex: payment.payment_hash_hex,
            });
        }

        let auth_header = payment.authorization_header.clone().ok_or_else(|| {
            ClientError::InvalidL402Challenge(
                "vtxorun paid invoice but did not return authorization_header".to_string(),
            )
        })?;

        if let Ok(mut map) = self.token_cache.write() {
            map.insert(cache_key, auth_header.clone());
        }

        // 4. Retry upstream HTTP call with the newly purchased L402 Authorization token!
        let retry_resp = send_once(Some(&auth_header)).await?;
        let status = retry_resp.status();
        let headers = retry_resp.headers().clone();
        let resp_body = retry_resp.bytes().await?.to_vec();

        Ok(L402FetchResponse {
            status,
            headers,
            body: resp_body,
            payment: Some(payment),
            used_cached_token: false,
        })
    }
}

/// Parses `Name: Value` header strings for CLI callers.
pub fn parse_header_pair(raw: &str) -> Result<(HeaderName, HeaderValue), ClientError> {
    let (name, value) = raw.split_once(':').ok_or_else(|| {
        ClientError::InvalidInput(format!("invalid header '{raw}': expected 'Name: Value'"))
    })?;
    let header_name = HeaderName::from_str(name.trim())
        .map_err(|e| ClientError::InvalidInput(format!("invalid header name '{name}': {e}")))?;
    let header_value = HeaderValue::from_str(value.trim())
        .map_err(|e| ClientError::InvalidInput(format!("invalid header value '{value}': {e}")))?;
    Ok((header_name, header_value))
}
