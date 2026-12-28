use std::str::FromStr;

use async_trait::async_trait;
use secp256k1::schnorr::Signature as SchnorrSignature;
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::error::PolicyError;
use crate::signer::{
    compute_session_recovery_sweep_digest, ArkoorSpendSignature, CosignRoundTreeRequest,
    ForfeitSignature, LightningPayTarget, LightningPaymentSignature, PolicySigner,
    RoundTreeCosignature, SessionRecoverySignature, SignArkoorSpendRequest, SignForfeitTxRequest,
    SignLightningPaymentRequest, SignSessionRecoveryRequest,
};
use crate::types::{bytes_to_hex, SessionStatus};

/// In-process implementation of [`PolicySigner`].
///
/// Enforces all spend, round-tree, forfeit, and session-level recovery rules inside the
/// signing boundary using `secp256k1` Schnorr signatures.
pub struct InProcessPolicySigner {
    secp: Secp256k1<secp256k1::All>,
    policy_keypair: Keypair,
    policy_pubkey: PublicKey,
    recovery_keypair: Keypair,
    recovery_pubkey: PublicKey,
}

impl InProcessPolicySigner {
    pub fn new(policy_secret: SecretKey, recovery_secret: SecretKey) -> Self {
        let secp = Secp256k1::new();
        let policy_keypair = Keypair::from_secret_key(&secp, &policy_secret);
        let policy_pubkey = PublicKey::from_keypair(&policy_keypair);
        let recovery_keypair = Keypair::from_secret_key(&secp, &recovery_secret);
        let recovery_pubkey = PublicKey::from_keypair(&recovery_keypair);

        Self {
            secp,
            policy_keypair,
            policy_pubkey,
            recovery_keypair,
            recovery_pubkey,
        }
    }

    pub fn policy_pubkey(&self) -> PublicKey {
        self.policy_pubkey
    }

    pub fn recovery_pubkey(&self) -> PublicKey {
        self.recovery_pubkey
    }

    fn sign_digest(&self, keypair: &Keypair, digest: &[u8; 32]) -> Result<String, PolicyError> {
        let msg = Message::from_digest(*digest);
        let sig = self.secp.sign_schnorr_no_aux_rand(&msg, keypair);
        Ok(bytes_to_hex(sig.as_ref()))
    }
}

pub(crate) fn compute_round_tree_digest(round_id: &str, tree_root_digest_hex: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:round_tree:v1");
    hasher.update(round_id.as_bytes());
    hasher.update(b":");
    hasher.update(tree_root_digest_hex.as_bytes());
    hasher.finalize().into()
}

fn compute_arkoor_digest(req: &SignArkoorSpendRequest) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:arkoor:v2:");
    hash_bytes(&mut hasher, req.session.session_id.0.as_bytes());
    hash_bytes(&mut hasher, req.idempotency_key.as_bytes());
    hash_bytes(&mut hasher, req.destination.0.as_bytes());
    hasher.update(req.requested_sats.to_be_bytes());
    hasher.update([u8::from(req.allow_dust_change)]);
    hasher.finalize().into()
}

fn compute_lightning_pay_policy_digest(req: &SignLightningPaymentRequest) -> [u8; 32] {
    fn hash_bytes(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:lightning_pay:v1:");
    hash_bytes(&mut hasher, req.session.session_id.0.as_bytes());
    hash_bytes(&mut hasher, req.idempotency_key.as_bytes());
    match &req.target {
        LightningPayTarget::Bolt11 {
            payment_hash_hex,
            payee_pubkey_hex,
        } => {
            hasher.update([0u8]);
            hash_bytes(&mut hasher, payment_hash_hex.to_ascii_lowercase().as_bytes());
            hash_bytes(&mut hasher, payee_pubkey_hex.to_ascii_lowercase().as_bytes());
        }
        LightningPayTarget::Bolt12Offer {
            offer_id_hex,
            issuer_pubkey_hex,
        } => {
            hasher.update([1u8]);
            hash_bytes(&mut hasher, offer_id_hex.to_ascii_lowercase().as_bytes());
            match issuer_pubkey_hex {
                Some(pk) => {
                    hasher.update([1u8]);
                    hash_bytes(&mut hasher, pk.to_ascii_lowercase().as_bytes());
                }
                None => hasher.update([0u8]),
            }
        }
        LightningPayTarget::LightningAddress {
            address,
            domain,
            comment,
        } => {
            hasher.update([2u8]);
            hash_bytes(&mut hasher, address.to_ascii_lowercase().as_bytes());
            hash_bytes(&mut hasher, domain.to_ascii_lowercase().as_bytes());
            match comment {
                Some(c) => {
                    hasher.update([1u8]);
                    hash_bytes(&mut hasher, c.as_bytes());
                }
                None => hasher.update([0u8]),
            }
        }
    }
    hasher.update(req.invoice_amount_sats.to_be_bytes());
    hasher.update(req.max_fee_sats.to_be_bytes());
    match &req.macaroon {
        Some(m) => {
            hasher.update([1u8]);
            hash_bytes(&mut hasher, m.as_bytes());
        }
        None => hasher.update([0u8]),
    }
    hasher.finalize().into()
}

fn compute_forfeit_digest(req: &SignForfeitTxRequest) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vtxorun:forfeit:v1");
    hasher.update(req.session.session_id.0.as_bytes());
    hasher.update(req.forfeited_vtxo.outpoint.to_string().as_bytes());
    hasher.update(req.forfeit_tx.connector_outpoint.to_string().as_bytes());
    hasher.update(req.forfeit_tx.forfeit_amount_sats.to_be_bytes());
    hasher.update(req.forfeit_tx.asp_destination.0.as_bytes());
    hasher.finalize().into()
}

#[async_trait]
impl PolicySigner for InProcessPolicySigner {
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
        if req.session.status != SessionStatus::Active {
            return Err(PolicyError::SessionNotActive(
                req.session.session_id.0.clone(),
                req.session.status.as_str().to_string(),
            ));
        }

        if req.session.is_expired_at(req.current_time) {
            return Err(PolicyError::SessionExpired(
                req.session.session_id.0.clone(),
                req.session.expires_at,
                req.current_time,
            ));
        }

        if req.requested_sats == 0 {
            return Err(PolicyError::InvalidInput(
                "requested_sats must be greater than zero".to_string(),
            ));
        }

        if !req.session.is_destination_allowlisted(&req.destination) {
            return Err(PolicyError::DestinationNotAllowlisted(
                req.destination.0.clone(),
            ));
        }

        if req.session.policy_lock.policy_pubkey != self.policy_pubkey {
            return Err(PolicyError::SigningFailed(
                "signer policy_pubkey does not match session policy_lock".to_string(),
            ));
        }

        let new_spent = req
            .session
            .spent_sats
            .checked_add(req.requested_sats)
            .ok_or(PolicyError::CapExceeded {
                spent_sats: req.session.spent_sats,
                requested_sats: req.requested_sats,
                cap_sats: req.session.cap_sats,
            })?;
        if new_spent > req.session.cap_sats {
            return Err(PolicyError::CapExceeded {
                spent_sats: req.session.spent_sats,
                requested_sats: req.requested_sats,
                cap_sats: req.session.cap_sats,
            });
        }

        if req.available_spendable_sats < req.requested_sats {
            return Err(PolicyError::InsufficientBalance {
                available_sats: req.available_spendable_sats,
                required_sats: req.requested_sats,
            });
        }

        let remaining_spendable_sats = req.available_spendable_sats - req.requested_sats;

        // Enforce dynamic L1 exit-floor minimum on the payment output and, unless opted in,
        // on any non-zero residual spendable balance left in the session wallet.
        let exit_floor_sats = req
            .exit_floor_policy
            .minimum_exit_floor_sats(req.l1_fee_rate_sat_vb);
        if req.requested_sats < exit_floor_sats {
            return Err(PolicyError::BelowExitFloor {
                amount_sats: req.requested_sats,
                exit_floor_sats,
            });
        }
        if remaining_spendable_sats > 0
            && remaining_spendable_sats < exit_floor_sats
            && !req.allow_dust_change
        {
            return Err(PolicyError::BelowExitFloor {
                amount_sats: remaining_spendable_sats,
                exit_floor_sats,
            });
        }

        let digest = compute_arkoor_digest(req);
        let policy_signature_hex = self.sign_digest(&self.policy_keypair, &digest)?;

        Ok(ArkoorSpendSignature {
            tx_digest_hex: bytes_to_hex(&digest),
            policy_signature_hex,
            remaining_spendable_sats,
            exit_floor_sats,
        })
    }

    async fn sign_lightning_payment(
        &self,
        req: &SignLightningPaymentRequest,
    ) -> Result<LightningPaymentSignature, PolicyError> {
        if req.session.status != SessionStatus::Active {
            return Err(PolicyError::SessionNotActive(
                req.session.session_id.0.clone(),
                req.session.status.as_str().to_string(),
            ));
        }

        if req.session.is_expired_at(req.current_time) {
            return Err(PolicyError::SessionExpired(
                req.session.session_id.0.clone(),
                req.session.expires_at,
                req.current_time,
            ));
        }

        if req.invoice_amount_sats == 0 {
            return Err(PolicyError::InvalidInput(
                "invoice_amount_sats must be greater than zero".to_string(),
            ));
        }

        match &req.target {
            LightningPayTarget::Bolt11 {
                payee_pubkey_hex, ..
            } => {
                if !req.session.is_lightning_payee_allowlisted(payee_pubkey_hex) {
                    return Err(PolicyError::LightningPayeeNotAllowlisted(
                        payee_pubkey_hex.clone(),
                    ));
                }
            }
            LightningPayTarget::Bolt12Offer {
                offer_id_hex,
                issuer_pubkey_hex,
            } => {
                if !req
                    .session
                    .is_bolt12_offer_allowlisted(offer_id_hex, issuer_pubkey_hex.as_deref())
                {
                    return Err(PolicyError::LightningPayeeNotAllowlisted(format!(
                        "offer:{offer_id_hex}"
                    )));
                }
            }
            LightningPayTarget::LightningAddress {
                address, domain, ..
            } => {
                if !req
                    .session
                    .is_lightning_address_allowlisted(address, domain)
                {
                    return Err(PolicyError::LightningPayeeNotAllowlisted(format!(
                        "addr:{address}"
                    )));
                }
            }
        }

        if req.session.policy_lock.policy_pubkey != self.policy_pubkey {
            return Err(PolicyError::SigningFailed(
                "signer policy_pubkey does not match session policy_lock".to_string(),
            ));
        }

        if req.estimated_fee_sats > req.max_fee_sats {
            return Err(PolicyError::FeeExceedsLimit {
                fee_sats: req.estimated_fee_sats,
                max_fee_sats: req.max_fee_sats,
            });
        }

        let reserved_budget_sats = req
            .invoice_amount_sats
            .checked_add(req.max_fee_sats)
            .ok_or_else(|| PolicyError::InvalidInput("lightning amount + max_fee overflow".into()))?;

        let new_spent = req
            .session
            .spent_sats
            .checked_add(reserved_budget_sats)
            .ok_or(PolicyError::CapExceeded {
                spent_sats: req.session.spent_sats,
                requested_sats: reserved_budget_sats,
                cap_sats: req.session.cap_sats,
            })?;
        if new_spent > req.session.cap_sats {
            return Err(PolicyError::CapExceeded {
                spent_sats: req.session.spent_sats,
                requested_sats: reserved_budget_sats,
                cap_sats: req.session.cap_sats,
            });
        }

        let required_wallet_sats = req
            .invoice_amount_sats
            .checked_add(req.estimated_fee_sats)
            .ok_or_else(|| PolicyError::InvalidInput("lightning amount + fee overflow".into()))?;
        if req.available_spendable_sats < required_wallet_sats {
            return Err(PolicyError::InsufficientBalance {
                available_sats: req.available_spendable_sats,
                required_sats: required_wallet_sats,
            });
        }

        // Note: Lightning outputs do NOT create L1/Ark dust vTXOs, so tiny L402 micropayments
        // (e.g. 10 sats) are intentionally exempt from ExitFloorPolicy.
        let digest = compute_lightning_pay_policy_digest(req);
        let policy_signature_hex = self.sign_digest(&self.policy_keypair, &digest)?;

        Ok(LightningPaymentSignature {
            policy_digest_hex: bytes_to_hex(&digest),
            policy_signature_hex,
            reserved_budget_sats,
        })
    }

    async fn cosign_round_tree(
        &self,
        req: &CosignRoundTreeRequest,
    ) -> Result<RoundTreeCosignature, PolicyError> {
        if !matches!(
            req.session.status,
            SessionStatus::Active | SessionStatus::Closing
        ) {
            return Err(PolicyError::SessionNotActive(
                req.session.session_id.0.clone(),
                req.session.status.as_str().to_string(),
            ));
        }

        if req.session.is_expired_at(req.current_time) {
            return Err(PolicyError::SessionExpired(
                req.session.session_id.0.clone(),
                req.session.expires_at,
                req.current_time,
            ));
        }

        if req.session.policy_lock.policy_pubkey != self.policy_pubkey {
            return Err(PolicyError::SigningFailed(
                "signer policy_pubkey does not match session policy_lock".to_string(),
            ));
        }

        if req.input_vtxos.is_empty() || req.tree_leaves.is_empty() {
            return Err(PolicyError::InvalidRoundTreeInvariant(
                "round tree cosign requires at least one input vTXO and one leaf".to_string(),
            ));
        }

        if req.round_fee_sats > req.max_allowed_round_fee_sats {
            return Err(PolicyError::InvalidRoundTreeInvariant(format!(
                "round fee {} exceeds max allowed {}",
                req.round_fee_sats, req.max_allowed_round_fee_sats
            )));
        }

        let expected_lock_hex = req.session.policy_lock.canonical_lock_hex();
        let mut total_inputs: u64 = 0;
        for vtxo in &req.input_vtxos {
            if vtxo.session_id != req.session.session_id
                || vtxo.policy_lock_hex != expected_lock_hex
            {
                return Err(PolicyError::InvalidRoundTreeInvariant(format!(
                    "input vTXO {} does not match session policy lock",
                    vtxo.vtxo_id
                )));
            }
            total_inputs = total_inputs.checked_add(vtxo.amount_sats).ok_or_else(|| {
                PolicyError::InvalidRoundTreeInvariant("input sum overflow".into())
            })?;
        }

        let mut total_leaves: u64 = 0;
        for leaf in &req.tree_leaves {
            if leaf.amount_sats == 0 || leaf.expiry_height == 0 {
                return Err(PolicyError::InvalidRoundTreeInvariant(
                    "round tree leaf must have non-zero amount and expiry height".to_string(),
                ));
            }
            if leaf.policy_lock_hex != expected_lock_hex {
                return Err(PolicyError::InvalidRoundTreeInvariant(format!(
                    "leaf {} redirects funds away from session policy lock",
                    leaf.leaf_index
                )));
            }
            total_leaves = total_leaves.checked_add(leaf.amount_sats).ok_or_else(|| {
                PolicyError::InvalidRoundTreeInvariant("leaf sum overflow".into())
            })?;
        }

        let expected_leaves_sum = total_inputs.checked_sub(req.round_fee_sats).ok_or_else(|| {
            PolicyError::InvalidRoundTreeInvariant("round fee exceeds total inputs".into())
        })?;
        if total_leaves != expected_leaves_sum {
            return Err(PolicyError::InvalidRoundTreeInvariant(format!(
                "leaf sum ({total_leaves}) != inputs - fee ({expected_leaves_sum})"
            )));
        }

        let digest = compute_round_tree_digest(&req.round_id.0, &req.tree_root_digest_hex);
        let policy_partial_sig_hex = self.sign_digest(&self.policy_keypair, &digest)?;

        Ok(RoundTreeCosignature {
            round_id: req.round_id.clone(),
            tree_root_digest_hex: req.tree_root_digest_hex.clone(),
            policy_partial_sig_hex,
        })
    }

    async fn sign_forfeit_tx(
        &self,
        req: &SignForfeitTxRequest,
    ) -> Result<ForfeitSignature, PolicyError> {
        if req.session.policy_lock.policy_pubkey != self.policy_pubkey {
            return Err(PolicyError::SigningFailed(
                "signer policy_pubkey does not match session policy_lock".to_string(),
            ));
        }

        let expected_lock_hex = req.session.policy_lock.canonical_lock_hex();
        if req.forfeited_vtxo.session_id != req.session.session_id
            || req.forfeited_vtxo.policy_lock_hex != expected_lock_hex
        {
            return Err(PolicyError::InvalidInputVtxo(
                req.forfeited_vtxo.vtxo_id.0.clone(),
                req.forfeited_vtxo.status.as_str().to_string(),
            ));
        }

        let proof = req.replacement_proof.as_ref().ok_or_else(|| {
            PolicyError::MissingOrInvalidReplacementProof(
                "missing replacement round/connector proof".to_string(),
            )
        })?;

        if proof.connector_outpoint != req.forfeit_tx.connector_outpoint {
            return Err(PolicyError::MissingOrInvalidReplacementProof(
                "forfeit tx connector_outpoint does not match replacement proof".to_string(),
            ));
        }

        if proof.connector_amount_sats == 0 {
            return Err(PolicyError::MissingOrInvalidReplacementProof(
                "replacement connector output amount must be positive".to_string(),
            ));
        }

        if proof.replacement_leaf.policy_lock_hex != expected_lock_hex {
            return Err(PolicyError::MissingOrInvalidReplacementProof(
                "replacement leaf is not locked under session policy".to_string(),
            ));
        }

        let min_replacement = req
            .forfeited_vtxo
            .amount_sats
            .saturating_sub(req.max_allowed_round_fee_sats);
        if proof.replacement_leaf.amount_sats < min_replacement
            || proof.replacement_leaf.amount_sats > req.forfeited_vtxo.amount_sats
        {
            return Err(PolicyError::MissingOrInvalidReplacementProof(
                "replacement leaf value violates fee conservation bound".to_string(),
            ));
        }

        if req.forfeit_tx.forfeit_amount_sats > req.forfeited_vtxo.amount_sats {
            return Err(PolicyError::MissingOrInvalidReplacementProof(
                "forfeit amount exceeds forfeited vTXO amount".to_string(),
            ));
        }

        let cosign_sig = SchnorrSignature::from_str(&proof.verified_cosign_sig_hex).map_err(|e| {
            PolicyError::MissingOrInvalidReplacementProof(format!("invalid cosign signature: {e}"))
        })?;
        let tree_digest =
            compute_round_tree_digest(&proof.round_id.0, &proof.tree_root_digest_hex);
        let msg = Message::from_digest(tree_digest);
        let (xonly, _) = self.policy_pubkey.x_only_public_key();
        self.secp
            .verify_schnorr(&cosign_sig, &msg, &xonly)
            .map_err(|_| {
                PolicyError::MissingOrInvalidReplacementProof(
                    "replacement round cosignature verification failed".to_string(),
                )
            })?;

        let digest = compute_forfeit_digest(req);
        let policy_signature_hex = self.sign_digest(&self.policy_keypair, &digest)?;

        Ok(ForfeitSignature {
            forfeit_digest_hex: bytes_to_hex(&digest),
            policy_signature_hex,
        })
    }

    async fn sign_session_recovery(
        &self,
        req: &SignSessionRecoveryRequest,
    ) -> Result<SessionRecoverySignature, PolicyError> {
        let is_recoverable_status = matches!(
            req.session.status,
            SessionStatus::ExpiredRecovery | SessionStatus::Closing | SessionStatus::Closed
        );
        if !req.session.is_expired_at(req.current_time) && !is_recoverable_status {
            return Err(PolicyError::SessionNotRecoverable(
                req.session.session_id.0.clone(),
                req.session.status.as_str().to_string(),
            ));
        }

        if req.session.policy_lock.recovery_pubkey != self.recovery_pubkey {
            return Err(PolicyError::SigningFailed(
                "signer recovery_pubkey does not match session policy_lock".to_string(),
            ));
        }

        if req.sweep_destination.0 != req.session.treasury_address {
            return Err(PolicyError::InvalidSweepDestination {
                expected: req.session.treasury_address.clone(),
                actual: req.sweep_destination.0.clone(),
            });
        }

        if req.total_balance_sats == 0 {
            return Err(PolicyError::InsufficientBalance {
                available_sats: 0,
                required_sats: 1,
            });
        }

        let digest = compute_session_recovery_sweep_digest(
            &req.session.session_id,
            &req.sweep_destination,
            req.mode,
            req.fee_rate_sat_vb,
            &req.idempotency_key,
        );
        let recovery_signature_hex = self.sign_digest(&self.recovery_keypair, &digest)?;

        Ok(SessionRecoverySignature {
            sweep_digest_hex: bytes_to_hex(&digest),
            recovery_signature_hex,
        })
    }
}

/// Helper to derive an [`XOnlyPublicKey`] when callers inspect Schnorr signatures.
pub fn xonly_pubkey(pk: &PublicKey) -> XOnlyPublicKey {
    pk.x_only_public_key().0
}
