use std::str::FromStr;

use async_trait::async_trait;
use secp256k1::schnorr::Signature as SchnorrSignature;
use secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use sha2::{Digest, Sha256};

use crate::error::PolicyError;
use crate::signer::{
    compute_recovery_sweep_digest, ArkOutputLock, ArkoorSpendSignature, CosignRoundTreeRequest,
    ForfeitSignature, PolicySigner, RecoverySweepSignature, RoundTreeCosignature,
    SignArkoorSpendRequest, SignForfeitTxRequest, SignRecoverySweepRequest,
};
use crate::types::{bytes_to_hex, SessionStatus, VtxoStatus};

/// Milestone 1 in-process implementation of [`PolicySigner`].
///
/// Enforces all spend, round-tree, forfeit, and CSV recovery rules inside the signing
/// boundary using `secp256k1` Schnorr signatures. Designed to be replaced by a remote
/// enclave/gRPC signer in Milestone 2 with zero changes to [`PolicySigner`] callers.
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
    hasher.update(b"arkgate:round_tree:v1");
    hasher.update(round_id.as_bytes());
    hasher.update(b":");
    hasher.update(tree_root_digest_hex.as_bytes());
    hasher.finalize().into()
}

fn compute_arkoor_digest(req: &SignArkoorSpendRequest) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"arkgate:arkoor:v1");
    hasher.update(req.session.session_id.0.as_bytes());
    hasher.update(req.vtxo.outpoint.to_string().as_bytes());
    hasher.update(req.idempotency_key.as_bytes());
    hasher.update(req.requested_sats.to_be_bytes());
    hasher.update(req.fee_sats.to_be_bytes());
    for out in &req.outputs {
        hasher.update(out.amount_sats.to_be_bytes());
        match &out.lock {
            ArkOutputLock::SessionPolicy { policy_lock_hex } => {
                hasher.update(b"policy:");
                hasher.update(policy_lock_hex.as_bytes());
            }
            ArkOutputLock::ExternalDestination { destination } => {
                hasher.update(b"ext:");
                hasher.update(destination.0.as_bytes());
            }
        }
    }
    hasher.finalize().into()
}

fn compute_forfeit_digest(req: &SignForfeitTxRequest) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"arkgate:forfeit:v1");
    hasher.update(req.session.session_id.0.as_bytes());
    hasher.update(req.forfeited_vtxo.outpoint.to_string().as_bytes());
    hasher.update(req.forfeit_tx.connector_outpoint.to_string().as_bytes());
    hasher.update(req.forfeit_tx.forfeit_amount_sats.to_be_bytes());
    hasher.update(req.forfeit_tx.asp_destination.0.as_bytes());
    hasher.finalize().into()
}

fn compute_sweep_digest(req: &SignRecoverySweepRequest, sweep_amount_sats: u64) -> [u8; 32] {
    compute_recovery_sweep_digest(
        &req.session.session_id,
        &req.vtxo.outpoint,
        &req.sweep_destination,
        sweep_amount_sats,
        req.sweep_fee_sats,
    )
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

        let expected_lock_hex = req.session.policy_lock.canonical_lock_hex();
        if req.vtxo.session_id != req.session.session_id
            || req.vtxo.policy_lock_hex != expected_lock_hex
            || !matches!(req.vtxo.status, VtxoStatus::Available | VtxoStatus::Reserved)
        {
            return Err(PolicyError::InvalidInputVtxo(
                req.vtxo.vtxo_id.0.clone(),
                req.vtxo.status.as_str().to_string(),
            ));
        }

        let required_sats = req
            .requested_sats
            .checked_add(req.fee_sats)
            .ok_or_else(|| PolicyError::InvalidInput("sats overflow".to_string()))?;

        if req.vtxo.amount_sats < required_sats {
            return Err(PolicyError::InsufficientVtxoValue {
                vtxo_sats: req.vtxo.amount_sats,
                required_sats,
            });
        }

        let expected_change_sats = req.vtxo.amount_sats - required_sats;

        // Validate exact output structure:
        // 1) Exactly one payment output to the requested destination for requested_sats.
        // 2) If change > 0, exactly one change output locked to the session's 2-of-2 + CSV policy.
        // 3) No unexpected outputs or value leakage.
        let mut payment_outputs = 0usize;
        let mut change_outputs = 0usize;
        let mut total_output_sats: u64 = 0;

        for out in &req.outputs {
            total_output_sats = total_output_sats
                .checked_add(out.amount_sats)
                .ok_or_else(|| PolicyError::InvalidOutputLayout("output sum overflow".into()))?;

            match &out.lock {
                ArkOutputLock::ExternalDestination { destination } => {
                    if destination == &req.destination
                        && out.amount_sats == req.requested_sats
                        && payment_outputs == 0
                    {
                        payment_outputs += 1;
                    } else {
                        return Err(PolicyError::InvalidChangePolicyLock {
                            expected: expected_lock_hex,
                            actual: format!("external:{destination}"),
                        });
                    }
                }
                ArkOutputLock::SessionPolicy { policy_lock_hex } => {
                    if policy_lock_hex != &expected_lock_hex {
                        return Err(PolicyError::InvalidChangePolicyLock {
                            expected: expected_lock_hex,
                            actual: policy_lock_hex.clone(),
                        });
                    }
                    change_outputs += 1;
                }
            }
        }

        if payment_outputs != 1 {
            return Err(PolicyError::InvalidOutputLayout(
                "arkoor tx must include exactly one payment output matching destination and amount"
                    .to_string(),
            ));
        }

        if expected_change_sats == 0 && change_outputs != 0 {
            return Err(PolicyError::InvalidOutputLayout(
                "unexpected change output when change is zero".to_string(),
            ));
        }

        if expected_change_sats > 0 && change_outputs != 1 {
            return Err(PolicyError::InvalidOutputLayout(
                "arkoor tx with non-zero change must include exactly one session-locked change output"
                    .to_string(),
            ));
        }

        if total_output_sats != req.vtxo.amount_sats - req.fee_sats {
            return Err(PolicyError::InvalidOutputLayout(format!(
                "output sum ({total_output_sats}) does not match input minus fee ({})",
                req.vtxo.amount_sats - req.fee_sats
            )));
        }

        // Enforce dynamic L1 exit-floor minimum on payment output and any change vTXO.
        let exit_floor_sats = req
            .exit_floor_policy
            .minimum_exit_floor_sats(req.l1_fee_rate_sat_vb);
        if req.requested_sats < exit_floor_sats {
            return Err(PolicyError::BelowExitFloor {
                amount_sats: req.requested_sats,
                exit_floor_sats,
            });
        }
        if expected_change_sats > 0
            && expected_change_sats < exit_floor_sats
            && !req.allow_dust_change
        {
            return Err(PolicyError::BelowExitFloor {
                amount_sats: expected_change_sats,
                exit_floor_sats,
            });
        }

        let digest = compute_arkoor_digest(req);
        let policy_signature_hex = self.sign_digest(&self.policy_keypair, &digest)?;

        Ok(ArkoorSpendSignature {
            tx_digest_hex: bytes_to_hex(&digest),
            policy_signature_hex,
            change_output_sats: expected_change_sats,
            exit_floor_sats,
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

        // Cryptographically verify that the replacement round tree was cosigned by this signer.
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

    async fn sign_recovery_sweep(
        &self,
        req: &SignRecoverySweepRequest,
    ) -> Result<RecoverySweepSignature, PolicyError> {
        let is_recoverable_status = matches!(
            req.session.status,
            SessionStatus::ExpiredRecovery | SessionStatus::Closing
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

        if req.sweep_destination != req.session.treasury_destination {
            return Err(PolicyError::InvalidSweepDestination {
                expected: req.session.treasury_destination.0.clone(),
                actual: req.sweep_destination.0.clone(),
            });
        }

        let expected_lock_hex = req.session.policy_lock.canonical_lock_hex();
        if req.vtxo.session_id != req.session.session_id
            || req.vtxo.policy_lock_hex != expected_lock_hex
            || matches!(
                req.vtxo.status,
                VtxoStatus::Settled | VtxoStatus::SpentOffchain
            )
        {
            return Err(PolicyError::InvalidInputVtxo(
                req.vtxo.vtxo_id.0.clone(),
                req.vtxo.status.as_str().to_string(),
            ));
        }

        let required_height = req
            .vtxo
            .anchor_height
            .saturating_add(req.session.policy_lock.csv_delay_blocks);
        if req.current_block_height < required_height {
            return Err(PolicyError::CsvTimelockNotMet {
                current_height: req.current_block_height,
                required_height,
            });
        }

        if req.vtxo.amount_sats <= req.sweep_fee_sats {
            return Err(PolicyError::InsufficientVtxoValue {
                vtxo_sats: req.vtxo.amount_sats,
                required_sats: req.sweep_fee_sats.saturating_add(1),
            });
        }

        let sweep_amount_sats = req.vtxo.amount_sats - req.sweep_fee_sats;
        let digest = compute_sweep_digest(req, sweep_amount_sats);
        let recovery_signature_hex = self.sign_digest(&self.recovery_keypair, &digest)?;

        Ok(RecoverySweepSignature {
            sweep_digest_hex: bytes_to_hex(&digest),
            recovery_signature_hex,
            sweep_amount_sats,
        })
    }
}

/// Helper to derive an [`XOnlyPublicKey`] when callers inspect Schnorr signatures.
pub fn xonly_pubkey(pk: &PublicKey) -> XOnlyPublicKey {
    pk.x_only_public_key().0
}
