use bitcoin::blockdata::opcodes::all::{OP_CHECKSIG, OP_CSV, OP_DROP};
use bitcoin::blockdata::script::Builder;
use bitcoin::hashes::Hash;
use bitcoin::taproot::{TaprootBuilder, TaprootSpendInfo};
use bitcoin::{Address, Network, ScriptBuf};
use secp256k1::{PublicKey, Scalar, Secp256k1, XOnlyPublicKey};
use sha2::{Digest, Sha256};
use thiserror::Error;

const SECP256K1_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b,
    0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TreasuryError {
    #[error("recovery_csv_blocks must be greater than zero")]
    InvalidCsvBlocks,

    #[error("muSig2 key aggregation failed: {0}")]
    KeyAgg(String),

    #[error("taproot treasury construction failed: {0}")]
    Taproot(String),
}

/// Deterministic BIP-327 MuSig2 + symmetric 2-leaf CSV treasury derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreasuryDerivation {
    pub internal_key: XOnlyPublicKey,
    pub treasury_internal_key_hex: String,
    pub treasury_address: String,
    pub merkle_root_hex: String,
    pub output_key_hex: String,
    pub agent_leaf_script: ScriptBuf,
    pub server_leaf_script: ScriptBuf,
    pub recovery_csv_blocks: u32,
}

impl TreasuryDerivation {
    pub fn taproot_spend_info(&self) -> Result<TaprootSpendInfo, TreasuryError> {
        let secp = Secp256k1::new();
        build_taproot(
            &secp,
            self.internal_key,
            &self.agent_leaf_script,
            &self.server_leaf_script,
        )
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn tagged_hash(tag: &str, message: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag.as_bytes());
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}

fn reduce_scalar(mut value: [u8; 32]) -> Result<Scalar, TreasuryError> {
    if let Ok(scalar) = Scalar::from_be_bytes(value) {
        return Ok(scalar);
    }
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let diff = i16::from(value[index]) - i16::from(SECP256K1_ORDER[index]) - borrow;
        if diff < 0 {
            value[index] = (diff + 256) as u8;
            borrow = 1;
        } else {
            value[index] = diff as u8;
            borrow = 0;
        }
    }
    Scalar::from_be_bytes(value)
        .map_err(|err| TreasuryError::KeyAgg(format!("invalid aggregated scalar: {err}")))
}

fn musig_key_agg_xonly_unordered(
    keys: &[PublicKey],
) -> Result<XOnlyPublicKey, TreasuryError> {
    if keys.is_empty() {
        return Err(TreasuryError::KeyAgg("empty key set".to_string()));
    }

    let mut list_message = Vec::with_capacity(keys.len() * 33);
    for key in keys {
        list_message.extend_from_slice(&key.serialize());
    }
    let list_hash = tagged_hash("KeyAgg list", &list_message);
    let first_serialized = keys[0].serialize();
    let pk2_serialized = keys
        .iter()
        .map(|key| key.serialize())
        .find(|bytes| bytes != &first_serialized);
    let secp = Secp256k1::new();

    let mut aggregated: Option<PublicKey> = None;
    for key in keys {
        let key_serialized = key.serialize();
        let is_pk2 = pk2_serialized
            .as_ref()
            .is_some_and(|bytes| bytes == &key_serialized);
        let coefficient = if is_pk2 {
            Scalar::ONE
        } else {
            let mut coefficient_message = Vec::with_capacity(32 + 33);
            coefficient_message.extend_from_slice(&list_hash);
            coefficient_message.extend_from_slice(&key.serialize());
            reduce_scalar(tagged_hash(
                "KeyAgg coefficient",
                &coefficient_message,
            ))?
        };
        let term = key.mul_tweak(&secp, &coefficient).map_err(|err| {
            TreasuryError::KeyAgg(format!("public key tweak failed: {err}"))
        })?;
        aggregated = Some(match aggregated {
            Some(existing) => existing.combine(&term).map_err(|err| {
                TreasuryError::KeyAgg(format!("public key combination failed: {err}"))
            })?,
            None => term,
        });
    }

    Ok(aggregated
        .ok_or_else(|| TreasuryError::KeyAgg("empty key set".to_string()))?
        .x_only_public_key()
        .0)
}

fn musig_key_agg_xonly(
    agent_recovery_pubkey: PublicKey,
    server_recovery_pubkey: PublicKey,
) -> Result<XOnlyPublicKey, TreasuryError> {
    let mut keys = [agent_recovery_pubkey, server_recovery_pubkey];
    keys.sort_by(|left, right| left.serialize().cmp(&right.serialize()));
    musig_key_agg_xonly_unordered(&keys)
}

/// Builds the balancing leaf pair:
/// `<csv> OP_CSV OP_DROP <recovery_xonly> OP_CHECKSIG` for both recovery keys.
pub fn recovery_leaf_script(csv_blocks: u32, recovery_xonly: XOnlyPublicKey) -> ScriptBuf {
    Builder::new()
        .push_int(i64::from(csv_blocks))
        .push_opcode(OP_CSV)
        .push_opcode(OP_DROP)
        .push_x_only_key(&recovery_xonly)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

fn build_taproot(
    secp: &Secp256k1<secp256k1::All>,
    internal_key: XOnlyPublicKey,
    agent_leaf_script: &ScriptBuf,
    server_leaf_script: &ScriptBuf,
) -> Result<TaprootSpendInfo, TreasuryError> {
    TaprootBuilder::new()
        .add_leaf(1, agent_leaf_script.clone())
        .map_err(|err| TreasuryError::Taproot(format!("agent leaf: {err}")))?
        .add_leaf(1, server_leaf_script.clone())
        .map_err(|err| TreasuryError::Taproot(format!("server leaf: {err}")))?
        .finalize(secp, internal_key)
        .map_err(|_| TreasuryError::Taproot("incomplete two-leaf taproot tree".to_string()))
}

/// Derives the deterministic P2TR treasury for the two recovery keys and CSV delta.
pub fn derive_treasury(
    agent_recovery_pubkey: PublicKey,
    server_recovery_pubkey: PublicKey,
    recovery_csv_blocks: u32,
    network: Network,
) -> Result<TreasuryDerivation, TreasuryError> {
    if recovery_csv_blocks == 0 {
        return Err(TreasuryError::InvalidCsvBlocks);
    }
    let internal_key =
        musig_key_agg_xonly(agent_recovery_pubkey, server_recovery_pubkey)?;
    let agent_xonly = agent_recovery_pubkey.x_only_public_key().0;
    let server_xonly = server_recovery_pubkey.x_only_public_key().0;
    let agent_leaf_script = recovery_leaf_script(recovery_csv_blocks, agent_xonly);
    let server_leaf_script = recovery_leaf_script(recovery_csv_blocks, server_xonly);
    let secp = Secp256k1::new();
    let spend_info = build_taproot(
        &secp,
        internal_key,
        &agent_leaf_script,
        &server_leaf_script,
    )?;
    let address = Address::p2tr_tweaked(spend_info.output_key(), network);
    let merkle_root_hex = spend_info
        .merkle_root()
        .map(|root| hex_bytes(&root.to_byte_array()))
        .unwrap_or_default();
    let output_key_hex = hex_bytes(&spend_info.output_key().to_x_only_public_key().serialize());

    Ok(TreasuryDerivation {
        internal_key,
        treasury_internal_key_hex: hex_bytes(&internal_key.serialize()),
        treasury_address: address.to_string(),
        merkle_root_hex,
        output_key_hex,
        agent_leaf_script,
        server_leaf_script,
        recovery_csv_blocks,
    })
}

/// Convenience helper returning only the derived P2TR treasury address.
pub fn derive_treasury_address(
    agent_recovery_pubkey: PublicKey,
    server_recovery_pubkey: PublicKey,
    recovery_csv_blocks: u32,
    network: Network,
) -> Result<String, TreasuryError> {
    Ok(derive_treasury(
        agent_recovery_pubkey,
        server_recovery_pubkey,
        recovery_csv_blocks,
        network,
    )?
    .treasury_address)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitcoin::blockdata::opcodes::all::{OP_CHECKSIG, OP_CSV, OP_DROP};
    use bitcoin::taproot::LeafVersion;
    use secp256k1::SecretKey;

    use super::*;

    fn key(byte: u8) -> PublicKey {
        let secp = Secp256k1::new();
        let secret = SecretKey::from_slice(&[byte; 32]).unwrap();
        PublicKey::from_secret_key(&secp, &secret)
    }

    fn bip327_pubkeys() -> Vec<PublicKey> {
        [
            "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            "03DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
            "023590A94E768F8E1815C2F24B4D80A8E3149316C3518CE7B7AD338368D038CA66",
            "020000000000000000000000000000000000000000000000000000000000000005",
            "02FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30",
            "04F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
            "03935F972DA013F80AE011890FA89B67A27B7BE6CCB24D3274D18B2D4067F261A9",
            "03F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ]
        .into_iter()
        .map(|hex| PublicKey::from_str(hex).unwrap_or_else(|_| key(0x01)))
        .collect()
    }

    #[test]
    fn bip327_key_agg_vectors_match_including_duplicate_and_parity_cases() {
        let keys = bip327_pubkeys();
        let cases: &[(&[usize], &str)] = &[
            (
                &[0, 1, 2],
                "90539EEDE565F5D054F32CC0C220126889ED1E5D193BAF15AEF344FE59D4610C",
            ),
            (
                &[2, 1, 0],
                "6204DE8B083426DC6EAF9502D27024D53FC826BF7D2012148A0575435DF54B2B",
            ),
            (
                &[0, 0, 0],
                "B436E3BAD62B8CD409969A224731C193D051162D8C5AE8B109306127DA3AA935",
            ),
            (
                &[0, 0, 1, 1],
                "69BC22BFA5D106306E48A20679DE1D7389386124D07571D0D872686028C26A3E",
            ),
            (
                &[0, 7],
                "A886A992E178FB725FA308586018634D0936AE8CC27299675D90947FFCE0B4A6",
            ),
        ];
        for (indices, expected) in cases {
            let selected: Vec<PublicKey> = indices.iter().map(|&i| keys[i]).collect();
            let agg = musig_key_agg_xonly_unordered(&selected).unwrap();
            assert_eq!(
                hex_bytes(&agg.serialize()).to_uppercase(),
                *expected,
                "key_indices={indices:?}"
            );
        }
    }

    #[test]
    fn bip327_key_agg_parity_tweak_and_error_cases() {
        let keys = bip327_pubkeys();
        // P and -P share x-coordinate but differ in parity; KeyAgg must not conflate them.
        let parity_agg =
            musig_key_agg_xonly_unordered(&[keys[0], keys[7]]).unwrap();
        assert_eq!(
            hex_bytes(&parity_agg.serialize()).to_uppercase(),
            "A886A992E178FB725FA308586018634D0936AE8CC27299675D90947FFCE0B4A6"
        );
        let same_agg =
            musig_key_agg_xonly_unordered(&[keys[0], keys[0]]).unwrap();
        assert_ne!(parity_agg, same_agg);

        // Taproot tweak changes the output key while preserving deterministic derivation.
        let agent = key(0x51);
        let server = key(0x52);
        let derived =
            derive_treasury(agent, server, 144, Network::Regtest).unwrap();
        let spend_info = derived.taproot_spend_info().unwrap();
        assert_ne!(
            derived.treasury_internal_key_hex,
            derived.output_key_hex
        );
        assert_eq!(
            derived.output_key_hex,
            hex_bytes(&spend_info.output_key().to_x_only_public_key().serialize())
        );
        assert!(musig_key_agg_xonly_unordered(&[]).is_err());
    }

    #[test]
    fn treasury_derivation_is_deterministic_and_order_invariant() {
        let agent = key(0x21);
        let server = key(0x22);

        let first = derive_treasury(agent, server, 144, Network::Signet).unwrap();
        let second = derive_treasury(agent, server, 144, Network::Signet).unwrap();
        let swapped = derive_treasury(server, agent, 144, Network::Signet).unwrap();

        assert_eq!(first, second);
        assert_eq!(first.treasury_address, swapped.treasury_address);
        assert_eq!(
            first.treasury_internal_key_hex,
            swapped.treasury_internal_key_hex
        );
        assert_eq!(first.merkle_root_hex, swapped.merkle_root_hex);
        assert_eq!(first.output_key_hex, swapped.output_key_hex);
        assert_eq!(first.recovery_csv_blocks, 144);
        assert!(first.treasury_address.starts_with("tb1p"));
        assert_eq!(first.internal_key.to_string(), first.treasury_internal_key_hex);
        assert!(derive_treasury(agent, server, 0, Network::Signet).is_err());
    }

    #[test]
    fn treasury_address_tracks_explicit_network_without_signet_fallback() {
        let agent = key(0x41);
        let server = key(0x42);
        let signet = derive_treasury(agent, server, 144, Network::Signet).unwrap();
        let regtest = derive_treasury(agent, server, 144, Network::Regtest).unwrap();
        assert_eq!(signet.treasury_internal_key_hex, regtest.treasury_internal_key_hex);
        assert_eq!(signet.merkle_root_hex, regtest.merkle_root_hex);
        assert!(signet.treasury_address.starts_with("tb1p"));
        assert!(regtest.treasury_address.starts_with("bcrt1p"));
        assert_ne!(signet.treasury_address, regtest.treasury_address);
    }

    #[test]
    fn treasury_leaf_scripts_enforce_symmetric_csv_spending_conditions() {
        let agent = key(0x31);
        let server = key(0x32);
        let derived = derive_treasury(agent, server, 200, Network::Signet).unwrap();
        let agent_xonly = agent.x_only_public_key().0;
        let server_xonly = server.x_only_public_key().0;

        let expected_agent = Builder::new()
            .push_int(200)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&agent_xonly)
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let expected_server = Builder::new()
            .push_int(200)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_x_only_key(&server_xonly)
            .push_opcode(OP_CHECKSIG)
            .into_script();
        assert_eq!(derived.agent_leaf_script, expected_agent);
        assert_eq!(derived.server_leaf_script, expected_server);
        assert_ne!(derived.agent_leaf_script, derived.server_leaf_script);

        let spend_info = derived.taproot_spend_info().unwrap();
        let agent_control = spend_info
            .control_block(&(derived.agent_leaf_script.clone(), LeafVersion::TapScript))
            .expect("agent leaf must be present in taproot tree");
        let server_control = spend_info
            .control_block(&(derived.server_leaf_script.clone(), LeafVersion::TapScript))
            .expect("server leaf must be present in taproot tree");
        assert_eq!(agent_control.internal_key, derived.internal_key);
        assert_eq!(server_control.internal_key, derived.internal_key);
        assert_eq!(agent_control.merkle_branch.len(), 1);
        assert_eq!(server_control.merkle_branch.len(), 1);
        assert_eq!(
            agent_control.output_key_parity,
            server_control.output_key_parity
        );
        assert_eq!(
            Address::p2tr_tweaked(spend_info.output_key(), Network::Signet).script_pubkey(),
            bitcoin::Address::from_str(&derived.treasury_address)
                .unwrap()
                .require_network(Network::Signet)
                .unwrap()
                .script_pubkey()
        );
    }
}
