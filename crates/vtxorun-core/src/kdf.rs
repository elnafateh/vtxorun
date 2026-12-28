use bitcoin::Network;
use sha2::{Digest, Sha256};

use crate::error::VtxorunError;
use crate::types::SessionId;

const HKDF_SALT_V2: &[u8] = b"vtxorun:bark-session-wallet:v2";
const HKDF_SALT_ONCHAIN_CPFP_V2: &[u8] = b"vtxorun:onchain-cpfp-wallet:v2";
const SHA256_BLOCK_LEN: usize = 64;
const SHA256_DIGEST_LEN: usize = 32;

/// Validates that a `SessionId` is safe for use as a directory component and HKDF info label.
pub fn validate_session_id_for_path(session_id: &SessionId) -> Result<(), VtxorunError> {
    let raw = session_id.0.as_str();
    if raw.is_empty() || raw.len() > 128 {
        return Err(VtxorunError::InvalidRequest(
            "session_id must be 1..=128 characters".to_string(),
        ));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(VtxorunError::InvalidRequest(format!(
            "session_id '{raw}' contains disallowed characters; only [A-Za-z0-9_-] are permitted"
        )));
    }
    Ok(())
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let mut k_block = [0u8; SHA256_BLOCK_LEN];
    if key.len() > SHA256_BLOCK_LEN {
        let hashed = Sha256::digest(key);
        k_block[..SHA256_DIGEST_LEN].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA256_BLOCK_LEN];
    let mut opad = [0x5cu8; SHA256_BLOCK_LEN];
    for i in 0..SHA256_BLOCK_LEN {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// RFC 5869 HKDF-Extract using SHA-256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; SHA256_DIGEST_LEN] {
    let zero_salt = [0u8; SHA256_DIGEST_LEN];
    let effective_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    hmac_sha256(effective_salt, ikm)
}

/// RFC 5869 HKDF-Expand using SHA-256.
pub fn hkdf_sha256_expand(prk: &[u8; SHA256_DIGEST_LEN], info: &[u8], out: &mut [u8]) {
    assert!(
        out.len() <= 255 * SHA256_DIGEST_LEN,
        "HKDF-SHA256 output length exceeds 255 * 32 bytes"
    );
    let mut prev: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    let mut counter: u8 = 1;
    while offset < out.len() {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let block = hmac_sha256(prk, &msg);
        let take = (out.len() - offset).min(SHA256_DIGEST_LEN);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        prev.clear();
        prev.extend_from_slice(&block);
        offset += take;
        counter = counter.checked_add(1).expect("HKDF counter overflow");
    }
}

fn network_tag(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "bitcoin",
        Network::Testnet => "testnet",
        Network::Testnet4 => "testnet4",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

/// Deterministically derives a 64-byte per-session Bark wallet seed from the master vtxorun seed.
///
/// Uses RFC 5869 HKDF-SHA256 with domain separation by protocol version, Bitcoin network,
/// and validated `SessionId`.
pub fn derive_session_bark_seed(
    master_seed: &[u8; 64],
    network: Network,
    session_id: &SessionId,
) -> Result<[u8; 64], VtxorunError> {
    validate_session_id_for_path(session_id)?;
    let prk = hkdf_sha256_extract(HKDF_SALT_V2, master_seed);
    let tag = network_tag(network);
    let mut info = Vec::with_capacity(tag.len() + 1 + session_id.0.len());
    info.extend_from_slice(tag.as_bytes());
    info.push(0x00);
    info.extend_from_slice(session_id.0.as_bytes());

    let mut okm = [0u8; 64];
    hkdf_sha256_expand(&prk, &info, &mut okm);
    Ok(okm)
}

/// Deterministically derives a 64-byte seed for the shared master on-chain CPFP anchor wallet
/// used to fee-bump unilateral exits across all per-session Bark wallets.
pub fn derive_onchain_cpfp_seed(master_seed: &[u8; 64], network: Network) -> [u8; 64] {
    let prk = hkdf_sha256_extract(HKDF_SALT_ONCHAIN_CPFP_V2, master_seed);
    let tag = network_tag(network);
    let mut okm = [0u8; 64];
    hkdf_sha256_expand(&prk, tag.as_bytes(), &mut okm);
    okm
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::bytes_to_hex;

    fn decode_hex(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            bytes_to_hex(&prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let mut okm = [0u8; 42];
        hkdf_sha256_expand(&prk, &info, &mut okm);
        assert_eq!(
            bytes_to_hex(&okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn rfc5869_test_case_3_empty_salt_and_info() {
        let ikm = [0x0bu8; 22];
        let prk = hkdf_sha256_extract(&[], &ikm);
        assert_eq!(
            bytes_to_hex(&prk),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        let mut okm = [0u8; 42];
        hkdf_sha256_expand(&prk, &[], &mut okm);
        assert_eq!(
            bytes_to_hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn derive_session_bark_seed_is_deterministic_and_isolated() {
        let master = [0x42u8; 64];
        let other_master = [0x43u8; 64];
        let s1 = SessionId("sess-alpha-1".to_string());
        let s2 = SessionId("sess-beta-2".to_string());

        let a = derive_session_bark_seed(&master, Network::Signet, &s1).unwrap();
        let a_repeat = derive_session_bark_seed(&master, Network::Signet, &s1).unwrap();
        let b = derive_session_bark_seed(&master, Network::Signet, &s2).unwrap();
        let regtest = derive_session_bark_seed(&master, Network::Regtest, &s1).unwrap();
        let other = derive_session_bark_seed(&other_master, Network::Signet, &s1).unwrap();

        assert_eq!(a, a_repeat);
        assert_ne!(a, b);
        assert_ne!(a, regtest);
        assert_ne!(a, other);
    }

    #[test]
    fn session_id_path_validation_blocks_traversal() {
        assert!(validate_session_id_for_path(&SessionId("valid_id-123".into())).is_ok());
        assert!(validate_session_id_for_path(&SessionId("".into())).is_err());
        assert!(validate_session_id_for_path(&SessionId("../escape".into())).is_err());
        assert!(validate_session_id_for_path(&SessionId("a/b".into())).is_err());
        assert!(validate_session_id_for_path(&SessionId("a\\b".into())).is_err());
        assert!(validate_session_id_for_path(&SessionId("has space".into())).is_err());
    }
}
