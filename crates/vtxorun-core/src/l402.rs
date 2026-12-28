use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use bitcoin::constants::ChainHash;
use bitcoin::Network;
use lightning::offers::offer::{Amount as OfferAmount, Offer};
use lightning_invoice::{Bolt11Invoice, Currency};
use serde::{Deserialize, Serialize};

use crate::error::{PolicyError, VtxorunError};
use crate::types::bytes_to_hex;

/// HTTP 402 authentication scheme (`L402` or legacy `LSAT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum L402Scheme {
    L402,
    Lsat,
}

impl L402Scheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::L402 => "L402",
            Self::Lsat => "LSAT",
        }
    }
}

impl fmt::Display for L402Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for L402Scheme {
    type Err = VtxorunError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "L402" => Ok(Self::L402),
            "LSAT" => Ok(Self::Lsat),
            other => Err(VtxorunError::InvalidRequest(format!(
                "unsupported L402 scheme '{other}'"
            ))),
        }
    }
}

/// Parsed `WWW-Authenticate: L402 macaroon="...", invoice="..."` (or `LSAT ...`) challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L402Challenge {
    pub scheme: L402Scheme,
    pub macaroon: String,
    pub invoice: String,
}

/// Verified BOLT11 invoice metadata extracted before reserving session budget or paying.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedBolt11Invoice {
    pub raw: String,
    pub payment_hash_hex: String,
    pub payee_pubkey_hex: String,
    pub amount_sats: u64,
    pub network: Network,
    pub expires_at_unix: i64,
}

/// Validates a base64/base64url macaroon string and blocks HTTP header / token injection.
pub fn validate_macaroon(macaroon: &str) -> Result<(), VtxorunError> {
    if macaroon.is_empty() || macaroon.len() > 8192 {
        return Err(VtxorunError::InvalidRequest(
            "L402 macaroon must be 1..=8192 characters".to_string(),
        ));
    }
    if !macaroon
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
    {
        return Err(VtxorunError::InvalidRequest(
            "L402 macaroon contains disallowed characters (only base64/base64url permitted)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Parses an HTTP `WWW-Authenticate` header containing an `L402` or `LSAT` challenge.
///
/// Supports arbitrary parameter ordering (`macaroon` / `invoice`), quoted or unquoted values,
/// case-insensitive scheme/parameter names, and multi-challenge headers.
pub fn parse_www_authenticate(header: &str) -> Result<L402Challenge, VtxorunError> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(VtxorunError::InvalidRequest(
            "www_authenticate header must not be empty".to_string(),
        ));
    }
    if trimmed.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err(VtxorunError::InvalidRequest(
            "www_authenticate header must not contain CR/LF".to_string(),
        ));
    }

    // Locate an L402 or LSAT scheme token at start or following a comma separator.
    let lower = trimmed.to_ascii_lowercase();
    let mut found: Option<(L402Scheme, usize)> = None;
    for (needle, scheme) in [("l402", L402Scheme::L402), ("lsat", L402Scheme::Lsat)] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(needle) {
            let idx = search_from + rel;
            let after = idx + needle.len();
            let valid_before = idx == 0
                || trimmed[..idx]
                    .trim_end()
                    .ends_with(',');
            let valid_after = trimmed
                .as_bytes()
                .get(after)
                .is_some_and(|b| b.is_ascii_whitespace());
            if valid_before && valid_after {
                found = Some((scheme, after));
                break;
            }
            search_from = after;
        }
        if found.is_some() {
            break;
        }
    }

    let (scheme, param_start) = found.ok_or_else(|| {
        VtxorunError::InvalidRequest(
            "www_authenticate header does not contain an L402 or LSAT challenge".to_string(),
        )
    })?;

    let rest = &trimmed[param_start..];
    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    let mut macaroon: Option<String> = None;
    let mut invoice: Option<String> = None;

    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        let key_start = pos;
        while pos < bytes.len()
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'='
            && bytes[pos] != b','
        {
            pos += 1;
        }
        let key = &rest[key_start..pos];
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            // Reached the start of another authentication scheme in a multi-challenge header.
            break;
        }
        pos += 1; // skip '='
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(VtxorunError::InvalidRequest(format!(
                "missing value for L402 parameter '{key}'"
            )));
        }

        let value = if bytes[pos] == b'"' {
            pos += 1;
            let mut val = String::new();
            let mut closed = false;
            while pos < bytes.len() {
                if bytes[pos] == b'\\' && pos + 1 < bytes.len() {
                    pos += 1;
                    val.push(bytes[pos] as char);
                    pos += 1;
                } else if bytes[pos] == b'"' {
                    pos += 1;
                    closed = true;
                    break;
                } else {
                    val.push(bytes[pos] as char);
                    pos += 1;
                }
            }
            if !closed {
                return Err(VtxorunError::InvalidRequest(format!(
                    "unterminated quoted string for L402 parameter '{key}'"
                )));
            }
            val
        } else {
            let val_start = pos;
            while pos < bytes.len() && bytes[pos] != b',' && !bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            rest[val_start..pos].to_string()
        };

        match key.to_ascii_lowercase().as_str() {
            "macaroon" => macaroon = Some(value),
            "invoice" => invoice = Some(value),
            _ => {}
        }
    }

    let macaroon = macaroon.ok_or_else(|| {
        VtxorunError::InvalidRequest(
            "L402/LSAT challenge is missing required 'macaroon' parameter".to_string(),
        )
    })?;
    let invoice = invoice.ok_or_else(|| {
        VtxorunError::InvalidRequest(
            "L402/LSAT challenge is missing required 'invoice' parameter".to_string(),
        )
    })?;

    validate_macaroon(&macaroon)?;
    if invoice.trim().is_empty() {
        return Err(VtxorunError::InvalidRequest(
            "L402/LSAT challenge invoice must not be empty".to_string(),
        ));
    }

    Ok(L402Challenge {
        scheme,
        macaroon,
        invoice: invoice.trim().to_string(),
    })
}

/// Builds the standard `Authorization` header value (`L402 <macaroon>:<preimage_hex>`).
pub fn build_l402_authorization_header(
    scheme: L402Scheme,
    macaroon: &str,
    preimage_hex: &str,
) -> String {
    format!("{} {}:{}", scheme.as_str(), macaroon, preimage_hex)
}

fn currency_to_network(currency: Currency) -> Network {
    match currency {
        Currency::Bitcoin => Network::Bitcoin,
        Currency::BitcoinTestnet => Network::Testnet,
        Currency::Regtest => Network::Regtest,
        Currency::Simnet => Network::Testnet,
        Currency::Signet => Network::Signet,
    }
}

/// Parses and cryptographically verifies a BOLT11 invoice against the expected Bitcoin network
/// and optional user amount override, without enforcing invoice expiry.
///
/// Used when verifying an agent's payment-intent signature or replaying an already-settled
/// idempotency key after the original invoice has expired.
pub fn parse_and_verify_bolt11_ignoring_expiry(
    raw_invoice: &str,
    expected_network: Network,
    user_amount_sats: Option<u64>,
) -> Result<ParsedBolt11Invoice, VtxorunError> {
    let trimmed = raw_invoice.trim();
    let invoice = Bolt11Invoice::from_str(trimmed)
        .map_err(|e| VtxorunError::InvalidRequest(format!("invalid BOLT11 invoice: {e}")))?;

    invoice
        .check_signature()
        .map_err(|e| VtxorunError::InvalidRequest(format!("BOLT11 signature invalid: {e}")))?;

    let invoice_network = currency_to_network(invoice.currency());
    if invoice_network != expected_network {
        return Err(PolicyError::InvoiceNetworkMismatch {
            expected: expected_network.to_string(),
            actual: invoice_network.to_string(),
        }
        .into());
    }

    let payment_hash_hex = bytes_to_hex(invoice.payment_hash().as_ref());

    let expires_at_unix = invoice
        .expires_at()
        .and_then(|dur| i64::try_from(dur.as_secs()).ok())
        .unwrap_or_else(|| {
            let ts = i64::try_from(invoice.duration_since_epoch().as_secs()).unwrap_or(0);
            ts.saturating_add(i64::try_from(invoice.expiry_time().as_secs()).unwrap_or(0))
        });

    // Amount resolution matches Bark 0.9.1's Bolt11InvoiceExt::get_payment_amount (ceil msat->sat).
    let amount_sats = match (invoice.amount_milli_satoshis(), user_amount_sats) {
        (Some(msat), Some(user_sats)) => {
            let inv_sats = msat.div_ceil(1_000);
            if inv_sats != user_sats {
                return Err(VtxorunError::InvalidRequest(format!(
                    "BOLT11 invoice amount ({inv_sats} sats) does not match requested amount_sats ({user_sats} sats)"
                )));
            }
            inv_sats
        }
        (Some(msat), None) => msat.div_ceil(1_000),
        (None, Some(user_sats)) => user_sats,
        (None, None) => {
            return Err(VtxorunError::InvalidRequest(
                "amountless BOLT11 invoice requires explicit amount_sats".to_string(),
            ));
        }
    };
    if amount_sats == 0 {
        return Err(VtxorunError::InvalidRequest(
            "BOLT11 invoice amount must be greater than zero".to_string(),
        ));
    }

    let payee_pubkey = invoice
        .payee_pub_key()
        .copied()
        .unwrap_or_else(|| invoice.recover_payee_pub_key());
    let payee_pubkey_hex = payee_pubkey.to_string();

    Ok(ParsedBolt11Invoice {
        raw: trimmed.to_string(),
        payment_hash_hex,
        payee_pubkey_hex,
        amount_sats,
        network: invoice_network,
        expires_at_unix,
    })
}

/// Parses and cryptographically verifies a BOLT11 invoice against the expected Bitcoin network,
/// current unix timestamp, and optional user amount override.
pub fn parse_and_verify_bolt11(
    raw_invoice: &str,
    expected_network: Network,
    user_amount_sats: Option<u64>,
    now_unix_secs: i64,
) -> Result<ParsedBolt11Invoice, VtxorunError> {
    let parsed = parse_and_verify_bolt11_ignoring_expiry(
        raw_invoice,
        expected_network,
        user_amount_sats,
    )?;
    if parsed.expires_at_unix <= now_unix_secs {
        return Err(PolicyError::InvoiceExpired {
            payment_hash: parsed.payment_hash_hex,
            expires_at: parsed.expires_at_unix,
            current_time: now_unix_secs,
        }
        .into());
    }
    Ok(parsed)
}

/// Cryptographically verified BOLT12 offer fields extracted offline before contacting the ASP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedBolt12Offer {
    pub raw: String,
    pub offer_id_hex: String,
    pub issuer_pubkey_hex: Option<String>,
    pub amount_sats: u64,
    pub network: Network,
    pub expires_at_unix: Option<i64>,
}

/// Validated and normalized Lightning Address (`user@domain`) with anti-SSRF host checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedLightningAddress {
    pub raw: String,
    pub normalized: String,
    pub user: String,
    pub domain: String,
    pub amount_sats: u64,
    pub comment: Option<String>,
}

fn network_chain_hash(network: Network) -> ChainHash {
    ChainHash::using_genesis_block(network)
}

/// Parses and validates a BOLT12 Offer (`lno1...`) against the expected Bitcoin network and
/// optional user amount override without enforcing offer expiry (used for signature verification
/// and idempotent replay of already-settled offers).
pub fn parse_and_verify_bolt12_offer_ignoring_expiry(
    raw_offer: &str,
    expected_network: Network,
    user_amount_sats: Option<u64>,
) -> Result<ParsedBolt12Offer, VtxorunError> {
    let trimmed = raw_offer.trim();
    let offer = Offer::from_str(trimmed)
        .map_err(|e| VtxorunError::InvalidRequest(format!("invalid BOLT12 offer: {e:?}")))?;

    let expected_chain = network_chain_hash(expected_network);
    if !offer.supports_chain(expected_chain) {
        let actual = offer
            .chains()
            .first()
            .map(|c| format!("{c}"))
            .unwrap_or_else(|| "bitcoin".to_string());
        return Err(PolicyError::InvoiceNetworkMismatch {
            expected: expected_network.to_string(),
            actual,
        }
        .into());
    }

    let amount_sats = match (offer.amount(), user_amount_sats) {
        (Some(OfferAmount::Bitcoin { amount_msats }), Some(user_sats)) => {
            let min_sats = amount_msats.div_ceil(1_000);
            if user_sats < min_sats {
                return Err(VtxorunError::InvalidRequest(format!(
                    "requested amount_sats ({user_sats}) is below BOLT12 offer minimum ({min_sats} sats)"
                )));
            }
            user_sats
        }
        (Some(OfferAmount::Bitcoin { amount_msats }), None) => amount_msats.div_ceil(1_000),
        (Some(OfferAmount::Currency { .. }), _) => {
            return Err(VtxorunError::InvalidRequest(
                "non-BTC fiat-denominated BOLT12 offers are not supported".to_string(),
            ));
        }
        (None, Some(user_sats)) => user_sats,
        (None, None) => {
            return Err(VtxorunError::InvalidRequest(
                "amountless BOLT12 offer requires explicit amount_sats".to_string(),
            ));
        }
    };
    if amount_sats == 0 {
        return Err(VtxorunError::InvalidRequest(
            "BOLT12 offer amount must be greater than zero".to_string(),
        ));
    }

    let offer_id_hex = bytes_to_hex(&offer.id().0);
    let issuer_pubkey_hex = offer.issuer_signing_pubkey().map(|pk| pk.to_string());
    let expires_at_unix = offer
        .absolute_expiry()
        .and_then(|dur| i64::try_from(dur.as_secs()).ok());

    Ok(ParsedBolt12Offer {
        raw: trimmed.to_string(),
        offer_id_hex,
        issuer_pubkey_hex,
        amount_sats,
        network: expected_network,
        expires_at_unix,
    })
}

/// Parses and validates a BOLT12 Offer (`lno1...`) including expiry enforcement.
pub fn parse_and_verify_bolt12_offer(
    raw_offer: &str,
    expected_network: Network,
    user_amount_sats: Option<u64>,
    now_unix_secs: i64,
) -> Result<ParsedBolt12Offer, VtxorunError> {
    let parsed = parse_and_verify_bolt12_offer_ignoring_expiry(
        raw_offer,
        expected_network,
        user_amount_sats,
    )?;
    if let Some(exp) = parsed.expires_at_unix {
        if exp <= now_unix_secs {
            return Err(PolicyError::InvoiceExpired {
                payment_hash: parsed.offer_id_hex,
                expires_at: exp,
                current_time: now_unix_secs,
            }
            .into());
        }
    }
    Ok(parsed)
}

/// Validates and normalizes a Lightning Address (`user@domain`) with strict anti-SSRF host rules.
pub fn parse_and_verify_lightning_address(
    raw_address: &str,
    amount_sats: Option<u64>,
    comment: Option<&str>,
) -> Result<ParsedLightningAddress, VtxorunError> {
    let trimmed = raw_address.trim();
    let mut parts = trimmed.split('@');
    let user_raw = parts.next().unwrap_or("");
    let domain_raw = parts.next().unwrap_or("");
    if parts.next().is_some() || user_raw.is_empty() || domain_raw.is_empty() {
        return Err(VtxorunError::InvalidRequest(format!(
            "invalid lightning_address '{trimmed}': expected user@domain"
        )));
    }

    let user = user_raw.to_ascii_lowercase();
    let domain = domain_raw.trim_end_matches('.').to_ascii_lowercase();

    if user.len() > 64
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(VtxorunError::InvalidRequest(format!(
            "invalid lightning_address username '{user_raw}'"
        )));
    }

    validate_public_lnaddr_domain(&domain)?;

    let amount_sats = amount_sats.ok_or_else(|| {
        VtxorunError::InvalidRequest(
            "lightning_address payment requires explicit amount_sats".into(),
        )
    })?;
    if amount_sats == 0 {
        return Err(VtxorunError::InvalidRequest(
            "lightning_address amount_sats must be greater than zero".to_string(),
        ));
    }

    let clean_comment = match comment {
        Some(c) if !c.is_empty() => {
            if c.len() > 512 || c.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(VtxorunError::InvalidRequest(
                    "lightning_address comment must be <= 512 bytes with no control characters"
                        .to_string(),
                ));
            }
            Some(c.to_string())
        }
        _ => None,
    };

    Ok(ParsedLightningAddress {
        raw: trimmed.to_string(),
        normalized: format!("{user}@{domain}"),
        user,
        domain,
        amount_sats,
        comment: clean_comment,
    })
}

/// Anti-SSRF domain validation: rejects IP literals, single-label hosts, localhost, and private
/// mDNS/internal suffixes before any outbound LNURL-pay resolution is attempted.
pub fn validate_public_lnaddr_domain(domain: &str) -> Result<(), VtxorunError> {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return Err(VtxorunError::InvalidRequest(format!(
            "invalid lightning_address domain '{domain}': must be a public FQDN"
        )));
    }
    let unbracketed = domain.trim_start_matches('[').trim_end_matches(']');
    if IpAddr::from_str(unbracketed).is_ok() {
        return Err(VtxorunError::InvalidRequest(format!(
            "lightning_address domain '{domain}' must not be an IP address"
        )));
    }
    if domain == "localhost"
        || domain.ends_with(".localhost")
        || domain.ends_with(".local")
        || domain.ends_with(".internal")
        || domain.ends_with(".home.arpa")
        || domain.ends_with(".lan")
        || domain.ends_with(".localdomain")
    {
        return Err(VtxorunError::InvalidRequest(format!(
            "lightning_address domain '{domain}' is not a public host"
        )));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(VtxorunError::InvalidRequest(format!(
                "invalid DNS label '{label}' in lightning_address domain '{domain}'"
            )));
        }
    }
    Ok(())
}

/// Checks whether an IP address is strictly publicly routable (rejecting loopback, RFC1918
/// private, link-local / cloud metadata 169.254.0.0/16, CGNAT, multicast, unspecified, etc.).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_cgnat
                && a != 0
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !is_ula
                && !is_link_local
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bitcoin::hashes::{sha256, Hash};
    use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};
    use secp256k1::{PublicKey, Secp256k1, SecretKey};

    use super::*;

    fn build_test_invoice(
        currency: Currency,
        amount_msat: Option<u64>,
        timestamp_secs: u64,
        expiry_secs: u64,
        payee_sk_byte: u8,
        preimage_byte: u8,
    ) -> (String, PublicKey, String) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[payee_sk_byte; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let preimage = [preimage_byte; 32];
        let payment_hash = sha256::Hash::hash(&preimage);
        let payment_secret = PaymentSecret([0x42u8; 32]);

        let mut builder = InvoiceBuilder::new(currency)
            .description("vtxorun L402 test".to_string())
            .payment_hash(payment_hash)
            .payment_secret(payment_secret)
            .min_final_cltv_expiry_delta(144)
            .duration_since_epoch(Duration::from_secs(timestamp_secs))
            .expiry_time(Duration::from_secs(expiry_secs));
        if let Some(msat) = amount_msat {
            builder = builder.amount_milli_satoshis(msat);
        }
        let invoice = builder
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &sk))
            .unwrap();
        (invoice.to_string(), pk, bytes_to_hex(payment_hash.as_ref()))
    }

    #[test]
    fn parses_l402_and_lsat_and_multi_challenge_headers() {
        let h1 = r#"L402 macaroon="AgELbWFjYXJvb24=", invoice="lnbs100n1test""#;
        let c1 = parse_www_authenticate(h1).unwrap();
        assert_eq!(c1.scheme, L402Scheme::L402);
        assert_eq!(c1.macaroon, "AgELbWFjYXJvb24=");
        assert_eq!(c1.invoice, "lnbs100n1test");
        assert_eq!(
            build_l402_authorization_header(c1.scheme, &c1.macaroon, "deadbeef"),
            "L402 AgELbWFjYXJvb24=:deadbeef"
        );

        // Legacy LSAT with reversed param order and extra challenge prefix.
        let h2 = r#"Bearer realm="api", LSAT invoice="lnbc10u1test", macaroon="YWJjZGVm""#;
        let c2 = parse_www_authenticate(h2).unwrap();
        assert_eq!(c2.scheme, L402Scheme::Lsat);
        assert_eq!(c2.macaroon, "YWJjZGVm");
        assert_eq!(c2.invoice, "lnbc10u1test");
        assert_eq!(
            build_l402_authorization_header(c2.scheme, &c2.macaroon, "cafebabe"),
            "LSAT YWJjZGVm:cafebabe"
        );
    }

    #[test]
    fn rejects_header_injection_and_malformed_macaroons() {
        assert!(parse_www_authenticate("L402 macaroon=\"abc\r\nX-Evil: 1\", invoice=\"x\"").is_err());
        assert!(parse_www_authenticate("L402 macaroon=\"has:colon\", invoice=\"x\"").is_err());
        assert!(parse_www_authenticate("L402 macaroon=\"has space\", invoice=\"x\"").is_err());
        assert!(parse_www_authenticate("Bearer token=abc").is_err());
    }

    #[test]
    fn verifies_bolt11_signature_payee_network_expiry_and_amount() {
        let (inv, pk, expected_hash) =
            build_test_invoice(Currency::Signet, Some(25_000), 1_700_000_000, 3600, 0x77, 0x99);

        let parsed =
            parse_and_verify_bolt11(&inv, Network::Signet, None, 1_700_000_100).unwrap();
        assert_eq!(parsed.amount_sats, 25);
        assert_eq!(parsed.payee_pubkey_hex, pk.to_string());
        assert_eq!(parsed.payment_hash_hex, expected_hash);
        assert_eq!(parsed.network, Network::Signet);

        // Wrong network rejected.
        let wrong_net =
            parse_and_verify_bolt11(&inv, Network::Regtest, None, 1_700_000_100).unwrap_err();
        assert!(matches!(
            wrong_net,
            VtxorunError::Policy(PolicyError::InvoiceNetworkMismatch { .. })
        ));

        // Expired invoice rejected.
        let expired =
            parse_and_verify_bolt11(&inv, Network::Signet, None, 1_700_004_000).unwrap_err();
        assert!(matches!(
            expired,
            VtxorunError::Policy(PolicyError::InvoiceExpired { .. })
        ));

        // Amount mismatch rejected.
        assert!(parse_and_verify_bolt11(&inv, Network::Signet, Some(26), 1_700_000_100).is_err());

        // Amountless invoice requires explicit amount_sats.
        let (amtless, _, _) =
            build_test_invoice(Currency::Signet, None, 1_700_000_000, 3600, 0x77, 0x98);
        assert!(parse_and_verify_bolt11(&amtless, Network::Signet, None, 1_700_000_100).is_err());
        let ok =
            parse_and_verify_bolt11(&amtless, Network::Signet, Some(42), 1_700_000_100).unwrap();
        assert_eq!(ok.amount_sats, 42);
    }

    #[test]
    fn verifies_bolt12_offer_network_amount_expiry_and_issuer() {
        use lightning::offers::offer::OfferBuilder;

        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[0x33; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);

        let offer = OfferBuilder::new(pk)
            .chain(Network::Signet)
            .amount_msats(250_000)
            .absolute_expiry(Duration::from_secs(1_700_001_000))
            .build()
            .unwrap();
        let raw = offer.to_string();

        let parsed =
            parse_and_verify_bolt12_offer(&raw, Network::Signet, None, 1_700_000_100).unwrap();
        assert_eq!(parsed.amount_sats, 250);
        assert_eq!(
            parsed.issuer_pubkey_hex.as_deref(),
            Some(pk.to_string().as_str())
        );
        assert_eq!(parsed.offer_id_hex.len(), 64);

        let over =
            parse_and_verify_bolt12_offer(&raw, Network::Signet, Some(300), 1_700_000_100).unwrap();
        assert_eq!(over.amount_sats, 300);
        assert!(matches!(
            parse_and_verify_bolt12_offer(&raw, Network::Signet, Some(100), 1_700_000_100)
                .unwrap_err(),
            VtxorunError::InvalidRequest(_)
        ));

        assert!(matches!(
            parse_and_verify_bolt12_offer(&raw, Network::Bitcoin, None, 1_700_000_100).unwrap_err(),
            VtxorunError::Policy(PolicyError::InvoiceNetworkMismatch { .. })
        ));

        assert!(matches!(
            parse_and_verify_bolt12_offer(&raw, Network::Signet, None, 1_700_002_000).unwrap_err(),
            VtxorunError::Policy(PolicyError::InvoiceExpired { .. })
        ));

        let amountless = OfferBuilder::new(pk)
            .chain(Network::Signet)
            .build()
            .unwrap()
            .to_string();
        assert!(
            parse_and_verify_bolt12_offer(&amountless, Network::Signet, None, 1_700_000_100)
                .is_err()
        );
        let ok_amt =
            parse_and_verify_bolt12_offer(&amountless, Network::Signet, Some(42), 1_700_000_100)
                .unwrap();
        assert_eq!(ok_amt.amount_sats, 42);
    }

    #[test]
    fn validates_lightning_address_and_blocks_ssrf_hosts() {
        let ok = parse_and_verify_lightning_address(
            "Alice.Pay+1@Example.COM",
            Some(500),
            Some("thanks"),
        )
        .unwrap();
        assert_eq!(ok.normalized, "alice.pay+1@example.com");
        assert_eq!(ok.domain, "example.com");
        assert_eq!(ok.amount_sats, 500);
        assert_eq!(ok.comment.as_deref(), Some("thanks"));

        for bad in [
            "user@127.0.0.1",
            "user@169.254.169.254",
            "user@[::1]",
            "user@localhost",
            "user@api.localhost",
            "user@printer.local",
            "user@metadata.google.internal",
            "user@intranet",
            "bad@domain@extra.com",
            "no-at-sign.com",
        ] {
            assert!(
                parse_and_verify_lightning_address(bad, Some(100), None).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        assert!(parse_and_verify_lightning_address("a@b.com", Some(100), Some("hi\r\n")).is_err());
        assert!(parse_and_verify_lightning_address("a@b.com", None, None).is_err());

        assert!(is_public_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_ip("10.0.0.1".parse().unwrap()));
        assert!(!is_public_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_ip("::1".parse().unwrap()));
        assert!(!is_public_ip("fe80::1".parse().unwrap()));
    }
}
