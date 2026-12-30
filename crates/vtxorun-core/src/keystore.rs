use std::io::Write;
use std::path::Path;
use std::process::Command;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use secp256k1::rand::rngs::OsRng;
use secp256k1::rand::RngCore;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::kdf::{hkdf_sha256_expand, hkdf_sha256_extract, hmac_sha256};
use crate::types::bytes_to_hex;

/// Version of the encrypted keystore JSON envelope.
pub const KEYSTORE_VERSION: u32 = 1;
/// Cipher identifier stored in the keystore envelope.
pub const KEYSTORE_CIPHER: &str = "chacha20poly1305";
/// KDF identifier for passphrase-derived encryption keys.
pub const KDF_PBKDF2_SHA256: &str = "pbkdf2-hmac-sha256";
/// KDF identifier for 32-byte raw KEKs (e.g. unwrapped from AWS KMS / Vault / HSM).
pub const KDF_HKDF_SHA256_KEK: &str = "hkdf-sha256-kek";
/// Default PBKDF2-HMAC-SHA256 iteration count (OWASP 2023+ recommendation).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
/// Purpose tag for `vtxorun-signer` policy + recovery key material.
pub const PURPOSE_SIGNER_KEYS: &str = "vtxorun-signer-keys";
/// Purpose tag for `vtxorun-server`'s Bark master mnemonic.
pub const PURPOSE_MASTER_MNEMONIC: &str = "vtxorun-master-mnemonic";

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Errors returned while encrypting, decrypting, loading, or persisting keystores.
#[derive(Debug, Error)]
pub enum KeystoreError {
    #[error("invalid keystore format: {0}")]
    InvalidFormat(String),

    #[error("keystore purpose mismatch: expected '{expected}', got '{actual}'")]
    PurposeMismatch { expected: String, actual: String },

    #[error("keystore KDF mismatch: expected '{expected}', got '{actual}'")]
    KdfMismatch { expected: String, actual: String },

    #[error("keystore decryption failed (wrong passphrase/KEK or corrupted ciphertext)")]
    DecryptionFailed,

    #[error("keystore encryption failed: {0}")]
    EncryptionFailed(String),

    #[error("invalid key material: {0}")]
    InvalidKeyMaterial(String),

    #[error("KMS/HSM unwrap command failed: {0}")]
    KmsUnwrapFailed(String),

    #[error("keystore I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// RFC 2898 / RFC 8018 PBKDF2-HMAC-SHA256.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    assert!(iterations > 0, "PBKDF2 iterations must be > 0");
    let mut block_index: u32 = 1;
    let mut offset = 0usize;
    let mut salt_with_index = Vec::with_capacity(salt.len() + 4);
    while offset < out.len() {
        salt_with_index.clear();
        salt_with_index.extend_from_slice(salt);
        salt_with_index.extend_from_slice(&block_index.to_be_bytes());

        let mut u = hmac_sha256(password, &salt_with_index);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }

        let take = (out.len() - offset).min(t.len());
        out[offset..offset + take].copy_from_slice(&t[..take]);
        u.zeroize();
        t.zeroize();
        offset += take;
        block_index = block_index
            .checked_add(1)
            .expect("PBKDF2 block index overflow");
    }
}

/// Secret protection material used to encrypt/decrypt a vtxorun keystore.
///
/// Supports both operator passphrases (PBKDF2-HMAC-SHA256) and 32-byte raw
/// Key Encryption Keys (KEKs) unwrapped from a hardware KMS/HSM (AWS KMS,
/// HashiCorp Vault, YubiHSM, Nitro Enclave KMS proxy, etc.).
#[derive(Clone)]
pub enum KeyProtection {
    Passphrase {
        secret: Zeroizing<String>,
        iterations: u32,
    },
    RawKek(Zeroizing<[u8; KEY_LEN]>),
}

impl std::fmt::Debug for KeyProtection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Passphrase { iterations, .. } => f
                .debug_struct("KeyProtection::Passphrase")
                .field("secret", &"<redacted>")
                .field("iterations", iterations)
                .finish(),
            Self::RawKek(_) => f.write_str("KeyProtection::RawKek(<redacted>)"),
        }
    }
}

impl KeyProtection {
    /// Creates a passphrase protector with the default 600,000 PBKDF2 iterations.
    pub fn passphrase(secret: impl Into<String>) -> Result<Self, KeystoreError> {
        Self::passphrase_with_iterations(secret, DEFAULT_PBKDF2_ITERATIONS)
    }

    /// Creates a passphrase protector with an explicit PBKDF2 iteration count.
    pub fn passphrase_with_iterations(
        secret: impl Into<String>,
        iterations: u32,
    ) -> Result<Self, KeystoreError> {
        let s = secret.into();
        if s.is_empty() {
            return Err(KeystoreError::InvalidKeyMaterial(
                "passphrase must not be empty".to_string(),
            ));
        }
        if iterations == 0 {
            return Err(KeystoreError::InvalidKeyMaterial(
                "PBKDF2 iterations must be >= 1".to_string(),
            ));
        }
        Ok(Self::Passphrase {
            secret: Zeroizing::new(s),
            iterations,
        })
    }

    /// Creates a raw 32-byte KEK protector.
    pub fn raw_kek(kek: [u8; KEY_LEN]) -> Self {
        Self::RawKek(Zeroizing::new(kek))
    }

    /// Parses a 64-hex-character KEK string into [`KeyProtection::RawKek`].
    pub fn from_kek_hex(hex_str: &str) -> Result<Self, KeystoreError> {
        let bytes = decode_hex_strict(hex_str.trim())?;
        if bytes.len() != KEY_LEN {
            return Err(KeystoreError::InvalidKeyMaterial(format!(
                "KEK must be 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            )));
        }
        let mut kek = Zeroizing::new([0u8; KEY_LEN]);
        kek.copy_from_slice(&bytes);
        Ok(Self::RawKek(kek))
    }

    /// Loads key protection from standard `VTXORUN_*` environment variables.
    ///
    /// Resolution order:
    /// 1. `VTXORUN_KEY_ENCRYPTION_KEY_HEX` (64-hex 32-byte KEK)
    /// 2. `VTXORUN_KEY_ENCRYPTION_KEY_FILE` (file containing 64-hex or 32 raw bytes)
    /// 3. `VTXORUN_KMS_UNWRAP_CMD` (command that prints a 64-hex 32-byte KEK to stdout)
    /// 4. `VTXORUN_KEY_PASSPHRASE_FILE` (file containing passphrase; trailing `\r\n` trimmed)
    /// 5. `VTXORUN_KEY_PASSPHRASE` (passphrase string)
    pub fn from_env() -> Result<Option<Self>, KeystoreError> {
        if let Ok(hex) = std::env::var("VTXORUN_KEY_ENCRYPTION_KEY_HEX") {
            let trimmed = hex.trim();
            if !trimmed.is_empty() {
                return Ok(Some(Self::from_kek_hex(trimmed)?));
            }
        }
        if let Ok(path) = std::env::var("VTXORUN_KEY_ENCRYPTION_KEY_FILE") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let raw = Zeroizing::new(std::fs::read(trimmed)?);
                if raw.len() == KEY_LEN {
                    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
                    kek.copy_from_slice(&raw);
                    return Ok(Some(Self::RawKek(kek)));
                }
                let text = std::str::from_utf8(&raw).map_err(|_| {
                    KeystoreError::InvalidKeyMaterial(
                        "KEK file must be 32 raw bytes or UTF-8 64-char hex".to_string(),
                    )
                })?;
                return Ok(Some(Self::from_kek_hex(text)?));
            }
        }
        if let Ok(cmd) = std::env::var("VTXORUN_KMS_UNWRAP_CMD") {
            let trimmed = cmd.trim();
            if !trimmed.is_empty() {
                return Ok(Some(Self::from_kms_unwrap_cmd(trimmed)?));
            }
        }
        if let Ok(path) = std::env::var("VTXORUN_KEY_PASSPHRASE_FILE") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let contents = Zeroizing::new(std::fs::read_to_string(trimmed)?);
                let pass = contents.trim_end_matches(&['\r', '\n'][..]);
                return Ok(Some(Self::passphrase(pass.to_string())?));
            }
        }
        if let Ok(pass) = std::env::var("VTXORUN_KEY_PASSPHRASE") {
            if !pass.is_empty() {
                return Ok(Some(Self::passphrase(pass)?));
            }
        }
        Ok(None)
    }

    /// Executes an operator-supplied KMS/HSM unwrap command and parses its stdout as a 64-hex KEK.
    pub fn from_kms_unwrap_cmd(command: &str) -> Result<Self, KeystoreError> {
        #[cfg(unix)]
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .output()
            .map_err(|e| KeystoreError::KmsUnwrapFailed(format!("failed to spawn command: {e}")))?;
        #[cfg(not(unix))]
        let output = Command::new("cmd")
            .arg("/C")
            .arg(command)
            .output()
            .map_err(|e| KeystoreError::KmsUnwrapFailed(format!("failed to spawn command: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(KeystoreError::KmsUnwrapFailed(format!(
                "command exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        let stdout = Zeroizing::new(String::from_utf8(output.stdout).map_err(|_| {
            KeystoreError::KmsUnwrapFailed("unwrap command stdout was not valid UTF-8".to_string())
        })?);
        Self::from_kek_hex(stdout.trim()).map_err(|e| {
            KeystoreError::KmsUnwrapFailed(format!("unwrap command output invalid: {e}"))
        })
    }

    fn kdf_name(&self) -> &'static str {
        match self {
            Self::Passphrase { .. } => KDF_PBKDF2_SHA256,
            Self::RawKek(_) => KDF_HKDF_SHA256_KEK,
        }
    }

    fn derive_aead_key(
        &self,
        salt: &[u8],
        envelope_iterations: Option<u32>,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, KeystoreError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        match self {
            Self::Passphrase { secret, iterations } => {
                let iters = envelope_iterations.unwrap_or(*iterations);
                if iters == 0 {
                    return Err(KeystoreError::InvalidFormat(
                        "PBKDF2 iterations must be >= 1".to_string(),
                    ));
                }
                pbkdf2_hmac_sha256(secret.as_bytes(), salt, iters, &mut *key);
            }
            Self::RawKek(kek) => {
                let prk = hkdf_sha256_extract(salt, &kek[..]);
                hkdf_sha256_expand(&prk, b"vtxorun:keystore:v1:kek", &mut *key);
            }
        }
        Ok(key)
    }
}

/// Versioned ChaCha20-Poly1305 AEAD encrypted keystore envelope serialized on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeystore {
    pub version: u32,
    pub cipher: String,
    pub kdf: String,
    pub purpose: String,
    pub salt_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iterations: Option<u32>,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

impl EncryptedKeystore {
    /// Encrypts `plaintext` with ChaCha20-Poly1305 and AAD binding `purpose` + KDF.
    pub fn encrypt(
        purpose: &str,
        plaintext: &[u8],
        protection: &KeyProtection,
    ) -> Result<Self, KeystoreError> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let kdf = protection.kdf_name().to_string();
        let iterations = match protection {
            KeyProtection::Passphrase { iterations, .. } => Some(*iterations),
            KeyProtection::RawKek(_) => None,
        };
        let derived_key = protection.derive_aead_key(&salt, iterations)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&derived_key[..]));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = format!("vtxorun:keystore:v1:{purpose}:{kdf}");

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|e| KeystoreError::EncryptionFailed(e.to_string()))?;

        Ok(Self {
            version: KEYSTORE_VERSION,
            cipher: KEYSTORE_CIPHER.to_string(),
            kdf,
            purpose: purpose.to_string(),
            salt_hex: bytes_to_hex(&salt),
            iterations,
            nonce_hex: bytes_to_hex(&nonce_bytes),
            ciphertext_hex: bytes_to_hex(&ciphertext),
        })
    }

    /// Decrypts and authenticates the keystore envelope, verifying version, cipher, KDF, and purpose.
    pub fn decrypt(
        &self,
        expected_purpose: &str,
        protection: &KeyProtection,
    ) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
        if self.version != KEYSTORE_VERSION {
            return Err(KeystoreError::InvalidFormat(format!(
                "unsupported keystore version {}",
                self.version
            )));
        }
        if self.cipher != KEYSTORE_CIPHER {
            return Err(KeystoreError::InvalidFormat(format!(
                "unsupported keystore cipher '{}'",
                self.cipher
            )));
        }
        if self.purpose != expected_purpose {
            return Err(KeystoreError::PurposeMismatch {
                expected: expected_purpose.to_string(),
                actual: self.purpose.clone(),
            });
        }
        let expected_kdf = protection.kdf_name();
        if self.kdf != expected_kdf {
            return Err(KeystoreError::KdfMismatch {
                expected: expected_kdf.to_string(),
                actual: self.kdf.clone(),
            });
        }

        let salt = decode_hex_strict(&self.salt_hex)?;
        if salt.len() != SALT_LEN {
            return Err(KeystoreError::InvalidFormat(format!(
                "invalid salt length: expected {SALT_LEN}, got {}",
                salt.len()
            )));
        }
        let nonce_bytes = decode_hex_strict(&self.nonce_hex)?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(KeystoreError::InvalidFormat(format!(
                "invalid nonce length: expected {NONCE_LEN}, got {}",
                nonce_bytes.len()
            )));
        }
        let ciphertext = decode_hex_strict(&self.ciphertext_hex)?;

        let derived_key = protection.derive_aead_key(&salt, self.iterations)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&derived_key[..]));
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = format!("vtxorun:keystore:v1:{}:{}", self.purpose, self.kdf);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| KeystoreError::DecryptionFailed)?;

        Ok(Zeroizing::new(plaintext))
    }

    /// Atomically writes the JSON envelope to `path` with `0600` permissions on Unix.
    pub fn save_to_path(&self, path: &Path) -> Result<(), KeystoreError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| KeystoreError::EncryptionFailed(e.to_string()))?;
        write_private_file_atomic(path, &format!("{json}\n"))?;
        Ok(())
    }

    /// Loads a JSON keystore envelope from `path`.
    pub fn load_from_path(path: &Path) -> Result<Self, KeystoreError> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| KeystoreError::InvalidFormat(format!("malformed JSON keystore: {e}")))
    }
}

/// Decrypted signer private keys (`policy_sk` + `recovery_sk`) held exclusively by `vtxorun-signer`
/// (or an operator-configured local encrypted keystore).
#[derive(Clone)]
pub struct SignerKeyMaterial {
    policy_sk: SecretKey,
    recovery_sk: SecretKey,
}

impl std::fmt::Debug for SignerKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerKeyMaterial")
            .field("policy_pubkey", &self.policy_pubkey().to_string())
            .field("recovery_pubkey", &self.recovery_pubkey().to_string())
            .finish()
    }
}

#[derive(Serialize, Deserialize)]
struct SignerKeyMaterialJson {
    policy_sk_hex: String,
    recovery_sk_hex: String,
}

impl Drop for SignerKeyMaterialJson {
    fn drop(&mut self) {
        self.policy_sk_hex.zeroize();
        self.recovery_sk_hex.zeroize();
    }
}

impl SignerKeyMaterial {
    /// Constructs signer key material from explicit `SecretKey`s.
    pub fn new(policy_sk: SecretKey, recovery_sk: SecretKey) -> Self {
        Self {
            policy_sk,
            recovery_sk,
        }
    }

    /// Generates fresh cryptographically random `policy_sk` and `recovery_sk` using `OsRng`.
    pub fn generate() -> Self {
        let mut rng = OsRng;
        let policy_sk = SecretKey::new(&mut rng);
        let recovery_sk = SecretKey::new(&mut rng);
        Self {
            policy_sk,
            recovery_sk,
        }
    }

    pub fn policy_sk(&self) -> SecretKey {
        self.policy_sk
    }

    pub fn recovery_sk(&self) -> SecretKey {
        self.recovery_sk
    }

    pub fn policy_pubkey(&self) -> PublicKey {
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(&secp, &self.policy_sk)
    }

    pub fn recovery_pubkey(&self) -> PublicKey {
        let secp = Secp256k1::new();
        PublicKey::from_secret_key(&secp, &self.recovery_sk)
    }

    /// Encrypts and atomically saves the signer keys to `path` (`0600`).
    pub fn save_encrypted(
        &self,
        path: &Path,
        protection: &KeyProtection,
    ) -> Result<(), KeystoreError> {
        let payload = SignerKeyMaterialJson {
            policy_sk_hex: bytes_to_hex(&self.policy_sk.secret_bytes()),
            recovery_sk_hex: bytes_to_hex(&self.recovery_sk.secret_bytes()),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| KeystoreError::EncryptionFailed(e.to_string()))?,
        );
        let envelope = EncryptedKeystore::encrypt(PURPOSE_SIGNER_KEYS, &plaintext, protection)?;
        envelope.save_to_path(path)
    }

    /// Loads and decrypts signer keys from an encrypted keystore file.
    pub fn load_encrypted(
        path: &Path,
        protection: &KeyProtection,
    ) -> Result<Self, KeystoreError> {
        let envelope = EncryptedKeystore::load_from_path(path)?;
        let plaintext = envelope.decrypt(PURPOSE_SIGNER_KEYS, protection)?;
        let parsed: SignerKeyMaterialJson = serde_json::from_slice(&plaintext).map_err(|e| {
            KeystoreError::InvalidKeyMaterial(format!("invalid signer keystore JSON: {e}"))
        })?;
        let policy_bytes = Zeroizing::new(decode_hex_strict(&parsed.policy_sk_hex)?);
        let recovery_bytes = Zeroizing::new(decode_hex_strict(&parsed.recovery_sk_hex)?);
        let policy_sk = SecretKey::from_slice(&policy_bytes)
            .map_err(|e| KeystoreError::InvalidKeyMaterial(format!("invalid policy_sk: {e}")))?;
        let recovery_sk = SecretKey::from_slice(&recovery_bytes)
            .map_err(|e| KeystoreError::InvalidKeyMaterial(format!("invalid recovery_sk: {e}")))?;
        Ok(Self {
            policy_sk,
            recovery_sk,
        })
    }
}

/// Decrypted Bark master mnemonic material.
#[derive(Clone)]
pub struct MasterMnemonicMaterial {
    mnemonic: Zeroizing<String>,
}

impl std::fmt::Debug for MasterMnemonicMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterMnemonicMaterial(<redacted>)")
    }
}

#[derive(Serialize, Deserialize)]
struct MasterMnemonicJson {
    mnemonic: String,
}

impl Drop for MasterMnemonicJson {
    fn drop(&mut self) {
        self.mnemonic.zeroize();
    }
}

impl MasterMnemonicMaterial {
    pub fn new(mnemonic: impl Into<String>) -> Result<Self, KeystoreError> {
        let m = mnemonic.into();
        let trimmed = m.trim().to_string();
        if trimmed.is_empty() {
            return Err(KeystoreError::InvalidKeyMaterial(
                "mnemonic must not be empty".to_string(),
            ));
        }
        Ok(Self {
            mnemonic: Zeroizing::new(trimmed),
        })
    }

    pub fn as_str(&self) -> &str {
        self.mnemonic.as_str()
    }

    /// Encrypts and atomically saves the master mnemonic to `path` (`0600`).
    pub fn save_encrypted(
        &self,
        path: &Path,
        protection: &KeyProtection,
    ) -> Result<(), KeystoreError> {
        let payload = MasterMnemonicJson {
            mnemonic: self.mnemonic.as_str().to_string(),
        };
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| KeystoreError::EncryptionFailed(e.to_string()))?,
        );
        let envelope =
            EncryptedKeystore::encrypt(PURPOSE_MASTER_MNEMONIC, &plaintext, protection)?;
        envelope.save_to_path(path)
    }

    /// Loads and decrypts a master mnemonic from an encrypted keystore file.
    pub fn load_encrypted(
        path: &Path,
        protection: &KeyProtection,
    ) -> Result<Self, KeystoreError> {
        let envelope = EncryptedKeystore::load_from_path(path)?;
        let plaintext = envelope.decrypt(PURPOSE_MASTER_MNEMONIC, protection)?;
        let parsed: MasterMnemonicJson = serde_json::from_slice(&plaintext).map_err(|e| {
            KeystoreError::InvalidKeyMaterial(format!("invalid master mnemonic JSON: {e}"))
        })?;
        Self::new(parsed.mnemonic.as_str())
    }
}

fn decode_hex_strict(s: &str) -> Result<Vec<u8>, KeystoreError> {
    if s.len() % 2 != 0 {
        return Err(KeystoreError::InvalidFormat(
            "hex string has odd length".to_string(),
        ));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| KeystoreError::InvalidFormat("invalid hex digit".to_string()))?
            as u8;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| KeystoreError::InvalidFormat("invalid hex digit".to_string()))?
            as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Atomically writes `contents` to `path` with `0600` permissions on Unix.
pub fn write_private_file_atomic(path: &Path, contents: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let mut rand_suffix = [0u8; 8];
    OsRng.fill_bytes(&mut rand_suffix);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("keystore"),
        std::process::id(),
        bytes_to_hex(&rand_suffix)
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => Path::new(&tmp_name).to_path_buf(),
    };

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(file);

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_hmac_sha256_matches_standard_vectors() {
        // Test vectors from draft-josefsson-scrypt-kdf / RFC 7914 & standard PBKDF2-HMAC-SHA256
        let mut dk = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut dk);
        assert_eq!(
            bytes_to_hex(&dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );

        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut dk);
        assert_eq!(
            bytes_to_hex(&dk),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );

        pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut dk);
        assert_eq!(
            bytes_to_hex(&dk),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
    }

    #[test]
    fn signer_keystore_roundtrip_passphrase_and_raw_kek() {
        let dir = std::env::temp_dir().join(format!(
            "vtxorun-ks-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let keys = SignerKeyMaterial::generate();

        // 1. Passphrase protection (low iterations for fast unit test)
        let pass = KeyProtection::passphrase_with_iterations("super-secret-pass", 1000).unwrap();
        let ks_pass = dir.join("signer-pass.enc.json");
        keys.save_encrypted(&ks_pass, &pass).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&ks_pass).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Plaintext secret hex must never appear in the file on disk
        let raw_file = std::fs::read_to_string(&ks_pass).unwrap();
        assert!(!raw_file.contains(&bytes_to_hex(&keys.policy_sk().secret_bytes())));
        assert!(!raw_file.contains(&bytes_to_hex(&keys.recovery_sk().secret_bytes())));

        let loaded = SignerKeyMaterial::load_encrypted(&ks_pass, &pass).unwrap();
        assert_eq!(loaded.policy_sk(), keys.policy_sk());
        assert_eq!(loaded.recovery_sk(), keys.recovery_sk());

        // Wrong passphrase fails
        let wrong_pass = KeyProtection::passphrase_with_iterations("wrong-pass", 1000).unwrap();
        assert!(matches!(
            SignerKeyMaterial::load_encrypted(&ks_pass, &wrong_pass),
            Err(KeystoreError::DecryptionFailed)
        ));

        // 2. Raw 32-byte KEK protection (KMS/HSM unwrapped)
        let kek = KeyProtection::raw_kek([0xAB; 32]);
        let ks_kek = dir.join("signer-kek.enc.json");
        keys.save_encrypted(&ks_kek, &kek).unwrap();
        let loaded_kek = SignerKeyMaterial::load_encrypted(&ks_kek, &kek).unwrap();
        assert_eq!(loaded_kek.policy_sk(), keys.policy_sk());
        assert_eq!(loaded_kek.recovery_sk(), keys.recovery_sk());

        // Wrong KEK fails
        let wrong_kek = KeyProtection::raw_kek([0xCD; 32]);
        assert!(matches!(
            SignerKeyMaterial::load_encrypted(&ks_kek, &wrong_kek),
            Err(KeystoreError::DecryptionFailed)
        ));

        // Purpose swap attack fails (cannot load signer keystore as master mnemonic)
        assert!(matches!(
            MasterMnemonicMaterial::load_encrypted(&ks_kek, &kek),
            Err(KeystoreError::PurposeMismatch { .. })
        ));

        // Tampering with ciphertext fails authentication
        let mut env = EncryptedKeystore::load_from_path(&ks_kek).unwrap();
        let mut ct = decode_hex_strict(&env.ciphertext_hex).unwrap();
        ct[0] ^= 0xFF;
        env.ciphertext_hex = bytes_to_hex(&ct);
        assert!(matches!(
            env.decrypt(PURPOSE_SIGNER_KEYS, &kek),
            Err(KeystoreError::DecryptionFailed)
        ));

        // Tampering with purpose field fails AAD even if expected_purpose matches
        let mut env2 = EncryptedKeystore::load_from_path(&ks_kek).unwrap();
        env2.purpose = PURPOSE_MASTER_MNEMONIC.to_string();
        assert!(matches!(
            env2.decrypt(PURPOSE_MASTER_MNEMONIC, &kek),
            Err(KeystoreError::DecryptionFailed)
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn master_mnemonic_keystore_roundtrip_and_kms_unwrap_cmd() {
        let dir = std::env::temp_dir().join(format!(
            "vtxorun-mnemonic-ks-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let kek_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let prot = KeyProtection::from_kms_unwrap_cmd(&format!("printf '%s' '{kek_hex}'")).unwrap();

        let mat = MasterMnemonicMaterial::new(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let path = dir.join("master_mnemonic.enc.json");
        mat.save_encrypted(&path, &prot).unwrap();

        let disk = std::fs::read_to_string(&path).unwrap();
        assert!(!disk.contains("abandon"));

        let loaded = MasterMnemonicMaterial::load_encrypted(&path, &prot).unwrap();
        assert_eq!(loaded.as_str(), mat.as_str());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
