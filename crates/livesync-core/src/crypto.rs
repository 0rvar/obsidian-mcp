use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

use crate::error::{LiveSyncError, Result};

const PBKDF2_ITERATIONS: u32 = 310_000;
const IV_LENGTH: usize = 12;
const HKDF_SALT_LENGTH: usize = 32;
const GCM_TAG_LENGTH: usize = 16;

/// HKDF format prefix
const HKDF_PREFIX: &str = "%=";

/// LiveSync crypto handler for E2EE
pub struct LiveSyncCrypto {
    master_key: [u8; 32],
}

impl LiveSyncCrypto {
    /// Create a new crypto handler with passphrase and PBKDF2 salt.
    ///
    /// The PBKDF2 derivation (310,000 rounds) is cached in the process for
    /// a few passphrase and salt pairs, so later clients for the same vault
    /// reuse the key.
    pub fn new(passphrase: &str, pbkdf2_salt: &[u8]) -> Result<Self> {
        use sha2::Digest;
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        static KEYS: OnceLock<Mutex<HashMap<[u8; 32], [u8; 32]>>> = OnceLock::new();

        let mut cache_key = Sha256::new();
        cache_key.update((passphrase.len() as u64).to_le_bytes());
        cache_key.update(passphrase.as_bytes());
        cache_key.update(pbkdf2_salt);
        let cache_key: [u8; 32] = cache_key.finalize().into();
        let keys = KEYS.get_or_init(Default::default);
        if let Some(master_key) = keys
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&cache_key)
        {
            return Ok(Self {
                master_key: *master_key,
            });
        }
        let mut master_key = [0u8; 32];
        pbkdf2_hmac::<Sha256>(
            passphrase.as_bytes(),
            pbkdf2_salt,
            PBKDF2_ITERATIONS,
            &mut master_key,
        );
        let mut keys = keys.lock().unwrap_or_else(|e| e.into_inner());
        // Bounded, so repeated attempts with wrong passphrases cannot grow it.
        if keys.len() >= 16 {
            keys.clear();
        }
        keys.insert(cache_key, master_key);
        Ok(Self { master_key })
    }

    /// Decrypt data, auto-detecting format (HKDF or V1)
    pub fn decrypt(&self, data: &str) -> Result<String> {
        if data.starts_with(HKDF_PREFIX) {
            self.decrypt_hkdf(&data[HKDF_PREFIX.len()..])
        } else if data.starts_with('[') && data.ends_with(']') {
            self.decrypt_v1(data)
        } else {
            // Maybe it's HKDF without prefix? Try it
            tracing::trace!("Trying HKDF without prefix");
            match self.decrypt_hkdf(data) {
                Ok(result) => Ok(result),
                Err(_) => Err(LiveSyncError::Decryption(
                    "Unknown encryption format".to_string(),
                )),
            }
        }
    }

    /// Decrypt HKDF format (V2)
    /// Format: base64([IV: 12][HKDF Salt: 32][Ciphertext][Tag: 16])
    fn decrypt_hkdf(&self, data: &str) -> Result<String> {
        let bytes = BASE64
            .decode(data)
            .map_err(|e| LiveSyncError::Encoding(e.to_string()))?;

        let min_len = IV_LENGTH + HKDF_SALT_LENGTH + GCM_TAG_LENGTH;
        if bytes.len() < min_len {
            return Err(LiveSyncError::Decryption(
                "Data too short for HKDF format".to_string(),
            ));
        }

        let iv = &bytes[..IV_LENGTH];
        let hkdf_salt = &bytes[IV_LENGTH..IV_LENGTH + HKDF_SALT_LENGTH];
        let ciphertext_with_tag = &bytes[IV_LENGTH + HKDF_SALT_LENGTH..];

        // Derive chunk key using HKDF
        let chunk_key = self.derive_chunk_key(hkdf_salt)?;

        // Decrypt
        let cipher = Aes256Gcm::new_from_slice(&chunk_key)
            .map_err(|e| LiveSyncError::Decryption(e.to_string()))?;

        let nonce = Nonce::from_slice(iv);
        let plaintext = cipher
            .decrypt(nonce, ciphertext_with_tag)
            .map_err(|e| LiveSyncError::Decryption(e.to_string()))?;

        String::from_utf8(plaintext).map_err(|e| LiveSyncError::Encoding(e.to_string()))
    }

    /// Decrypt V1 format (legacy)
    /// Format: ["<base64_ciphertext_with_tag>","<hex_iv_16bytes>","<hex_salt_16bytes>"]
    fn decrypt_v1(&self, _data: &str) -> Result<String> {
        Err(LiveSyncError::Decryption(
            "Legacy V1 encryption is unsupported".into(),
        ))
    }

    /// Encrypt with the LiveSync HKDF format.
    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        use aes_gcm::aead::OsRng;
        use rand::RngCore;

        // Generate random IV and HKDF salt
        let mut iv = [0u8; IV_LENGTH];
        let mut hkdf_salt = [0u8; HKDF_SALT_LENGTH];
        OsRng.fill_bytes(&mut iv);
        OsRng.fill_bytes(&mut hkdf_salt);

        // Derive chunk key
        let chunk_key = self.derive_chunk_key(&hkdf_salt)?;

        // Encrypt
        let cipher = Aes256Gcm::new_from_slice(&chunk_key)
            .map_err(|e| LiveSyncError::Encryption(e.to_string()))?;

        let nonce = Nonce::from_slice(&iv);
        let ciphertext_with_tag = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| LiveSyncError::Encryption(e.to_string()))?;

        // Combine: IV + HKDF Salt + Ciphertext + Tag
        let mut combined =
            Vec::with_capacity(IV_LENGTH + HKDF_SALT_LENGTH + ciphertext_with_tag.len());
        combined.extend_from_slice(&iv);
        combined.extend_from_slice(&hkdf_salt);
        combined.extend_from_slice(&ciphertext_with_tag);

        // Encode and add prefix
        Ok(format!("{}{}", HKDF_PREFIX, BASE64.encode(&combined)))
    }

    /// Derive chunk key from master key using HKDF
    fn derive_chunk_key(&self, hkdf_salt: &[u8]) -> Result<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(Some(hkdf_salt), &self.master_key);
        let mut chunk_key = [0u8; 32];
        hk.expand(b"", &mut chunk_key)
            .map_err(|e| LiveSyncError::Decryption(format!("HKDF expand failed: {}", e)))?;
        Ok(chunk_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let salt = [0u8; 32];
        let crypto = LiveSyncCrypto::new("test-passphrase", &salt).unwrap();

        let plaintext = "Hello, Obsidian!";
        let encrypted = crypto.encrypt(plaintext).unwrap();

        assert!(encrypted.starts_with(HKDF_PREFIX));

        let decrypted = crypto.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
