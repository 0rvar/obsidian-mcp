//! Hash algorithms for LiveSync chunk ID generation.
//!
//! Implements compatibility with obsidian-livesync's hash algorithms:
//! - xxhash64 (default, recommended)
//! - xxhash32 (deprecated but still used)
//! - sha1
//! - legacy (xxhash32 raw with XOR)

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use sha1::{Digest as Sha1Digest, Sha1};
use xxhash_rust::{xxh32, xxh64};

const SALT_OF_ID: &str = "a83hrf7f\x03y7sa8g31";
const SEED_MURMURHASH: u32 = 0x12345678;

/// Hash algorithm used for chunk ID generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HashAlgorithm {
    /// Legacy algorithm using xxhash32 with XOR
    Legacy,
    /// XXHash32 (deprecated but still used)
    XXHash32,
    /// XXHash64 (default, recommended)
    #[default]
    XXHash64,
    /// SHA-1 with Base64 encoding
    Sha1,
}

impl HashAlgorithm {
    /// Parse algorithm from string (as used in LiveSync settings).
    pub fn from_str(s: &str) -> Self {
        match s {
            "" => HashAlgorithm::Legacy,
            "xxhash32" => HashAlgorithm::XXHash32,
            "xxhash64" => HashAlgorithm::XXHash64,
            "sha1" => HashAlgorithm::Sha1,
            _ => HashAlgorithm::XXHash64,
        }
    }

    /// Convert to string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            HashAlgorithm::Legacy => "",
            HashAlgorithm::XXHash32 => "xxhash32",
            HashAlgorithm::XXHash64 => "xxhash64",
            HashAlgorithm::Sha1 => "sha1",
        }
    }
}

/// The part of the passphrase LiveSync mixes into chunk IDs: the first
/// `~~((length / 4) * 3)` characters, counted in UTF-16 code units as
/// JavaScript strings are (livesync-commonlib `HashManagerCore.ts`
/// `applyOptions`: `passphrase.substring(0, usingLetters)`). A cut through
/// a surrogate pair leaves half of it, which becomes U+FFFD when encoded.
pub fn passphrase_prefix(passphrase: &str) -> String {
    let units: Vec<u16> = passphrase.encode_utf16().collect();
    let using = units.len() * 3 / 4;
    String::from_utf16_lossy(&units[..using])
}

/// Derive hashed passphrase for chunk ID computation.
///
/// Uses xxhash64 for the string hash and xxhash32 for the 32-bit hash.
/// Returns (hashed_passphrase, hashed_passphrase_32).
pub fn derive_hashed_passphrase(passphrase: &str) -> (String, u32) {
    let passphrase_for_hash = format!("{}{}", SALT_OF_ID, passphrase_prefix(passphrase));

    // Use xxhash64 for the string representation
    let hash64 = xxh64::xxh64(passphrase_for_hash.as_bytes(), 0);
    let hashed_passphrase = to_base36_u64(hash64);

    // Use xxhash32 for the 32-bit hash
    let hashed_passphrase_32 = xxh32::xxh32(passphrase_for_hash.as_bytes(), SEED_MURMURHASH);

    (hashed_passphrase, hashed_passphrase_32)
}

/// Convert u32 to base36 string.
fn to_base36(n: u32) -> String {
    if n == 0 {
        return "0".to_string();
    }

    const CHARS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut result = Vec::new();
    let mut num = n;

    while num > 0 {
        result.push(CHARS[(num % 36) as usize]);
        num /= 36;
    }

    result.reverse();
    String::from_utf8(result).unwrap()
}

/// Convert u64 to base36 string.
fn to_base36_u64(n: u64) -> String {
    if n == 0 {
        return "0".to_string();
    }

    const CHARS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut result = Vec::new();
    let mut num = n;

    while num > 0 {
        result.push(CHARS[(num % 36) as usize]);
        num /= 36;
    }

    result.reverse();
    String::from_utf8(result).unwrap()
}

/// Hash manager for computing chunk IDs with configurable algorithm.
pub struct HashManager {
    algorithm: HashAlgorithm,
    hashed_passphrase: Option<String>,
    hashed_passphrase_32: Option<u32>,
}

impl HashManager {
    /// Create a new hash manager.
    ///
    /// If passphrase is provided, encrypted chunk ID format will be used.
    pub fn new(algorithm: HashAlgorithm, passphrase: Option<&str>) -> Self {
        let (hashed_passphrase, hashed_passphrase_32) = if let Some(pass) = passphrase {
            let (hp, hp32) = derive_hashed_passphrase(pass);
            (Some(hp), Some(hp32))
        } else {
            (None, None)
        };

        Self {
            algorithm,
            hashed_passphrase,
            hashed_passphrase_32,
        }
    }

    /// Check if this manager uses encryption.
    pub fn is_encrypted(&self) -> bool {
        self.hashed_passphrase.is_some()
    }

    /// Compute chunk ID for the given content.
    ///
    /// Returns chunk ID in format `h:{hash}` or `h:+{hash}` (encrypted).
    pub fn compute_chunk_id(&self, content: &str) -> String {
        let hash = self.compute_hash(content);
        let prefix = if self.is_encrypted() { "h:+" } else { "h:" };
        format!("{}{}", prefix, hash)
    }

    /// Compute just the hash portion (without prefix).
    fn compute_hash(&self, content: &str) -> String {
        let len = content.len();

        match self.algorithm {
            HashAlgorithm::XXHash64 => {
                let input = if let Some(ref hp) = self.hashed_passphrase {
                    format!("{}-{}-{}", content, hp, len)
                } else {
                    format!("{}-{}", content, len)
                };
                let hash = xxh64::xxh64(input.as_bytes(), 0);
                to_base36_u64(hash)
            }
            HashAlgorithm::XXHash32 => {
                let input = if let Some(ref hp) = self.hashed_passphrase {
                    format!("{}-{}-{}", content, hp, len)
                } else {
                    format!("{}-{}", content, len)
                };
                let hash = xxh32::xxh32(input.as_bytes(), 0);
                to_base36(hash)
            }
            HashAlgorithm::Sha1 => {
                let input = if let Some(ref hp) = self.hashed_passphrase {
                    format!("{}-{}-{}", content, hp, len)
                } else {
                    format!("{}-{}", content, len)
                };
                let mut hasher = Sha1::new();
                hasher.update(input.as_bytes());
                BASE64.encode(hasher.finalize())
            }
            HashAlgorithm::Legacy => {
                let raw_hash = xxh32::xxh32(content.as_bytes(), 0);
                let hash = if let Some(hp32) = self.hashed_passphrase_32 {
                    raw_hash ^ hp32 ^ (len as u32)
                } else {
                    raw_hash ^ (len as u32)
                };
                to_base36(hash)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_prefix_counts_utf16_units_like_javascript() {
        // Expected values from `p.substring(0, ~~((p.length / 4) * 3))` in JS.
        for (passphrase, prefix) in [
            ("ééé", "éé"),
            ("abä", "ab"),
            ("pässwörd", "pässwö"),
            ("日本語のパス", "日本語の"),
            ("a😀bcdefg", "a😀bcd"),
            ("correct horse", "correct h"),
            ("abcdefg", "abcde"),
            ("😀😀", "😀\u{fffd}"),
            ("", ""),
        ] {
            assert_eq!(passphrase_prefix(passphrase), prefix, "{passphrase}");
        }
        // Never panics on a multi-byte character.
        let _ = derive_hashed_passphrase("ééé");
    }

    #[test]
    fn test_to_base36() {
        assert_eq!(to_base36(0), "0");
        assert_eq!(to_base36(35), "z");
        assert_eq!(to_base36(36), "10");
        assert_eq!(to_base36(100), "2s");
    }

    #[test]
    fn test_to_base36_u64() {
        assert_eq!(to_base36_u64(0), "0");
        assert_eq!(to_base36_u64(35), "z");
        assert_eq!(to_base36_u64(1234567890), "kf12oi");
        assert_eq!(to_base36_u64(0xFFFFFFFFFFFFFFFF), "3w5e11264sgsf");
    }

    #[test]
    fn test_xxhash64_basic() {
        let hash = xxh64::xxh64(b"test", 0);
        assert_eq!(hash, 5754696928334414137);
    }

    #[test]
    fn test_xxhash32_basic() {
        let hash = xxh32::xxh32(b"test", 0);
        assert_eq!(hash, 1042293711);
    }

    #[test]
    fn test_hash_manager_unencrypted() {
        let manager = HashManager::new(HashAlgorithm::XXHash64, None);
        assert!(!manager.is_encrypted());

        let chunk_id = manager.compute_chunk_id("test content");
        assert!(chunk_id.starts_with("h:"));
        assert!(!chunk_id.starts_with("h:+"));
    }

    #[test]
    fn test_hash_manager_encrypted() {
        let manager = HashManager::new(HashAlgorithm::XXHash64, Some("secret"));
        assert!(manager.is_encrypted());

        let chunk_id = manager.compute_chunk_id("test content");
        assert!(chunk_id.starts_with("h:+"));
    }

    #[test]
    fn test_hash_manager_deterministic() {
        let manager = HashManager::new(HashAlgorithm::XXHash64, None);
        let id1 = manager.compute_chunk_id("same content");
        let id2 = manager.compute_chunk_id("same content");
        assert_eq!(id1, id2);

        let id3 = manager.compute_chunk_id("different content");
        assert_ne!(id1, id3);
    }

    #[test]
    fn test_algorithm_from_str() {
        assert_eq!(HashAlgorithm::from_str(""), HashAlgorithm::Legacy);
        assert_eq!(HashAlgorithm::from_str("xxhash32"), HashAlgorithm::XXHash32);
        assert_eq!(HashAlgorithm::from_str("xxhash64"), HashAlgorithm::XXHash64);
        assert_eq!(HashAlgorithm::from_str("sha1"), HashAlgorithm::Sha1);
        assert_eq!(HashAlgorithm::from_str("unknown"), HashAlgorithm::XXHash64);
    }

    #[test]
    fn test_derive_hashed_passphrase() {
        let (hp, hp32) = derive_hashed_passphrase("testpassphrase");
        assert!(!hp.is_empty());
        assert!(hp32 != 0);

        // Same passphrase should give same result
        let (hp2, hp32_2) = derive_hashed_passphrase("testpassphrase");
        assert_eq!(hp, hp2);
        assert_eq!(hp32, hp32_2);

        // Different passphrase should give different result
        let (hp3, _) = derive_hashed_passphrase("differentpassphrase");
        assert_ne!(hp, hp3);
    }

    #[test]
    fn test_all_algorithms_produce_valid_chunk_ids() {
        for algorithm in [
            HashAlgorithm::XXHash64,
            HashAlgorithm::XXHash32,
            HashAlgorithm::Sha1,
            HashAlgorithm::Legacy,
        ] {
            let manager = HashManager::new(algorithm, None);
            let chunk_id = manager.compute_chunk_id("test content");
            assert!(chunk_id.starts_with("h:"), "algorithm {:?}", algorithm);
        }
    }
}
