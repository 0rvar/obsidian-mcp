//! Hash algorithms for LiveSync chunk ID generation.
//!
//! Implements compatibility with obsidian-livesync's hash algorithms:
//! - xxhash64 (default, recommended)
//! - xxhash32 (deprecated but still used; also LiveSync's fallback for any
//!   name it does not know)
//! - sha1
//! - mixed-purejs (octagonal-wheels `fallbackMixedHashEach`)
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
    /// octagonal-wheels' pure-JS `fallbackMixedHashEach` (`mixed-purejs`)
    MixedPureJs,
}

impl HashAlgorithm {
    /// Parse algorithm from string (as used in LiveSync settings). Like
    /// LiveSync's `HashManager`, a name it has no manager for (`xxhash32`
    /// among them) gets its fallback, xxhash32 over the string.
    pub fn from_str(s: &str) -> Self {
        match s {
            "" => HashAlgorithm::Legacy,
            "xxhash64" => HashAlgorithm::XXHash64,
            "sha1" => HashAlgorithm::Sha1,
            "mixed-purejs" => HashAlgorithm::MixedPureJs,
            _ => HashAlgorithm::XXHash32,
        }
    }

    /// Convert to string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            HashAlgorithm::Legacy => "",
            HashAlgorithm::XXHash32 => "xxhash32",
            HashAlgorithm::XXHash64 => "xxhash64",
            HashAlgorithm::Sha1 => "sha1",
            HashAlgorithm::MixedPureJs => "mixed-purejs",
        }
    }
}

/// Derive the hashed passphrase LiveSync mixes into chunk IDs
/// (livesync-commonlib `HashManagerCore.ts` `applyOptions`):
/// `fallbackMixedHashEach(SALT_OF_ID + prefix)` for the string and
/// `mixedHash(SALT_OF_ID + prefix, SEED_MURMURHASH)[0]` for the 32-bit
/// value, both from octagonal-wheels `hash/purejs`. They read the string
/// as UTF-16 code units, so a surrogate half left by the prefix cut is
/// hashed as it is.
pub fn derive_hashed_passphrase(passphrase: &str) -> (String, u32) {
    let units: Vec<u16> = passphrase.encode_utf16().collect();
    let using = units.len() * 3 / 4;
    let mut for_hash: Vec<u16> = SALT_OF_ID.encode_utf16().collect();
    for_hash.extend_from_slice(&units[..using]);
    let hashed_passphrase = fallback_mixed_hash_each(&for_hash);
    let hashed_passphrase_32 = mixed_hash(&for_hash, SEED_MURMURHASH, EPOCH_FNV1A).0;
    (hashed_passphrase, hashed_passphrase_32)
}

const EPOCH_FNV1A: u32 = 2_166_136_261;

/// JavaScript's ToInt32 of an integral number, as the bit pattern.
fn js_to_u32(x: f64) -> u32 {
    x.rem_euclid(4_294_967_296.0) as u32
}

/// octagonal-wheels `mixedHash`: a MurmurHash3-like hash and an FNV-1a
/// hash over UTF-16 code units, returning `[murmur >>> 0, fnv]`. One step
/// multiplies a 32-bit value by a 32-bit constant in floating point, which
/// rounds above 2^53; that rounding is reproduced.
fn mixed_hash(units: &[u16], seed: u32, fnv: u32) -> (u32, u32) {
    const C1: f64 = 0xcc9e_2d51u32 as f64;
    const C2: f64 = 0x1b87_3593u32 as f64;
    let mut h1 = seed;
    let mut fnv = fnv;
    for &unit in units {
        fnv ^= u32::from(unit);
        fnv = fnv.wrapping_mul(0x0100_0193);
        let k1 = js_to_u32(f64::from(unit) * C1).rotate_left(15);
        let k1 = js_to_u32(f64::from(k1 as i32) * C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    h1 ^= units.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    (h1, fnv)
}

/// octagonal-wheels `fallbackMixedHashEach`: `mixedHash` over the length
/// (in UTF-16 units) followed by the string, both results in base 36.
fn fallback_mixed_hash_each(units: &[u16]) -> String {
    let mut input: Vec<u16> = units.len().to_string().encode_utf16().collect();
    input.extend_from_slice(units);
    let (m, f) = mixed_hash(&input, 1, EPOCH_FNV1A);
    format!("{}{}", to_base36(m), to_base36(f))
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
        // JavaScript's `piece.length`: UTF-16 code units.
        let len = content.encode_utf16().count();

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
            // `(h32Raw(utf8) ^ hashedPassphrase32 ^ piece.length).toString(36)`:
            // JavaScript's `^` gives a signed 32-bit number, so half the IDs
            // start with a minus sign.
            HashAlgorithm::Legacy => {
                let raw_hash = xxh32::xxh32(content.as_bytes(), 0);
                let hash = raw_hash ^ self.hashed_passphrase_32.unwrap_or(0) ^ (len as u32);
                let signed = hash as i32;
                if signed < 0 {
                    format!("-{}", to_base36(signed.unsigned_abs()))
                } else {
                    to_base36(hash)
                }
            }
            // fallbackMixedHashEach(`${piece}${hashedPassphrase}${piece.length}`),
            // or with `-` in place of the passphrase without encryption
            // (`PureJSHashManager.ts`).
            HashAlgorithm::MixedPureJs => {
                let input = match &self.hashed_passphrase {
                    Some(hp) => format!("{content}{hp}{len}"),
                    None => format!("{content}-{len}"),
                };
                fallback_mixed_hash_each(&input.encode_utf16().collect::<Vec<u16>>())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            HashAlgorithm::from_str("mixed-purejs"),
            HashAlgorithm::MixedPureJs
        );
        // LiveSync's fallback manager for a name it does not know hashes
        // with xxhash32.
        assert_eq!(HashAlgorithm::from_str("unknown"), HashAlgorithm::XXHash32);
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
