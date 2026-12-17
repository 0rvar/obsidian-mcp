//! LiveSync compatibility tests.
//!
//! Verifies our Rust implementation produces identical results to
//! obsidian-livesync's TypeScript implementation.

use livesync_core::chunking::{split_cdc, split_v2, split_v2_with_file_type, FileType};
use livesync_core::{obfuscated_doc_id, HashAlgorithm, HashManager};

/// Test vectors generated from LiveSync TypeScript implementation.
mod test_vectors {
    /// Rolling hash test vectors for "hello world this is a test"
    /// Generated from TypeScript with PRIME=31, windowSize=48
    pub const ROLLING_HASH_TEST: &[(usize, u32)] = &[
        (0, 104),
        (1, 3325),
        (2, 103183),
        (3, 3198781),
        (4, 99162322),
        (5, 3074032014),
        (6, 805712041),
        (7, 3502236902),
        (8, 1195161676),
        (9, 2690273696),
        (10, 1794106052),
        (11, 4077680092),
        (12, 1854031384),
        (13, 1640398160),
        (14, 3607702809),
        (15, 169637498),
        (16, 963795174),
        (17, 4107846723),
        (18, 2789196944),
        (19, 565759376),
        (20, 358671569),
        (21, 2528884079),
        (22, 1085995237),
        (23, 3601081376),
        (24, 4259340371),
        (25, 3190532737),
    ];

    /// Input string for rolling hash test
    pub const ROLLING_HASH_INPUT: &str = "hello world this is a test";

    /// Salt used for passphrase hashing
    pub const SALT_OF_ID: &str = "a83hrf7f\x03y7sa8g31";

    /// Known chunk IDs from TypeScript
    pub const CHUNK_ID_VECTORS: &[(&str, &str, &str)] = &[
        // (content, passphrase or "", expected_chunk_id)
        // TODO: Fill in from TypeScript with xxhash-wasm
    ];
}

// ============================================================================
// Hash Compatibility Tests
// ============================================================================

#[test]
fn test_salt_bytes_match_typescript() {
    // TypeScript: const SALT_OF_ID = "a83hrf7f\u0003y7sa8g31";
    // Rust: const SALT_OF_ID: &str = "a83hrf7f\x03y7sa8g31";
    let salt = test_vectors::SALT_OF_ID;
    let bytes = salt.as_bytes();

    // Verify the escape sequence produces the expected bytes
    // "a83hrf7f" (8) + "\x03" (1) + "y7sa8g31" (8) = 17 bytes
    assert_eq!(bytes.len(), 17, "salt should be 17 bytes");
    assert_eq!(bytes[8], 0x03, "\\x03 should be byte value 3");

    // Verify the full string
    assert_eq!(salt, "a83hrf7f\x03y7sa8g31");
}

#[test]
fn test_hash_manager_deterministic() {
    // Same passphrase should produce same hash results
    let manager1 = HashManager::new(HashAlgorithm::XXHash64, Some("testpassphrase"));
    let manager2 = HashManager::new(HashAlgorithm::XXHash64, Some("testpassphrase"));

    let id1 = manager1.compute_chunk_id("test content");
    let id2 = manager2.compute_chunk_id("test content");

    assert_eq!(id1, id2, "same passphrase should produce same chunk IDs");
}

#[test]
fn test_chunk_id_format() {
    // Unencrypted: h:{hash}
    let manager = HashManager::new(HashAlgorithm::XXHash64, None);
    let id = manager.compute_chunk_id("test content");
    assert!(id.starts_with("h:"), "unencrypted should start with h:");
    assert!(
        !id.starts_with("h:+"),
        "unencrypted should NOT have + prefix"
    );

    // Encrypted: h:+{hash}
    let manager_enc = HashManager::new(HashAlgorithm::XXHash64, Some("secret"));
    let id_enc = manager_enc.compute_chunk_id("test content");
    assert!(id_enc.starts_with("h:+"), "encrypted should start with h:+");
}

// ============================================================================
// V2 Chunking Compatibility Tests
// ============================================================================

#[test]
fn test_v2_basic_splitting() {
    let content = "line1\nline2\nline3\nline4\nline5\n";
    let chunks = split_v2(content, 15);

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);

    // V2 should split at newlines
    for chunk in &chunks[..chunks.len() - 1] {
        assert!(
            chunk.ends_with('\n'),
            "non-final chunks should end with newline"
        );
    }
}

#[test]
fn test_v2_markdown_code_blocks() {
    let content = r#"# Header

Some text before code.

```rust
fn main() {
    println!("Hello");
}
```

More text after code.
"#;

    let chunks = split_v2_with_file_type(content, 50, FileType::Markdown);

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);
}

#[test]
fn test_v2_json_delimiter() {
    let content = r#"{"key1":"value1","key2":"value2","key3":"value3"}"#;
    let chunks = split_v2_with_file_type(content, 20, FileType::Json);

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);
}

// ============================================================================
// V3 Rabin-Karp Compatibility Tests
// ============================================================================

#[test]
fn test_rabin_karp_deterministic() {
    let content = "The quick brown fox jumps over the lazy dog. ".repeat(100);

    let chunks1 = split_cdc(&content, 100, 500, 2000);
    let chunks2 = split_cdc(&content, 100, 500, 2000);

    assert_eq!(chunks1, chunks2, "CDC should be deterministic");
}

#[test]
fn test_rabin_karp_reconstruction() {
    let content = "Test content with various characters: αβγδ 日本語 🎉".repeat(500);

    let chunks = split_cdc(&content, 100, 500, 2000);

    // Verify all chunks are valid UTF-8
    for chunk in &chunks {
        assert!(chunk.chars().count() > 0, "chunk should be valid UTF-8");
    }

    // Verify reconstruction
    let reconstructed: String = chunks.concat();
    assert_eq!(reconstructed, content);
}

#[test]
fn test_rabin_karp_respects_min_size() {
    let content = "x".repeat(50000);
    let min_size = 500;

    let chunks = split_cdc(&content, min_size, 2000, 8000);

    // All chunks except possibly the last should be >= min_size
    for chunk in &chunks[..chunks.len().saturating_sub(1)] {
        assert!(
            chunk.len() >= min_size,
            "chunk {} < min_size {}",
            chunk.len(),
            min_size
        );
    }
}

#[test]
fn test_rabin_karp_respects_max_size() {
    let content = "y".repeat(100000);
    let max_size = 5000;

    let chunks = split_cdc(&content, 100, 2000, max_size);

    for chunk in &chunks {
        // Allow small margin for UTF-8 boundary adjustment
        assert!(
            chunk.len() <= max_size + 10,
            "chunk {} > max_size {}",
            chunk.len(),
            max_size
        );
    }
}

#[test]
fn test_rabin_karp_content_shift_stability() {
    // CDC property: similar content should produce some identical chunks
    let base_content = "The quick brown fox jumps over the lazy dog. ".repeat(1000);
    let shifted_content = format!("PREPENDED TEXT: {}", base_content);

    let base_chunks = split_cdc(&base_content, 100, 1000, 4000);
    let shifted_chunks = split_cdc(&shifted_content, 100, 1000, 4000);

    // Build sets of chunk contents
    let base_set: std::collections::HashSet<_> = base_chunks.iter().collect();
    let shifted_set: std::collections::HashSet<_> = shifted_chunks.iter().collect();

    let common_chunks = base_set.intersection(&shifted_set).count();

    // CDC should produce at least some identical chunks after resync
    assert!(
        common_chunks > 0,
        "CDC should produce some identical chunks for similar content"
    );
}

// ============================================================================
// Known Test Vectors (to be filled from TypeScript)
// ============================================================================

/// Test with known hash values from TypeScript implementation.
///
/// To generate these vectors, run in TypeScript:
/// ```typescript
/// const PRIME = 31;
/// const windowSize = 48;
/// let P_pow_w = 1;
/// for (let i = 0; i < windowSize - 1; i++) {
///     P_pow_w = Math.imul(P_pow_w, PRIME);
/// }
///
/// const input = new TextEncoder().encode("hello world this is a test");
/// let hash = 0;
/// const results = [];
/// for (let i = 0; i < input.length; i++) {
///     if (i >= windowSize) {
///         const oldByte = input[i - windowSize];
///         const oldByteTerm = Math.imul(oldByte, P_pow_w);
///         hash = (hash - oldByteTerm) | 0;
///         hash = Math.imul(hash, PRIME);
///         hash = (hash + input[i]) | 0;
///     } else {
///         hash = Math.imul(hash, PRIME);
///         hash = (hash + input[i]) | 0;
///     }
///     results.push([i, (hash >>> 0)]);
/// }
/// console.log(JSON.stringify(results));
/// ```
#[test]
#[ignore = "waiting for TypeScript test vectors"]
fn test_rolling_hash_matches_typescript() {
    // TODO: Once we have the TypeScript output, uncomment and verify
    // let expected = test_vectors::ROLLING_HASH_HELLO_WORLD;
    // ... compare with our implementation
}

/// Test chunk ID generation matches TypeScript.
///
/// To generate these vectors, run in TypeScript:
/// ```typescript
/// import { xxhash64 } from 'xxhash-wasm';
///
/// function toBase36(n: bigint): string {
///     return n.toString(36);
/// }
///
/// async function computeChunkId(content: string, passphrase?: string) {
///     const hasher = await xxhash64();
///     const len = content.length;
///     const input = passphrase
///         ? `${content}-${passphrase}-${len}`
///         : `${content}-${len}`;
///     const hash = hasher(input);
///     return `h:${passphrase ? '+' : ''}${toBase36(hash)}`;
/// }
/// ```
#[test]
#[ignore = "waiting for TypeScript test vectors"]
fn test_chunk_id_matches_typescript() {
    for (content, passphrase, expected_id) in test_vectors::CHUNK_ID_VECTORS {
        let pass = if passphrase.is_empty() {
            None
        } else {
            Some(*passphrase)
        };
        let manager = HashManager::new(HashAlgorithm::XXHash64, pass);
        let actual_id = manager.compute_chunk_id(content);
        assert_eq!(
            &actual_id, expected_id,
            "chunk ID mismatch for content {:?}",
            content
        );
    }
}

// ============================================================================
// Document ID (path2id) Compatibility Tests
// ============================================================================

/// Test that our obfuscated_doc_id matches Obsidian LiveSync's path2id_base.
///
/// Uses a test passphrase with pre-computed expected values.
/// The expected values were generated using Node.js:
///
/// ```javascript
/// const crypto = require('crypto');
/// const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
/// const passphrase = "test-passphrase-123";
/// const path = "Notes/My Document.md";
/// const hashed = sha256(passphrase);
/// const combined = `${hashed}:${path.toLowerCase()}`;
/// console.log(`f:${sha256(combined)}`);
/// ```
#[test]
fn test_obfuscated_doc_id_matches_obsidian() {
    let passphrase = "test-passphrase-123";

    // Test vectors generated with Node.js (matching Obsidian's algorithm)
    // Obsidian uses caseInsensitive=true, so paths are lowercased before hashing
    let test_cases = [
        (
            "Notes/My Document.md",
            "f:01bfbb95e0f9bc9f1e55f7b771d76574f08a9c17b8b382961057e4db13c72e6e",
        ),
        (
            "AI/TODO.md",
            "f:30656ab995f477fa4ae7afecbe3f2acf6647d1f513bbed49e796e2a907f16ea7",
        ),
        (
            "folder/Sub Folder/File.md",
            "f:eeb3f002aa0ff9efe314c764db9af4ad9aff788d3c299bdedf930214561e9729",
        ),
    ];

    for (path, expected) in test_cases {
        let computed = obfuscated_doc_id(passphrase, path);
        assert_eq!(
            computed, expected,
            "obfuscated_doc_id mismatch for path '{}'\nExpected: {}\nComputed: {}",
            path, expected, computed
        );
    }

    // Verify case insensitivity - uppercase path should produce same ID
    let lower = obfuscated_doc_id(passphrase, "Notes/My Document.md");
    let upper = obfuscated_doc_id(passphrase, "NOTES/MY DOCUMENT.MD");
    assert_eq!(lower, upper, "Should be case insensitive");
}

/// Test with real Obsidian vault data (requires LIVESYNC_TEST_PASSPHRASE env var).
#[test]
fn test_obfuscated_doc_id_real_vault() {
    let passphrase = match std::env::var("LIVESYNC_TEST_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            eprintln!("Skipping test: LIVESYNC_TEST_PASSPHRASE not set");
            return;
        }
    };

    // Real test case from Obsidian vault
    let path = "AI/Obsidian-created-TODOs.md";
    let expected_doc_id = "f:3fac9e23770b12d5f85b3f1182087f9c7fd51ecc3b615ada6c13460ce168bdd1";

    let computed_doc_id = obfuscated_doc_id(&passphrase, path);

    assert_eq!(
        computed_doc_id, expected_doc_id,
        "obfuscated_doc_id mismatch!\n\
         Path: {}\n\
         Expected (Obsidian): {}\n\
         Computed (Rust):     {}",
        path, expected_doc_id, computed_doc_id
    );
}
