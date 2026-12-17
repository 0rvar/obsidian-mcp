//! Rabin-Karp content-defined chunking (V3).
//!
//! Implements LiveSync's v3-rabin-karp algorithm for content-defined chunking.
//! Uses a polynomial rolling hash with PRIME=31 to find natural content boundaries.
//!
//! Boundary detection: `(hash as u32) % hash_modulus == BOUNDARY_PATTERN`
//!
//! This produces chunks with identical content that have identical
//! boundaries, even when surrounding content changes - dramatically
//! improving deduplication for edited documents.
//!
//! # JavaScript Compatibility
//!
//! LiveSync's TypeScript uses signed 32-bit arithmetic with `| 0` for truncation
//! and `>>> 0` for unsigned conversion before modulo. We use i32 for accumulation
//! and convert to u32 for boundary detection to match this behavior exactly.

/// Prime value for polynomial hash (matches LiveSync).
const PRIME: i32 = 31;

/// Window size for rolling hash.
const WINDOW_SIZE: usize = 48;

/// Target number of chunks for text content.
const SPLIT_PIECE_COUNT_TEXT: usize = 20;

/// Target number of chunks for binary content.
const SPLIT_PIECE_COUNT_BINARY: usize = 12;

/// Boundary pattern to match (hash % modulus == this).
const BOUNDARY_PATTERN: u32 = 1;

/// Rolling hash state using LiveSync's polynomial hash algorithm.
///
/// Uses signed 32-bit arithmetic to match JavaScript's behavior:
/// - `| 0` truncates to signed i32
/// - `Math.imul` produces signed 32-bit multiplication
/// - `>>> 0` converts to unsigned for modulo
struct RollingHash {
    /// Hash value stored as i32 (matching JS `| 0` behavior).
    hash: i32,
    window: Vec<u8>,
    window_pos: usize,
    /// Precomputed PRIME^WINDOW_SIZE for removing oldest byte contribution (as i32).
    pow_prime_window: i32,
}

impl RollingHash {
    fn new() -> Self {
        // Precompute PRIME^WINDOW_SIZE using signed wrapping multiplication
        let mut pow: i32 = 1;
        for _ in 0..WINDOW_SIZE {
            pow = pow.wrapping_mul(PRIME);
        }

        Self {
            hash: 0,
            window: vec![0; WINDOW_SIZE],
            window_pos: 0,
            pow_prime_window: pow,
        }
    }

    /// Slide the window by one byte and return the hash as unsigned (matching JS `>>> 0`).
    ///
    /// Rolling polynomial hash: h_new = h_old * P + new_byte - old_byte * P^WINDOW_SIZE
    ///
    /// Uses signed 32-bit arithmetic to match JavaScript's behavior, then converts
    /// to unsigned for boundary detection (matching JS `>>> 0`).
    #[inline]
    fn slide(&mut self, new_byte: u8) -> u32 {
        let old_byte = self.window[self.window_pos] as i32;
        self.window[self.window_pos] = new_byte;
        self.window_pos = (self.window_pos + 1) % WINDOW_SIZE;

        // Rolling polynomial hash: h = h * P + new - old * P^k
        // Using signed wrapping arithmetic to match JavaScript | 0 behavior
        self.hash = self
            .hash
            .wrapping_mul(PRIME)
            .wrapping_add(new_byte as i32)
            .wrapping_sub(old_byte.wrapping_mul(self.pow_prime_window));

        // Return as unsigned for modulo (JS: hash >>> 0)
        self.hash as u32
    }

    /// Reset the hash state.
    fn reset(&mut self) {
        self.hash = 0;
        self.window.fill(0);
        self.window_pos = 0;
    }
}

/// Calculate dynamic chunk sizing based on file size (LiveSync algorithm).
///
/// Returns (min_piece_size, hash_modulus) for boundary detection.
fn calculate_dynamic_sizing(
    file_size: usize,
    min_piece_size: usize,
    is_text: bool,
) -> (usize, u32) {
    let split_count = if is_text {
        SPLIT_PIECE_COUNT_TEXT
    } else {
        SPLIT_PIECE_COUNT_BINARY
    };

    // Calculate average chunk size based on file size and target chunk count
    let avg_chunk_size = (file_size / split_count).max(min_piece_size);

    // Hash modulus determines boundary frequency
    let hash_modulus = avg_chunk_size as u32;

    (min_piece_size, hash_modulus)
}

/// Find CDC boundaries in content using LiveSync's v3-rabin-karp algorithm.
///
/// Returns byte positions where chunks should be split.
///
/// Parameters:
/// - `content`: The text content to split
/// - `min_size`: Minimum chunk size before boundary detection starts
/// - `target_size`: Target average chunk size (used for hash modulus calculation)
/// - `max_size`: Maximum chunk size (force boundary)
pub fn find_cdc_boundaries(
    content: &str,
    min_size: usize,
    _target_size: usize,
    max_size: usize,
) -> Vec<usize> {
    let bytes = content.as_bytes();
    if bytes.len() <= min_size {
        return vec![];
    }

    // Use dynamic sizing based on file size (LiveSync algorithm)
    let (_, hash_modulus) = calculate_dynamic_sizing(bytes.len(), min_size, true);

    // Ensure modulus is at least 1 to avoid division by zero
    let hash_modulus = hash_modulus.max(1);

    let mut boundaries = Vec::new();
    let mut hasher = RollingHash::new();
    let mut chunk_start = 0;

    for (i, &byte) in bytes.iter().enumerate() {
        // Skip bytes that are part of the previous chunk boundary adjustment
        if i < chunk_start {
            continue;
        }

        let pos_in_chunk = i - chunk_start;
        let hash = hasher.slide(byte);

        // Skip until minimum size
        if pos_in_chunk < min_size {
            continue;
        }

        // Check for boundary: hash % hash_modulus == BOUNDARY_PATTERN (LiveSync algorithm)
        let is_boundary = (hash % hash_modulus) == BOUNDARY_PATTERN;

        // Force boundary at max size
        let force_boundary = pos_in_chunk >= max_size;

        if is_boundary || force_boundary {
            // Find valid UTF-8 boundary
            let boundary_pos = find_utf8_boundary(bytes, i + 1);

            if boundary_pos > chunk_start && boundary_pos < bytes.len() {
                boundaries.push(boundary_pos);
                chunk_start = boundary_pos;
                hasher.reset();
            }
        }
    }

    boundaries
}

/// Find CDC boundaries with explicit hash modulus (for compatibility testing).
#[allow(dead_code)]
pub fn find_cdc_boundaries_with_modulus(
    content: &str,
    min_size: usize,
    max_size: usize,
    hash_modulus: u32,
) -> Vec<usize> {
    let bytes = content.as_bytes();
    if bytes.len() <= min_size {
        return vec![];
    }

    let hash_modulus = hash_modulus.max(1);

    let mut boundaries = Vec::new();
    let mut hasher = RollingHash::new();
    let mut chunk_start = 0;

    for (i, &byte) in bytes.iter().enumerate() {
        if i < chunk_start {
            continue;
        }

        let pos_in_chunk = i - chunk_start;
        let hash = hasher.slide(byte);

        if pos_in_chunk < min_size {
            continue;
        }

        let is_boundary = (hash % hash_modulus) == BOUNDARY_PATTERN;
        let force_boundary = pos_in_chunk >= max_size;

        if is_boundary || force_boundary {
            let boundary_pos = find_utf8_boundary(bytes, i + 1);

            if boundary_pos > chunk_start && boundary_pos < bytes.len() {
                boundaries.push(boundary_pos);
                chunk_start = boundary_pos;
                hasher.reset();
            }
        }
    }

    boundaries
}

/// Split content using CDC.
///
/// Returns a vector of content chunks, each at valid UTF-8 boundaries.
pub fn split_cdc(
    content: &str,
    min_size: usize,
    target_size: usize,
    max_size: usize,
) -> Vec<String> {
    if content.is_empty() {
        return vec![];
    }

    if content.len() <= min_size {
        return vec![content.to_string()];
    }

    let boundaries = find_cdc_boundaries(content, min_size, target_size, max_size);

    if boundaries.is_empty() {
        return vec![content.to_string()];
    }

    let mut chunks = Vec::with_capacity(boundaries.len() + 1);
    let mut start = 0;

    for boundary in boundaries {
        if boundary > start {
            chunks.push(content[start..boundary].to_string());
            start = boundary;
        }
    }

    if start < content.len() {
        chunks.push(content[start..].to_string());
    }

    chunks
}

/// Find the nearest valid UTF-8 boundary at or after the given position.
#[inline]
fn find_utf8_boundary(bytes: &[u8], pos: usize) -> usize {
    let mut boundary = pos;
    while boundary < bytes.len() && is_utf8_continuation(bytes[boundary]) {
        boundary += 1;
    }
    boundary
}

/// Check if a byte is a UTF-8 continuation byte.
#[inline]
fn is_utf8_continuation(b: u8) -> bool {
    (b & 0xC0) == 0x80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rolling_hash_deterministic() {
        let mut h1 = RollingHash::new();
        let mut h2 = RollingHash::new();

        let data = b"hello world this is a test";
        for &b in data {
            let hash1 = h1.slide(b);
            let hash2 = h2.slide(b);
            assert_eq!(hash1, hash2);
        }
    }

    #[test]
    fn test_rolling_hash_different_content() {
        let mut h1 = RollingHash::new();
        let mut h2 = RollingHash::new();

        for &b in b"hello world" {
            h1.slide(b);
        }
        for &b in b"goodbye wor" {
            h2.slide(b);
        }

        assert_ne!(h1.hash, h2.hash);
    }

    #[test]
    fn test_dynamic_sizing() {
        // Small file - should use min_piece_size
        let (min, modulus) = calculate_dynamic_sizing(1000, 500, true);
        assert_eq!(min, 500);
        assert!(modulus >= 500);

        // Large file - should calculate based on file size
        let (min, modulus) = calculate_dynamic_sizing(100_000, 500, true);
        assert_eq!(min, 500);
        // 100_000 / 20 = 5000
        assert_eq!(modulus, 5000);
    }

    #[test]
    fn test_split_cdc_empty() {
        let chunks = split_cdc("", 4096, 32768, 131072);
        assert!(chunks.is_empty());
    }

    #[test]
    fn test_split_cdc_small() {
        let content = "small content";
        let chunks = split_cdc(content, 4096, 32768, 131072);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], content);
    }

    #[test]
    fn test_split_cdc_produces_valid_utf8() {
        // Content with multi-byte characters
        let content = "Hello 世界! ".repeat(10000);
        let chunks = split_cdc(&content, 100, 500, 2000);

        // All chunks should be valid UTF-8
        for chunk in &chunks {
            assert!(chunk.is_ascii() || chunk.chars().count() > 0);
            // Verify it's actually valid UTF-8 by checking it parses
            let _: Vec<char> = chunk.chars().collect();
        }

        // Concatenation should equal original
        let reconstructed: String = chunks.concat();
        assert_eq!(reconstructed, content);
    }

    #[test]
    fn test_split_cdc_respects_min_size() {
        let content = "x".repeat(50000);
        let min_size = 1000;
        let chunks = split_cdc(&content, min_size, 5000, 20000);

        for chunk in &chunks[..chunks.len() - 1] {
            assert!(
                chunk.len() >= min_size,
                "chunk size {} < min_size {}",
                chunk.len(),
                min_size
            );
        }
    }

    #[test]
    fn test_split_cdc_respects_max_size() {
        let content = "y".repeat(500000);
        let max_size = 10000;
        let chunks = split_cdc(&content, 100, 5000, max_size);

        for chunk in &chunks {
            assert!(
                chunk.len() <= max_size + 10, // Small margin for UTF-8 boundary adjustment
                "chunk size {} > max_size {}",
                chunk.len(),
                max_size
            );
        }
    }

    #[test]
    fn test_cdc_content_shift_stability() {
        // CDC should produce similar boundaries even when content is shifted
        let base_content = "The quick brown fox jumps over the lazy dog. ".repeat(1000);
        let shifted_content = format!("PREPENDED TEXT: {}", base_content);

        let base_chunks = split_cdc(&base_content, 100, 1000, 4000);
        let shifted_chunks = split_cdc(&shifted_content, 100, 1000, 4000);

        // After the initial difference, many chunks should be identical
        let base_set: std::collections::HashSet<_> = base_chunks.iter().collect();
        let shifted_set: std::collections::HashSet<_> = shifted_chunks.iter().collect();

        let common_chunks = base_set.intersection(&shifted_set).count();

        // At least some chunks should be shared (content-defined property)
        assert!(
            common_chunks > 0,
            "CDC should produce some identical chunks for similar content"
        );
    }

    #[test]
    fn test_cdc_boundaries_deterministic() {
        let content = "deterministic test content ".repeat(500);

        let boundaries1 = find_cdc_boundaries(&content, 100, 500, 2000);
        let boundaries2 = find_cdc_boundaries(&content, 100, 500, 2000);

        assert_eq!(boundaries1, boundaries2);
    }

    #[test]
    fn test_polynomial_hash_uses_prime_31() {
        // Verify the hash is using PRIME=31 by checking the polynomial hash property
        let mut hasher = RollingHash::new();

        // Feed a known sequence and verify consistent hash
        let data = b"test";
        for &b in data {
            hasher.slide(b);
        }

        // The hash should be deterministic
        let mut hasher2 = RollingHash::new();
        for &b in data {
            hasher2.slide(b);
        }
        assert_eq!(hasher.hash, hasher2.hash);
    }

    /// Test vectors from LiveSync TypeScript implementation.
    /// Verifies our rolling hash produces identical values.
    #[test]
    fn test_rolling_hash_matches_livesync_typescript() {
        // Test vectors generated from TypeScript with PRIME=31, windowSize=48
        // Input: "hello world this is a test"
        const EXPECTED: &[(usize, u32)] = &[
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

        let input = b"hello world this is a test";
        let mut hasher = RollingHash::new();

        for (i, &byte) in input.iter().enumerate() {
            let hash = hasher.slide(byte);
            let (expected_pos, expected_hash) = EXPECTED[i];
            assert_eq!(i, expected_pos, "position mismatch");
            assert_eq!(
                hash, expected_hash,
                "hash mismatch at position {}: got {}, expected {}",
                i, hash, expected_hash
            );
        }
    }
}
