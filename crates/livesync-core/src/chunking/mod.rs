//! Chunking algorithms for LiveSync content splitting.
//!
//! Implements compatibility with obsidian-livesync's chunking versions:
//! - Legacy (empty string): Fixed-size, deprecated
//! - V1: Fixed-size using customChunkSize setting
//! - V2: Splitting-limit-capped with delimiter-based splitting
//! - V2Segmenter: V2 with sentence boundary snapping
//! - V3RabinKarp: Content-defined chunking with polynomial hash

mod fixed;
mod rabin;

#[cfg(feature = "segmenter")]
mod segmenter;

pub use fixed::{split_fixed, split_v2, split_v2_with_file_type, FileType};
pub use rabin::split_cdc;

#[cfg(feature = "segmenter")]
pub use segmenter::snap_to_sentence_boundary;

/// LiveSync's MAX_DOC_SIZE_BIN constant (100KB in bytes).
pub const MAX_DOC_SIZE_BIN: usize = 102400;

/// Chunking algorithm version.
///
/// Matches obsidian-livesync's version strings exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChunkingAlgorithm {
    /// Legacy algorithm (empty string) - deprecated
    Legacy,
    /// V1: Fixed-size chunks using `pieceSize = MAX_DOC_SIZE_BIN * (customChunkSize + 1)`
    #[default]
    V1,
    /// V2: Splitting-limit-capped with delimiter-based splitting
    V2,
    /// V2 with sentence boundary snapping (requires segmenter feature)
    V2Segmenter,
    /// V3: Rabin-Karp content-defined chunking
    V3RabinKarp,
}

impl ChunkingAlgorithm {
    /// Parse algorithm from LiveSync version string.
    pub fn from_str(s: &str) -> Self {
        match s {
            "" => ChunkingAlgorithm::Legacy,
            "v1" => ChunkingAlgorithm::V1,
            "v2" => ChunkingAlgorithm::V2,
            "v2-segmenter" => ChunkingAlgorithm::V2Segmenter,
            "v3-rabin-karp" => ChunkingAlgorithm::V3RabinKarp,
            _ => ChunkingAlgorithm::V1, // Default fallback
        }
    }

    /// Convert to LiveSync version string.
    pub fn as_str(&self) -> &'static str {
        match self {
            ChunkingAlgorithm::Legacy => "",
            ChunkingAlgorithm::V1 => "v1",
            ChunkingAlgorithm::V2 => "v2",
            ChunkingAlgorithm::V2Segmenter => "v2-segmenter",
            ChunkingAlgorithm::V3RabinKarp => "v3-rabin-karp",
        }
    }

    /// Parse algorithm from version number (for backwards compatibility).
    pub fn from_version(v: u32) -> Self {
        match v {
            0 => ChunkingAlgorithm::Legacy,
            1 => ChunkingAlgorithm::V1,
            2 => ChunkingAlgorithm::V2,
            3 => ChunkingAlgorithm::V3RabinKarp,
            _ => ChunkingAlgorithm::V1,
        }
    }

    /// Get version number (for backwards compatibility).
    pub fn version(&self) -> u32 {
        match self {
            ChunkingAlgorithm::Legacy => 0,
            ChunkingAlgorithm::V1 => 1,
            ChunkingAlgorithm::V2 | ChunkingAlgorithm::V2Segmenter => 2,
            ChunkingAlgorithm::V3RabinKarp => 3,
        }
    }

    /// Get default chunk size for this algorithm.
    pub fn default_size(&self) -> usize {
        match self {
            ChunkingAlgorithm::Legacy | ChunkingAlgorithm::V1 => MAX_DOC_SIZE_BIN, // 100KB (customChunkSize=0)
            ChunkingAlgorithm::V2 | ChunkingAlgorithm::V2Segmenter => MAX_DOC_SIZE_BIN,
            ChunkingAlgorithm::V3RabinKarp => 32 * 1024, // 32KB average target
        }
    }
}

/// Configuration for chunking behavior.
#[derive(Debug, Clone)]
pub struct ChunkingConfig {
    /// Chunking algorithm to use.
    pub algorithm: ChunkingAlgorithm,
    /// Minimum chunk size (V3: minimum before boundary detection).
    pub min_size: usize,
    /// Target chunk size (V1/V2: fixed size, V3: average target).
    pub target_size: usize,
    /// Maximum chunk size (V3: force boundary).
    pub max_size: usize,
    /// Snap boundaries to sentence boundaries (requires `segmenter` feature).
    pub use_segmenter: bool,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self::for_algorithm(ChunkingAlgorithm::default())
    }
}

impl ChunkingConfig {
    /// Create config for a specific algorithm with default sizes.
    ///
    /// Uses `customChunkSize = 0` (default) for V1/V2.
    pub fn for_algorithm(algorithm: ChunkingAlgorithm) -> Self {
        Self::for_algorithm_with_custom_size(algorithm, 0)
    }

    /// Create config for a specific algorithm with custom chunk size multiplier.
    ///
    /// For V1/V2: `pieceSize = MAX_DOC_SIZE_BIN * (customChunkSize + 1)`
    pub fn for_algorithm_with_custom_size(
        algorithm: ChunkingAlgorithm,
        custom_chunk_size: u32,
    ) -> Self {
        let piece_size = MAX_DOC_SIZE_BIN * (custom_chunk_size as usize + 1);

        match algorithm {
            ChunkingAlgorithm::Legacy | ChunkingAlgorithm::V1 => Self {
                algorithm,
                min_size: 20,
                target_size: piece_size,
                max_size: piece_size,
                use_segmenter: false,
            },
            ChunkingAlgorithm::V2 => Self {
                algorithm,
                min_size: 20,
                target_size: piece_size,
                max_size: piece_size,
                use_segmenter: false,
            },
            ChunkingAlgorithm::V2Segmenter => Self {
                algorithm,
                min_size: 20,
                target_size: piece_size,
                max_size: piece_size,
                use_segmenter: true,
            },
            ChunkingAlgorithm::V3RabinKarp => Self {
                algorithm,
                min_size: 4 * 1024,     // 4KB minimum
                target_size: 32 * 1024, // 32KB average
                max_size: 128 * 1024,   // 128KB maximum
                use_segmenter: false,
            },
        }
    }

    /// Create V3 config with segmenter enabled.
    #[cfg(feature = "segmenter")]
    pub fn v3_with_segmenter() -> Self {
        Self {
            algorithm: ChunkingAlgorithm::V3RabinKarp,
            min_size: 4 * 1024,
            target_size: 32 * 1024,
            max_size: 128 * 1024,
            use_segmenter: true,
        }
    }
}

/// Split content into chunks according to the configuration.
///
/// Returns a vector of content chunks. Each chunk is guaranteed to be
/// at a valid UTF-8 boundary.
pub fn split_content(content: &str, config: &ChunkingConfig) -> Vec<String> {
    if content.is_empty() {
        return vec![];
    }

    if content.len() <= config.min_size {
        return vec![content.to_string()];
    }

    match config.algorithm {
        ChunkingAlgorithm::Legacy | ChunkingAlgorithm::V1 => {
            // V1/Legacy: Simple fixed-size chunking
            split_fixed(content, config.target_size)
        }
        ChunkingAlgorithm::V2 | ChunkingAlgorithm::V2Segmenter => {
            // V2: Splitting-limit-capped with delimiter-based splitting
            split_v2(content, config.target_size)
        }
        ChunkingAlgorithm::V3RabinKarp => {
            #[cfg(feature = "segmenter")]
            if config.use_segmenter {
                split_cdc_with_segmenter(content, config)
            } else {
                split_cdc(
                    content,
                    config.min_size,
                    config.target_size,
                    config.max_size,
                )
            }

            #[cfg(not(feature = "segmenter"))]
            split_cdc(
                content,
                config.min_size,
                config.target_size,
                config.max_size,
            )
        }
    }
}

/// Split content using CDC with sentence boundary snapping.
#[cfg(feature = "segmenter")]
fn split_cdc_with_segmenter(content: &str, config: &ChunkingConfig) -> Vec<String> {
    let raw_boundaries = rabin::find_cdc_boundaries(
        content,
        config.min_size,
        config.target_size,
        config.max_size,
    );

    let snapped_boundaries: Vec<usize> = raw_boundaries
        .into_iter()
        .map(|pos| snap_to_sentence_boundary(content, pos, config.min_size / 2))
        .collect();

    boundaries_to_chunks(content, &snapped_boundaries)
}

/// Convert boundary positions to chunk strings.
fn boundaries_to_chunks(content: &str, boundaries: &[usize]) -> Vec<String> {
    if boundaries.is_empty() {
        return vec![content.to_string()];
    }

    let mut chunks = Vec::with_capacity(boundaries.len() + 1);
    let mut start = 0;

    for &end in boundaries {
        if end > start && end <= content.len() {
            chunks.push(content[start..end].to_string());
            start = end;
        }
    }

    if start < content.len() {
        chunks.push(content[start..].to_string());
    }

    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_algorithm_from_str() {
        assert_eq!(ChunkingAlgorithm::from_str(""), ChunkingAlgorithm::Legacy);
        assert_eq!(ChunkingAlgorithm::from_str("v1"), ChunkingAlgorithm::V1);
        assert_eq!(ChunkingAlgorithm::from_str("v2"), ChunkingAlgorithm::V2);
        assert_eq!(
            ChunkingAlgorithm::from_str("v2-segmenter"),
            ChunkingAlgorithm::V2Segmenter
        );
        assert_eq!(
            ChunkingAlgorithm::from_str("v3-rabin-karp"),
            ChunkingAlgorithm::V3RabinKarp
        );
        assert_eq!(
            ChunkingAlgorithm::from_str("unknown"),
            ChunkingAlgorithm::V1
        );
    }

    #[test]
    fn test_algorithm_as_str() {
        assert_eq!(ChunkingAlgorithm::Legacy.as_str(), "");
        assert_eq!(ChunkingAlgorithm::V1.as_str(), "v1");
        assert_eq!(ChunkingAlgorithm::V2.as_str(), "v2");
        assert_eq!(ChunkingAlgorithm::V2Segmenter.as_str(), "v2-segmenter");
        assert_eq!(ChunkingAlgorithm::V3RabinKarp.as_str(), "v3-rabin-karp");
    }

    #[test]
    fn test_algorithm_versions() {
        assert_eq!(ChunkingAlgorithm::Legacy.version(), 0);
        assert_eq!(ChunkingAlgorithm::V1.version(), 1);
        assert_eq!(ChunkingAlgorithm::V2.version(), 2);
        assert_eq!(ChunkingAlgorithm::V2Segmenter.version(), 2);
        assert_eq!(ChunkingAlgorithm::V3RabinKarp.version(), 3);

        assert_eq!(
            ChunkingAlgorithm::from_version(0),
            ChunkingAlgorithm::Legacy
        );
        assert_eq!(ChunkingAlgorithm::from_version(1), ChunkingAlgorithm::V1);
        assert_eq!(ChunkingAlgorithm::from_version(2), ChunkingAlgorithm::V2);
        assert_eq!(
            ChunkingAlgorithm::from_version(3),
            ChunkingAlgorithm::V3RabinKarp
        );
        assert_eq!(ChunkingAlgorithm::from_version(99), ChunkingAlgorithm::V1);
    }

    #[test]
    fn test_default_sizes() {
        assert_eq!(ChunkingAlgorithm::Legacy.default_size(), MAX_DOC_SIZE_BIN);
        assert_eq!(ChunkingAlgorithm::V1.default_size(), MAX_DOC_SIZE_BIN);
        assert_eq!(ChunkingAlgorithm::V2.default_size(), MAX_DOC_SIZE_BIN);
        assert_eq!(ChunkingAlgorithm::V3RabinKarp.default_size(), 32 * 1024);
    }

    #[test]
    fn test_config_for_algorithm() {
        // V1 with default customChunkSize=0 -> 100KB
        let v1 = ChunkingConfig::for_algorithm(ChunkingAlgorithm::V1);
        assert_eq!(v1.target_size, MAX_DOC_SIZE_BIN);

        // V2 with default customChunkSize=0 -> 100KB
        let v2 = ChunkingConfig::for_algorithm(ChunkingAlgorithm::V2);
        assert_eq!(v2.target_size, MAX_DOC_SIZE_BIN);

        // V3 has its own sizing
        let v3 = ChunkingConfig::for_algorithm(ChunkingAlgorithm::V3RabinKarp);
        assert_eq!(v3.min_size, 4 * 1024);
        assert_eq!(v3.target_size, 32 * 1024);
        assert_eq!(v3.max_size, 128 * 1024);
    }

    #[test]
    fn test_config_with_custom_chunk_size() {
        // customChunkSize=0 -> 100KB
        let config = ChunkingConfig::for_algorithm_with_custom_size(ChunkingAlgorithm::V1, 0);
        assert_eq!(config.target_size, MAX_DOC_SIZE_BIN);

        // customChunkSize=1 -> 200KB
        let config = ChunkingConfig::for_algorithm_with_custom_size(ChunkingAlgorithm::V1, 1);
        assert_eq!(config.target_size, MAX_DOC_SIZE_BIN * 2);

        // customChunkSize=2 -> 300KB
        let config = ChunkingConfig::for_algorithm_with_custom_size(ChunkingAlgorithm::V1, 2);
        assert_eq!(config.target_size, MAX_DOC_SIZE_BIN * 3);
    }

    #[test]
    fn test_split_empty() {
        let config = ChunkingConfig::default();
        let chunks = split_content("", &config);
        assert!(chunks.is_empty());
    }

    #[test]
    fn test_split_small_content() {
        let config = ChunkingConfig::default();
        let content = "small";
        let chunks = split_content(content, &config);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], content);
    }
}
