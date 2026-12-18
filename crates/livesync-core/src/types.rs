use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub use crate::chunking::{ChunkingAlgorithm, ChunkingConfig};
pub use crate::eden::EdenConfig;
pub use crate::hash::HashAlgorithm;

/// Settings for LiveSync client configuration.
#[derive(Debug, Clone)]
pub struct LiveSyncSettings {
    /// Hash algorithm for chunk ID generation.
    pub hash_algorithm: HashAlgorithm,
    /// Chunking configuration.
    pub chunking: ChunkingConfig,
    /// Eden incubation configuration.
    pub eden: EdenConfig,
}

impl Default for LiveSyncSettings {
    fn default() -> Self {
        Self {
            hash_algorithm: HashAlgorithm::XXHash64,
            chunking: ChunkingConfig::default(),
            eden: EdenConfig::default(),
        }
    }
}

impl LiveSyncSettings {
    /// Create settings for a specific chunking algorithm version.
    pub fn for_version(version: u32) -> Self {
        Self {
            hash_algorithm: HashAlgorithm::XXHash64,
            chunking: ChunkingConfig::for_algorithm(ChunkingAlgorithm::from_version(version)),
            eden: EdenConfig::default(),
        }
    }

    /// Create V1 settings (fixed 250KB chunks).
    pub fn v1() -> Self {
        Self::for_version(1)
    }

    /// Create V2 settings (fixed 64KB chunks).
    pub fn v2() -> Self {
        Self::for_version(2)
    }

    /// Create V3 settings (CDC chunking).
    pub fn v3() -> Self {
        Self::for_version(3)
    }

    /// Create V3 settings with Eden disabled (for compatibility testing).
    pub fn v3_no_eden() -> Self {
        Self {
            hash_algorithm: HashAlgorithm::XXHash64,
            chunking: ChunkingConfig::for_algorithm(ChunkingAlgorithm::V3RabinKarp),
            eden: EdenConfig::disabled(),
        }
    }

    /// Create settings from remote tweak values.
    pub fn from_tweak_values(tweaks: &TweakValues) -> Self {
        let hash_algorithm = HashAlgorithm::from_str(&tweaks.hash_alg);
        let chunking_algorithm = ChunkingAlgorithm::from_str(&tweaks.chunk_splitter_version);
        let chunking = ChunkingConfig::for_algorithm_with_custom_size(
            chunking_algorithm,
            tweaks.custom_chunk_size as u32,
        );

        let eden = if tweaks.use_eden {
            EdenConfig {
                max_chunks: tweaks.max_chunks_in_eden,
                max_total_size: tweaks.max_total_length_in_eden,
                max_age_ms: tweaks.max_age_in_eden as i64 * 1000, // Convert seconds to ms
                enabled: true,
            }
        } else {
            EdenConfig::disabled()
        };

        Self {
            hash_algorithm,
            chunking,
            eden,
        }
    }
}

/// Who could have written a note document, judged from its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteShape {
    /// A shape LiveSync itself writes: no `data` or `e_` on the note
    /// document and no Eden entries in the clear. Text (`plain`) or
    /// binary (`newnote`, base64 pieces).
    #[default]
    LiveSync,
    /// Exactly what this crate's earlier writer (commit 77dc3df) stored:
    /// type `newnote` with `data: ""` and `e_` on the note document, raw
    /// text in the pieces under E2EE (base64 without), Eden entries keyed
    /// by chunk ID. Its text is known and it can be rewritten.
    OldWriter,
    /// Marks LiveSync never writes, in a combination the old writer did not
    /// produce either. Its text is a best guess; it is never rewritten
    /// automatically.
    Unknown,
}

/// LiveSync note document (type: "newnote" or "plain")
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSyncNote {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "_rev", skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub data: String,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub size: i64,
    #[serde(rename = "type")]
    pub doc_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<String>,
    /// Encryption flag - if true, data is encrypted
    #[serde(rename = "e_", default, skip_serializing_if = "is_false")]
    pub encrypted: bool,
    /// Deleted flag - tombstone marker
    #[serde(default)]
    pub deleted: bool,
    /// Eden storage - newer LiveSync versions store content here
    #[serde(default)]
    pub eden: serde_json::Value,
    /// Set from the stored document when it is parsed (see
    /// `LiveSyncClient::note_shape`); decides how the pieces are read.
    #[serde(skip)]
    pub shape: NoteShape,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// LiveSync chunk document (type: "leaf")
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveSyncChunk {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(rename = "_rev", skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    #[serde(rename = "type")]
    pub doc_type: String,
    pub data: String,
    #[serde(rename = "e_", default)]
    pub encrypted: bool,
}

/// Sync parameters document containing PBKDF2 salt
#[derive(Debug, Clone, Deserialize)]
pub struct SyncParameters {
    #[serde(default)]
    pub pbkdf2salt: String,
    /// Protocol version (1 = legacy, 2 = advanced E2EE)
    #[serde(rename = "protocolVersion")]
    pub protocol_version: Option<u32>,
}

/// Remote tweak values that must match across devices.
/// Corresponds to LiveSync's TweakValuesShouldMatchedTemplate.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct TweakValues {
    #[serde(rename = "minimumChunkSize")]
    pub minimum_chunk_size: usize,
    #[serde(rename = "hashAlg")]
    pub hash_alg: String,
    #[serde(rename = "chunkSplitterVersion")]
    pub chunk_splitter_version: String,
    pub encrypt: Option<bool>,
    #[serde(rename = "usePathObfuscation")]
    pub use_path_obfuscation: Option<bool>,
    #[serde(rename = "useEden")]
    pub use_eden: bool,
    #[serde(rename = "maxChunksInEden")]
    pub max_chunks_in_eden: usize,
    #[serde(rename = "maxTotalLengthInEden")]
    pub max_total_length_in_eden: usize,
    #[serde(rename = "maxAgeInEden")]
    pub max_age_in_eden: usize,
    #[serde(rename = "customChunkSize")]
    pub custom_chunk_size: usize,
    /// IDs keep the path's case when true; LiveSync's default (false or
    /// absent) lowercases them.
    #[serde(rename = "handleFilenameCaseSensitive")]
    pub handle_filename_case_sensitive: Option<bool>,
    /// 0 or absent: `f:` IDs from the passphrase hash; 1: HMAC with a
    /// separate ID key.
    #[serde(rename = "idDerivationVersion")]
    pub id_derivation_version: Option<u64>,
    /// 0 or absent: paths as given; 1: NFC before deriving IDs.
    #[serde(rename = "pathNormalizationVersion")]
    pub path_normalization_version: Option<u64>,
    /// `v2` or absent: HKDF encryption with `/\:` path metadata; `""` (V1)
    /// and `forceV1` use the older scheme.
    #[serde(rename = "E2EEAlgorithm")]
    pub e2ee_algorithm: Option<String>,
}

/// Milestone document for device coordination.
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct MilestoneInfo {
    pub tweak_values: HashMap<String, TweakValues>,
    pub locked: bool,
    pub accepted_nodes: Vec<String>,
}

/// Unified remote settings combining sync parameters and tweak values.
#[derive(Debug, Clone)]
pub struct RemoteSettings {
    /// PBKDF2 salt for E2EE key derivation
    pub pbkdf2salt: String,
    /// Protocol version (1 = legacy, 2 = advanced E2EE)
    pub protocol_version: Option<u32>,
    /// Tweak values from milestone
    pub tweak_values: TweakValues,
    /// The milestone is locked: a device is rebuilding the remote database,
    /// and LiveSync stops every device it has not accepted from syncing.
    pub locked: bool,
}

/// Note metadata for listing
#[derive(Debug, Clone, Serialize)]
pub struct NoteListing {
    pub path: String,
    pub mtime: i64,
    /// Description from frontmatter, if present
    pub description: Option<String>,
    /// Document ID for direct lookup (needed when path is obfuscated)
    #[serde(skip)]
    pub doc_id: String,
}

/// One row of a changes feed: a document that changed, by ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub id: String,
    /// The document was removed (a CouchDB tombstone, not LiveSync's
    /// soft-delete flag, which arrives as an ordinary change).
    pub deleted: bool,
    /// The document's winning revision after the change (for a removal,
    /// the tombstone's), when the feed reports it.
    pub rev: Option<String>,
}

/// One page of a changes feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangesPage {
    pub results: Vec<Change>,
    /// Opaque sequence to pass as `since` for the next page.
    pub last_seq: String,
}

/// A note document decoded from its stored form: path decrypted, chunks
/// reassembled and content decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteDocument {
    pub id: String,
    /// The document revision this was decoded from.
    pub rev: Option<String>,
    pub path: String,
    /// Creation and modification times in milliseconds since the epoch.
    pub ctime: i64,
    pub mtime: i64,
    /// The size in bytes the document declares for the text.
    pub size: i64,
    /// Other live leaf revisions of the document (CouchDB's `_conflicts`),
    /// when it was fetched with them.
    pub conflicts: Vec<String>,
    /// LiveSync's soft-delete flag; such a note has no content.
    pub deleted: bool,
    /// Stored in a shape LiveSync itself never writes (`shape` is not
    /// [`NoteShape::LiveSync`]).
    pub legacy_shape: bool,
    pub shape: NoteShape,
    pub content: Option<String>,
}

/// Decrypted metadata from obfuscated path field
#[derive(Debug, Clone, Deserialize)]
pub struct DecryptedMeta {
    pub path: String,
    #[serde(default)]
    pub mtime: i64,
    #[serde(default)]
    pub ctime: i64,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub children: Vec<String>,
}

impl LiveSyncNote {
    /// Check if this is a chunk document (ID starts with "h:")
    pub fn is_chunk(id: &str) -> bool {
        id.starts_with("h:")
    }

    /// Check if this is an internal document
    pub fn is_internal(id: &str) -> bool {
        id.starts_with("i:") || id.starts_with("ix:") || id.starts_with("ps:")
    }

    /// Check if path is obfuscated (encrypted metadata)
    pub fn is_path_obfuscated(&self) -> bool {
        self.path.starts_with("/\\:")
    }
}
