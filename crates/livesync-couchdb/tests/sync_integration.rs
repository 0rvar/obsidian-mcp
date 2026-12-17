//! Integration tests for LiveSync CouchDB backend.
//!
//! Requires CouchDB running on localhost:5989 with:
//! - Database: livesync_test
//! - User: admin / password
//! - PBKDF2 salt document created
//!
//! Setup:
//!   cd crates/livesync-couchdb/test && ./setup.sh up
//!
//! Run tests:
//!   cargo test -p livesync-couchdb --features integration-tests --test sync_integration
//!
//! Cleanup:
//!   cd crates/livesync-couchdb/test && ./setup.sh down

use livesync_core::{
    ChunkingAlgorithm, ChunkingConfig, EdenConfig, HashAlgorithm, LiveSyncClient, LiveSyncSettings,
    SyncBackend,
};
use livesync_couchdb::CouchDbBackend;
use test_case::test_case;

const COUCHDB_URL: &str = "http://localhost:5989";
const COUCHDB_DB: &str = "livesync_test";
const COUCHDB_USER: &str = "admin";
const COUCHDB_PASSWORD: &str = "password";
const TEST_PASSPHRASE: &str = "test-passphrase-for-e2ee";
const FILTER_TAG: &str = "ai-visible";

/// Compute document ID for plaintext mode (base64 encoded path).
fn plaintext_doc_id(path: &str) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, path.as_bytes())
}

/// Compute document ID for encrypted mode (f: + SHA256 hash).
/// Matches Obsidian LiveSync's path2id_base function.
fn encrypted_doc_id(passphrase: &str, path: &str) -> String {
    use sha2::{Digest, Sha256};
    let hashed_passphrase = hex::encode(Sha256::digest(passphrase.as_bytes()));
    let combined = format!("{}:{}", hashed_passphrase, path);
    let doc_id_hash = hex::encode(Sha256::digest(combined.as_bytes()));
    format!("f:{}", doc_id_hash)
}

/// Compute the correct document ID based on encryption mode.
fn compute_doc_id(path: &str, encrypted: bool) -> String {
    if encrypted {
        encrypted_doc_id(TEST_PASSPHRASE, path)
    } else {
        plaintext_doc_id(path)
    }
}

/// Test context for managing backend and client lifecycle.
struct TestContext {
    client: LiveSyncClient<CouchDbBackend>,
    #[allow(dead_code)]
    backend: CouchDbBackend,
    test_prefix: String,
}

impl TestContext {
    /// Create a new test context.
    /// If encrypted is true, E2EE will be enabled with TEST_PASSPHRASE.
    async fn new(encrypted: bool) -> Self {
        let backend = CouchDbBackend::new(COUCHDB_URL, COUCHDB_DB, COUCHDB_USER, COUCHDB_PASSWORD)
            .await
            .expect("Failed to connect to CouchDB");

        let passphrase = if encrypted {
            Some(TEST_PASSPHRASE)
        } else {
            None
        };

        // These roundtrip tests share one database across encryption modes.
        let remote = backend
            .get_remote_settings()
            .await
            .expect("Remote settings");
        let settings = LiveSyncSettings::from_tweak_values(&remote.tweak_values);
        let client = LiveSyncClient::with_local_settings(
            backend,
            passphrase,
            Some(&remote.pbkdf2salt),
            settings,
        )
        .expect("Failed to create LiveSync client");

        // Create a second backend instance for direct access
        let backend = CouchDbBackend::new(COUCHDB_URL, COUCHDB_DB, COUCHDB_USER, COUCHDB_PASSWORD)
            .await
            .expect("Failed to connect to CouchDB");

        let test_prefix = format!(
            "test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        Self {
            client,
            backend,
            test_prefix,
        }
    }

    /// Generate a unique path for this test run.
    fn path(&self, name: &str) -> String {
        format!("{}/{}.md", self.test_prefix, name)
    }
}

/// Generate test note content with frontmatter.
fn test_note(name: &str, with_tag: bool) -> String {
    if with_tag {
        format!(
            "---\ntags: [{}]\n---\n# {}\n\nTest content for {}",
            FILTER_TAG, name, name
        )
    } else {
        format!(
            "---\ntags: [other-tag]\n---\n# {}\n\nTest content for {}",
            name, name
        )
    }
}

/// Generate content of a specific size with frontmatter.
fn generate_sized_content(size: usize, name: &str, encrypted: bool) -> String {
    let mode = if encrypted { "enc" } else { "plain" };
    let header = format!(
        "---\ntags: [{}]\n---\n# {} ({})\n\n",
        FILTER_TAG, name, mode
    );
    let remaining = size.saturating_sub(header.len());
    let padding: String = (0..remaining)
        .map(|i| ((i % 26) as u8 + b'a') as char)
        .collect();
    format!("{}{}", header, padding)
}

// ============================================================================
// Basic roundtrip tests
// ============================================================================

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_roundtrip_simple(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("roundtrip");
    let content = test_note("roundtrip", true);

    // Write note
    ctx.client
        .put_note(&path, &content)
        .await
        .expect("Failed to put note");

    // List notes to populate cache
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path),
        "Note should appear in listing"
    );

    // Read back
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(read_content, content, "Content should match");
}

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_list_notes(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;

    // Write multiple notes
    let paths: Vec<String> = (0..3).map(|i| ctx.path(&format!("list_{}", i))).collect();
    for path in &paths {
        let content = test_note(&format!("list_note_{}", path), true);
        ctx.client
            .put_note(path, &content)
            .await
            .expect("Failed to put note");
    }

    // List and verify
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    for path in &paths {
        assert!(
            notes.iter().any(|n| &n.path == path),
            "Note {} should appear in listing",
            path
        );
    }
}

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_update_note(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("update");

    // Initial write
    let content_v1 = test_note("update_v1", true);
    ctx.client
        .put_note(&path, &content_v1)
        .await
        .expect("Failed to put note v1");

    // Update
    let content_v2 = test_note("update_v2", true);
    ctx.client
        .put_note(&path, &content_v2)
        .await
        .expect("Failed to put note v2");

    // Verify updated content
    ctx.client.list_notes().await.expect("Failed to list notes");
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(read_content, content_v2, "Content should be updated");
}

// ============================================================================
// Listing tests
// ============================================================================

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_listing_ignores_tags(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;

    // Write notes with different tags - all notes are listed regardless of tags
    let path_with_tag = ctx.path("with_tag");
    let content_with_tag = test_note("with_tag", true);
    ctx.client
        .put_note(&path_with_tag, &content_with_tag)
        .await
        .expect("Failed to put note");

    let path_without_tag = ctx.path("without_tag");
    let content_without_tag = test_note("without_tag", false);
    ctx.client
        .put_note(&path_without_tag, &content_without_tag)
        .await
        .expect("Failed to put note");

    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path_with_tag),
        "Tagged note should appear"
    );
    assert!(
        notes.iter().any(|n| n.path == path_without_tag),
        "Untagged note should also appear"
    );
}

// ============================================================================
// Archive filtering tests
// ============================================================================

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_archive_listing(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;

    // Write note in archive folder
    let path_archive = format!("{}/archive/archived.md", ctx.test_prefix);
    let content_archive = test_note("archived", true);
    ctx.client
        .put_note(&path_archive, &content_archive)
        .await
        .expect("Failed to put note");

    // Write note not in archive folder
    let path_normal = ctx.path("normal");
    let content_normal = test_note("normal", true);
    ctx.client
        .put_note(&path_normal, &content_normal)
        .await
        .expect("Failed to put note");

    // Both paths are discoverable.
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path_normal),
        "Normal note should appear"
    );
    assert!(
        notes.iter().any(|n| n.path == path_archive),
        "Archive note should appear"
    );
}

// ============================================================================
// Edge cases
// ============================================================================

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_empty_content(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("empty");
    let content = "";

    // Write empty note
    ctx.client
        .put_note(&path, content)
        .await
        .expect("Failed to put empty note");

    // List notes - empty content should be handled gracefully
    let _ = ctx.client.list_notes().await.expect("Failed to list notes");
}

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_special_characters_in_content(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("special");
    let content = format!(
        "---\ntags: [{}]\n---\n# Special Characters\n\nUnicode: \u{1F600}\u{1F389}\nNewlines:\n\n\nTabs:\t\tEnd",
        FILTER_TAG
    );

    ctx.client
        .put_note(&path, &content)
        .await
        .expect("Failed to put note");
    ctx.client.list_notes().await.expect("Failed to list notes");
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(
        read_content, content,
        "Special characters should be preserved"
    );
}

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_get_nonexistent_note(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("nonexistent");

    // Need to list notes first to populate cache
    ctx.client.list_notes().await.expect("Failed to list notes");

    // Try to get non-existent note
    let result = ctx.client.get_note(&path).await;
    assert!(result.is_err(), "Getting non-existent note should fail");
}

// ============================================================================
// Chunking tests
// ============================================================================

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_large_file_chunking(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("large_chunked");

    // Create content larger than chunk threshold (using smaller threshold for testing)
    // Generate ~500KB of content which should result in multiple chunks
    // Include encryption mode in content to ensure unique chunks (avoids collision when tests run in parallel)
    let mode = if encrypted { "encrypted" } else { "plaintext" };
    let line = format!(
        "---\ntags: [{}]\n---\n# Large File ({})\n\n",
        FILTER_TAG, mode
    );
    let mut content = line.clone();
    for i in 0..10000 {
        content.push_str(&format!(
            "[{}] Line {} with some content to make it larger. Lorem ipsum dolor sit amet.\n",
            mode, i
        ));
    }

    // Use custom chunk size for testing (10KB chunks)
    ctx.client
        .put_note_with_chunk_size(&path, &content, 10 * 1024)
        .await
        .expect("Failed to put large note");

    // List notes to populate cache
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path),
        "Large note should appear in listing"
    );

    // Read back and verify content matches
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get large note");
    assert_eq!(
        read_content.len(),
        content.len(),
        "Content length should match"
    );
    assert_eq!(read_content, content, "Content should match exactly");
}

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_medium_file_no_chunking(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("medium_no_chunk");

    // Create content smaller than default chunk threshold (250KB)
    let content = format!(
        "---\ntags: [{}]\n---\n# Medium File\n\nThis is a medium-sized file that should not be chunked.\n{}",
        FILTER_TAG,
        "x".repeat(1000)
    );

    ctx.client
        .put_note(&path, &content)
        .await
        .expect("Failed to put medium note");

    // List notes to populate cache
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path),
        "Medium note should appear in listing"
    );

    // Read back and verify
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get medium note");
    assert_eq!(read_content, content, "Content should match");
}

// ============================================================================
// Path obfuscation tests
// ============================================================================

#[tokio::test]
async fn test_path_obfuscation_encrypted() {
    use livesync_core::SyncBackend;

    let ctx = TestContext::new(true).await;
    let path = ctx.path("obfuscated_path");
    let content = test_note("obfuscated", true);

    ctx.client
        .put_note(&path, &content)
        .await
        .expect("Failed to put note");

    // Directly fetch the document to verify path is obfuscated
    // Encrypted mode uses f: + SHA256 hash for doc ID
    let doc_id = encrypted_doc_id(TEST_PASSPHRASE, &path);
    let doc = ctx
        .backend
        .get_document(&doc_id)
        .await
        .expect("Failed to get document");

    // Check that the stored path is obfuscated (starts with /\:)
    let stored_path = doc
        .get("path")
        .and_then(|p| p.as_str())
        .expect("Document should have path");
    assert!(
        stored_path.starts_with("/\\:"),
        "Path should be obfuscated in encrypted mode"
    );

    // Verify doc_id has the correct prefix for Obsidian compatibility
    assert!(
        doc_id.starts_with("f:"),
        "Encrypted doc ID must start with f: for Obsidian compatibility"
    );

    // But we can still read the note via the client (which decrypts the path)
    ctx.client.list_notes().await.expect("Failed to list notes");
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(
        read_content, content,
        "Content should match despite path obfuscation"
    );
}

#[tokio::test]
async fn test_path_not_obfuscated_plaintext() {
    use livesync_core::SyncBackend;

    let ctx = TestContext::new(false).await;
    let path = ctx.path("plaintext_path");
    let content = test_note("plaintext", true);

    ctx.client
        .put_note(&path, &content)
        .await
        .expect("Failed to put note");

    // Directly fetch the document to verify path is NOT obfuscated
    // Plaintext mode uses base64 encoded path for doc ID
    let doc_id = plaintext_doc_id(&path);
    let doc = ctx
        .backend
        .get_document(&doc_id)
        .await
        .expect("Failed to get document");

    // Check that the stored path is the original path (not obfuscated)
    let stored_path = doc
        .get("path")
        .and_then(|p| p.as_str())
        .expect("Document should have path");
    assert_eq!(
        stored_path, path,
        "Path should not be obfuscated in plaintext mode"
    );
}

// ============================================================================
// File size parametrization tests
// ============================================================================

#[test_case(100, false ; "100B_plaintext")]
#[test_case(100, true ; "100B_encrypted")]
#[test_case(1_000, false ; "1KB_plaintext")]
#[test_case(1_000, true ; "1KB_encrypted")]
#[test_case(10_000, false ; "10KB_plaintext")]
#[test_case(10_000, true ; "10KB_encrypted")]
#[test_case(50_000, false ; "50KB_plaintext")]
#[test_case(50_000, true ; "50KB_encrypted")]
#[test_case(100_000, false ; "100KB_plaintext")]
#[test_case(100_000, true ; "100KB_encrypted")]
#[tokio::test]
async fn test_file_size_roundtrip(size: usize, encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path(&format!(
        "sized_{}_{}",
        size,
        if encrypted { "enc" } else { "plain" }
    ));
    let content = generate_sized_content(size, &format!("size_{}", size), encrypted);

    // Verify content is approximately the requested size
    assert!(
        content.len() >= size.saturating_sub(50),
        "Content should be close to requested size"
    );

    // Write note
    ctx.client
        .put_note(&path, &content)
        .await
        .expect("Failed to put note");

    // List notes to populate cache
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path),
        "Note should appear in listing"
    );

    // Read back and verify
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(
        read_content.len(),
        content.len(),
        "Content length should match"
    );
    assert_eq!(read_content, content, "Content should match exactly");
}

// ============================================================================
// mtime preservation tests
// ============================================================================

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_mtime_preservation(encrypted: bool) {
    let ctx = TestContext::new(encrypted).await;
    let path = ctx.path("mtime_test");
    let content_v1 = test_note("mtime_v1", true);

    // Write initial note
    ctx.client
        .put_note(&path, &content_v1)
        .await
        .expect("Failed to put note");

    // List notes and capture initial mtime
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    let note = notes
        .iter()
        .find(|n| n.path == path)
        .expect("Note should exist");
    let mtime_v1 = note.mtime;

    // Verify mtime is reasonable (within last minute = 60000ms)
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert!(
        (now - mtime_v1).abs() < 60_000,
        "mtime should be within last minute: now={}, mtime={}",
        now,
        mtime_v1
    );

    // Small delay to ensure mtime changes
    tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

    // Update note
    let content_v2 = test_note("mtime_v2", true);
    ctx.client
        .put_note(&path, &content_v2)
        .await
        .expect("Failed to put updated note");

    // List again and verify mtime increased
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    let note = notes
        .iter()
        .find(|n| n.path == path)
        .expect("Note should exist");
    let mtime_v2 = note.mtime;

    assert!(
        mtime_v2 >= mtime_v1,
        "mtime should increase or stay same after update: v1={}, v2={}",
        mtime_v1,
        mtime_v2
    );
}

// ============================================================================
// Chunk deduplication tests
// ============================================================================

#[tokio::test]
async fn test_chunk_deduplication() {
    use livesync_core::SyncBackend;

    let ctx = TestContext::new(false).await;
    let path = ctx.path("chunk_dedup");

    // Create content that will be chunked (using small chunk size)
    // Generate ~50KB content that will result in multiple chunks with 10KB chunk size
    let mut content = format!("---\ntags: [{}]\n---\n# Chunk Dedup Test\n\n", FILTER_TAG);
    for i in 0..1000 {
        content.push_str(&format!(
            "Line {} with content for chunk deduplication test.\n",
            i
        ));
    }

    // Write with small chunk size to force chunking
    ctx.client
        .put_note_with_chunk_size(&path, &content, 10 * 1024)
        .await
        .expect("Failed to put chunked note");

    // Get the note document to find chunk IDs (this is a plaintext test)
    let doc_id = plaintext_doc_id(&path);
    let doc = ctx
        .backend
        .get_document(&doc_id)
        .await
        .expect("Failed to get document");
    let children_v1: Vec<String> = doc
        .get("children")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let chunk_count_v1 = children_v1.len();
    assert!(
        chunk_count_v1 > 1,
        "Content should be split into multiple chunks: got {}",
        chunk_count_v1
    );

    // Make small edit at the end (only changes last chunk)
    let mut content_v2 = content.clone();
    content_v2.push_str("\n\nAppended content that only affects the last chunk.");

    // Write updated content
    ctx.client
        .put_note_with_chunk_size(&path, &content_v2, 10 * 1024)
        .await
        .expect("Failed to put updated chunked note");

    // Get the updated note document
    let doc_v2 = ctx
        .backend
        .get_document(&doc_id)
        .await
        .expect("Failed to get document v2");
    let children_v2: Vec<String> = doc_v2
        .get("children")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    // Count how many chunks are reused (same ID in both versions)
    let reused_chunks = children_v1
        .iter()
        .filter(|c| children_v2.contains(c))
        .count();

    // Most chunks should be reused (content-addressable storage)
    // We expect all but 1-2 chunks to be reused since we only appended at the end
    assert!(
        reused_chunks >= chunk_count_v1 - 2,
        "Most chunks should be reused: {} of {} reused",
        reused_chunks,
        chunk_count_v1
    );

    // Verify content is correct after update
    ctx.client.list_notes().await.expect("Failed to list notes");
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(
        read_content, content_v2,
        "Content should match after chunked update"
    );
}

// ============================================================================
// Local settings configuration tests
// ============================================================================

/// Test context that uses with_local_settings() for custom configuration.
struct LocalSettingsTestContext {
    client: LiveSyncClient<CouchDbBackend>,
    backend: CouchDbBackend,
    test_prefix: String,
    #[allow(dead_code)]
    pbkdf2salt: String,
}

impl LocalSettingsTestContext {
    /// Create a test context with custom settings.
    async fn new(settings: LiveSyncSettings, encrypted: bool) -> Self {
        let backend = CouchDbBackend::new(COUCHDB_URL, COUCHDB_DB, COUCHDB_USER, COUCHDB_PASSWORD)
            .await
            .expect("Failed to connect to CouchDB");

        // Fetch remote settings to get PBKDF2 salt
        let remote_settings = backend
            .get_remote_settings()
            .await
            .expect("Failed to get remote settings");

        let passphrase = if encrypted {
            Some(TEST_PASSPHRASE)
        } else {
            None
        };

        let pbkdf2salt = remote_settings.pbkdf2salt.clone();
        let salt_ref = if encrypted {
            Some(pbkdf2salt.as_str())
        } else {
            None
        };

        let client = LiveSyncClient::with_local_settings(backend, passphrase, salt_ref, settings)
            .expect("Failed to create LiveSync client with local settings");

        // Create a second backend instance for direct access
        let backend = CouchDbBackend::new(COUCHDB_URL, COUCHDB_DB, COUCHDB_USER, COUCHDB_PASSWORD)
            .await
            .expect("Failed to connect to CouchDB");

        let test_prefix = format!(
            "local_settings_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );

        Self {
            client,
            backend,
            test_prefix,
            pbkdf2salt,
        }
    }

    /// Generate a unique path for this test run.
    fn path(&self, name: &str) -> String {
        format!("{}/{}.md", self.test_prefix, name)
    }
}

// ============================================================================
// Chunking algorithm tests
// ============================================================================

#[test_case(ChunkingAlgorithm::V1, false ; "v1_plaintext")]
#[test_case(ChunkingAlgorithm::V1, true ; "v1_encrypted")]
#[test_case(ChunkingAlgorithm::V2, false ; "v2_plaintext")]
#[test_case(ChunkingAlgorithm::V2, true ; "v2_encrypted")]
#[test_case(ChunkingAlgorithm::V3RabinKarp, false ; "v3_rabin_karp_plaintext")]
#[test_case(ChunkingAlgorithm::V3RabinKarp, true ; "v3_rabin_karp_encrypted")]
#[tokio::test]
async fn test_chunking_algorithm(algorithm: ChunkingAlgorithm, encrypted: bool) {
    let mut config = ChunkingConfig::for_algorithm(algorithm);
    // Use small chunk size to force chunking for testing
    config.target_size = 5 * 1024;
    config.max_size = 10 * 1024;

    let settings = LiveSyncSettings {
        hash_algorithm: HashAlgorithm::XXHash64,
        chunking: config,
        eden: EdenConfig::disabled(),
    };

    let ctx = LocalSettingsTestContext::new(settings, encrypted).await;
    let path = ctx.path(&format!("chunking_{}", algorithm.as_str()));

    // Create content large enough to trigger chunking
    let mut content = format!(
        "---\ntags: [{}]\n---\n# Chunking Test: {}\n\n",
        FILTER_TAG,
        algorithm.as_str()
    );
    for i in 0..500 {
        content.push_str(&format!(
            "Line {} with content for {} chunking algorithm test.\n",
            i,
            algorithm.as_str()
        ));
    }

    // Write using custom config
    ctx.client
        .put_note_with_config(
            &path,
            &content,
            &ChunkingConfig {
                algorithm,
                target_size: 5 * 1024,
                max_size: 10 * 1024,
                min_size: 1024,
                use_segmenter: false,
            },
        )
        .await
        .expect("Failed to put note");

    // List and verify
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path),
        "Note with {} chunking should appear in listing",
        algorithm.as_str()
    );

    // Read back and verify content
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(
        read_content,
        content,
        "Content should match with {} chunking",
        algorithm.as_str()
    );
}

// ============================================================================
// Hash algorithm tests
// ============================================================================

#[test_case(HashAlgorithm::XXHash64, false ; "xxhash64_plaintext")]
#[test_case(HashAlgorithm::XXHash64, true ; "xxhash64_encrypted")]
#[test_case(HashAlgorithm::XXHash32, false ; "xxhash32_plaintext")]
#[test_case(HashAlgorithm::XXHash32, true ; "xxhash32_encrypted")]
#[test_case(HashAlgorithm::Sha1, false ; "sha1_plaintext")]
#[test_case(HashAlgorithm::Sha1, true ; "sha1_encrypted")]
#[tokio::test]
async fn test_hash_algorithm(algorithm: HashAlgorithm, encrypted: bool) {
    let settings = LiveSyncSettings {
        hash_algorithm: algorithm,
        chunking: ChunkingConfig {
            algorithm: ChunkingAlgorithm::V1,
            target_size: 5 * 1024,
            max_size: 10 * 1024,
            min_size: 1024,
            use_segmenter: false,
        },
        eden: EdenConfig::disabled(),
    };

    let ctx = LocalSettingsTestContext::new(settings, encrypted).await;
    let path = ctx.path(&format!("hash_{}", algorithm.as_str()));

    // Create content large enough to trigger chunking
    let mut content = format!(
        "---\ntags: [{}]\n---\n# Hash Test: {}\n\n",
        FILTER_TAG,
        algorithm.as_str()
    );
    for i in 0..500 {
        content.push_str(&format!(
            "Line {} with content for {} hash algorithm test.\n",
            i,
            algorithm.as_str()
        ));
    }

    // Write using custom config
    ctx.client
        .put_note_with_config(
            &path,
            &content,
            &ChunkingConfig {
                algorithm: ChunkingAlgorithm::V1,
                target_size: 5 * 1024,
                max_size: 10 * 1024,
                min_size: 1024,
                use_segmenter: false,
            },
        )
        .await
        .expect("Failed to put note");

    // Verify the note appears in listing
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path),
        "Note with {} hash should appear in listing",
        algorithm.as_str()
    );

    // Read back and verify content
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note");
    assert_eq!(
        read_content,
        content,
        "Content should match with {} hash",
        algorithm.as_str()
    );
}

// ============================================================================
// Eden storage tests
// ============================================================================

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_eden_enabled_chunks_in_listing(encrypted: bool) {
    // Configure Eden with very long max age so chunks stay incubating
    let settings = LiveSyncSettings {
        hash_algorithm: HashAlgorithm::XXHash64,
        chunking: ChunkingConfig {
            algorithm: ChunkingAlgorithm::V1,
            target_size: 5 * 1024,
            max_size: 10 * 1024,
            min_size: 1024,
            use_segmenter: false,
        },
        eden: EdenConfig {
            max_chunks: 100,
            max_total_size: 1024 * 1024, // 1MB
            max_age_ms: 60 * 60 * 1000,  // 1 hour - chunks will stay in Eden
            enabled: true,
        },
    };

    let ctx = LocalSettingsTestContext::new(settings, encrypted).await;
    let path = ctx.path("eden_incubating");

    // Create content large enough to trigger chunking
    let mut content = format!("---\ntags: [{}]\n---\n# Eden Test\n\n", FILTER_TAG);
    for i in 0..500 {
        content.push_str(&format!(
            "Line {} with content for Eden incubation test.\n",
            i
        ));
    }

    // Write with chunking - chunks should be stored in Eden
    ctx.client
        .put_note_with_config(
            &path,
            &content,
            &ChunkingConfig {
                algorithm: ChunkingAlgorithm::V1,
                target_size: 5 * 1024,
                max_size: 10 * 1024,
                min_size: 1024,
                use_segmenter: false,
            },
        )
        .await
        .expect("Failed to put note with Eden");

    // Verify the document has Eden storage with chunks
    let doc_id = compute_doc_id(&path, encrypted);
    let doc = ctx
        .backend
        .get_document(&doc_id)
        .await
        .expect("Failed to get document");

    let eden = doc.get("eden");
    assert!(
        eden.is_some() && !eden.unwrap().is_null(),
        "Document should have Eden storage"
    );

    // List notes - the note should appear even though chunks are in Eden
    let notes = ctx.client.list_notes().await.expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path),
        "Note with chunks in Eden should appear in listing (bug fix verification)"
    );

    // Read back content to verify Eden storage works
    let read_content = ctx
        .client
        .get_note(&path)
        .await
        .expect("Failed to get note with Eden chunks");
    assert_eq!(
        read_content, content,
        "Content should match when reading from Eden storage"
    );
}

#[test_case(false ; "plaintext")]
#[test_case(true ; "encrypted")]
#[tokio::test]
async fn test_eden_disabled_vs_enabled(encrypted: bool) {
    // Test with Eden disabled
    let settings_no_eden = LiveSyncSettings {
        hash_algorithm: HashAlgorithm::XXHash64,
        chunking: ChunkingConfig {
            algorithm: ChunkingAlgorithm::V1,
            target_size: 5 * 1024,
            max_size: 10 * 1024,
            min_size: 1024,
            use_segmenter: false,
        },
        eden: EdenConfig::disabled(),
    };

    let ctx_no_eden = LocalSettingsTestContext::new(settings_no_eden, encrypted).await;
    let path_no_eden = ctx_no_eden.path("no_eden");

    let mut content = format!("---\ntags: [{}]\n---\n# No Eden Test\n\n", FILTER_TAG);
    for i in 0..500 {
        content.push_str(&format!("Line {} with content for no-Eden test.\n", i));
    }

    ctx_no_eden
        .put_note_with_chunking(&path_no_eden, &content)
        .await;

    // Verify document has empty/null Eden
    let doc_id_no_eden = compute_doc_id(&path_no_eden, encrypted);
    let doc_no_eden = ctx_no_eden
        .backend
        .get_document(&doc_id_no_eden)
        .await
        .expect("Failed to get document");

    let eden_no_eden = doc_no_eden.get("eden");
    let has_eden_chunks = eden_no_eden
        .map(|e| {
            if e.is_null() {
                false
            } else if let Some(obj) = e.as_object() {
                !obj.is_empty()
            } else {
                false
            }
        })
        .unwrap_or(false);
    assert!(
        !has_eden_chunks,
        "Document should NOT have Eden chunks when Eden is disabled"
    );

    // Verify both still work
    let notes = ctx_no_eden
        .client
        .list_notes()
        .await
        .expect("Failed to list notes");
    assert!(
        notes.iter().any(|n| n.path == path_no_eden),
        "Note should appear in listing"
    );
}

impl LocalSettingsTestContext {
    /// Helper to put a note with chunking config matching the client settings.
    async fn put_note_with_chunking(&self, path: &str, content: &str) {
        self.client
            .put_note_with_config(
                path,
                content,
                &ChunkingConfig {
                    algorithm: ChunkingAlgorithm::V1,
                    target_size: 5 * 1024,
                    max_size: 10 * 1024,
                    min_size: 1024,
                    use_segmenter: false,
                },
            )
            .await
            .expect("Failed to put note");
    }
}
