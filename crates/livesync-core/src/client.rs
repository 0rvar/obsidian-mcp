use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::Instant;
use tracing::{debug, trace, warn};

use crate::backend::SyncBackend;
use crate::chunking::split_content;
use crate::crypto::LiveSyncCrypto;
use crate::eden::{EdenChunk, EdenManager, EdenStorage};
use crate::error::{LiveSyncError, Result};
use crate::frontmatter::{get_description, has_complete_frontmatter};
use crate::hash::HashManager;
use crate::types::{
    DecryptedMeta, LiveSyncChunk, LiveSyncNote, LiveSyncSettings, NoteDocument, NoteListing,
    RemoteSettings,
};

/// Obfuscated path prefix
const OBFUSCATED_PATH_PREFIX: &str = "/\\:";

/// Obfuscated document ID prefix - required for Obsidian to recognize encrypted entries
const OBFUSCATED_DOC_ID_PREFIX: &str = "f:";

/// Requirement checked against the revision used for a note write.
#[derive(Clone, Copy, Debug)]
pub enum WriteCondition<'a> {
    Any,
    MustNotExist,
    ContentHash(&'a str),
}

/// SHA-256 of the complete UTF-8 note content.
pub fn content_hash(content: &str) -> String {
    hex::encode(Sha256::digest(content.as_bytes()))
}

/// LiveSync client for accessing Obsidian notes.
///
/// Generic over the storage backend - use with CouchDbBackend or other implementations.
pub struct LiveSyncClient<B: SyncBackend> {
    backend: B,
    crypto: Option<LiveSyncCrypto>,
    /// Passphrase used for document ID obfuscation (stored separately from crypto for ID hashing)
    passphrase: Option<String>,
    hash_manager: HashManager,
    settings: LiveSyncSettings,
    eden_manager: EdenManager,
}

impl<B: SyncBackend> LiveSyncClient<B> {
    /// Create a new LiveSync client with default settings.
    ///
    /// If `passphrase` is provided, E2EE will be enabled and the PBKDF2 salt
    /// will be fetched from the sync parameters document.
    pub async fn new(backend: B, passphrase: Option<&str>) -> Result<Self> {
        // Fetch remote settings (sync params + tweak values)
        let remote_settings = backend
            .get_remote_settings()
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;

        Self::from_remote_settings(backend, passphrase, &remote_settings)
    }

    /// Create a new LiveSync client from pre-fetched remote settings.
    ///
    /// This is useful when you've already fetched remote settings and want
    /// to avoid the extra network call, or when testing.
    pub fn from_remote_settings(
        backend: B,
        passphrase: Option<&str>,
        remote_settings: &RemoteSettings,
    ) -> Result<Self> {
        let tweaks = &remote_settings.tweak_values;
        let encrypted = tweaks.encrypt.unwrap_or(passphrase.is_some());
        let obfuscated = tweaks.use_path_obfuscation.unwrap_or(encrypted);
        if remote_settings
            .protocol_version
            .is_some_and(|version| version != 2)
        {
            return Err(LiveSyncError::Encryption(
                "Unsupported remote protocol version".into(),
            ));
        }
        if encrypted != passphrase.is_some() {
            return Err(LiveSyncError::Encryption(
                "Configured passphrase does not match remote encryption settings".into(),
            ));
        }
        if passphrase == Some("") {
            return Err(LiveSyncError::Encryption(
                "Encryption passphrase is empty".into(),
            ));
        }
        if encrypted != obfuscated {
            return Err(LiveSyncError::Encryption(
                "Only plaintext without path obfuscation or encryption with path obfuscation is supported".into(),
            ));
        }
        let settings = LiveSyncSettings::from_tweak_values(&remote_settings.tweak_values);

        let crypto = if let Some(pass) = passphrase {
            if remote_settings.pbkdf2salt.is_empty() {
                return Err(LiveSyncError::MissingPbkdf2Salt);
            }

            let salt = BASE64
                .decode(&remote_settings.pbkdf2salt)
                .map_err(|e| LiveSyncError::Encoding(e.to_string()))?;

            Some(LiveSyncCrypto::new(pass, &salt)?)
        } else {
            None
        };

        let hash_manager = HashManager::new(settings.hash_algorithm, passphrase);
        let eden_manager = EdenManager::new(settings.eden.clone());

        Ok(Self {
            backend,
            crypto,
            passphrase: passphrase.map(String::from),
            hash_manager,
            settings,
            eden_manager,
        })
    }

    /// Create a LiveSync client with locally-provided settings.
    ///
    /// Does NOT fetch settings from remote - uses the provided settings directly.
    /// The backend is still used for document storage, but configuration comes
    /// from the `settings` parameter.
    ///
    /// `pbkdf2salt` must be provided (base64-encoded) if `passphrase` is Some.
    pub fn with_local_settings(
        backend: B,
        passphrase: Option<&str>,
        pbkdf2salt: Option<&str>,
        settings: LiveSyncSettings,
    ) -> Result<Self> {
        let crypto = if let Some(pass) = passphrase {
            let salt_b64 = pbkdf2salt.ok_or(LiveSyncError::MissingPbkdf2Salt)?;
            let salt = BASE64
                .decode(salt_b64)
                .map_err(|e| LiveSyncError::Encoding(e.to_string()))?;
            Some(LiveSyncCrypto::new(pass, &salt)?)
        } else {
            None
        };

        let hash_manager = HashManager::new(settings.hash_algorithm, passphrase);
        let eden_manager = EdenManager::new(settings.eden.clone());

        Ok(Self {
            backend,
            crypto,
            passphrase: passphrase.map(String::from),
            hash_manager,
            settings,
            eden_manager,
        })
    }

    /// The storage backend this client reads and writes.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// The document ID a note at `path` is stored under.
    pub fn doc_id(&self, path: &str) -> String {
        self.compute_doc_id(path)
    }

    /// Decode stored note documents (as fetched by ID or listed) into their
    /// paths and contents. Chunks not held in a document's Eden storage are
    /// fetched in one bulk request for the whole batch.
    ///
    /// Only notes whose decrypted path `want` accepts get their content
    /// decoded; the others come back with `content: None` and their chunks
    /// are never fetched, so attachments cost nothing.
    ///
    /// The outer error is a failed chunk fetch. Each inner result is one
    /// document: `None` for a document that is not a note (a chunk, an
    /// internal document, a tombstone), an error for one that could not be
    /// decoded (a missing chunk, a failed decryption).
    pub async fn decode_note_documents(
        &self,
        docs: &[serde_json::Value],
        want: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<Vec<Result<Option<NoteDocument>>>> {
        struct Pending {
            note: LiveSyncNote,
            path: String,
            mtime: i64,
            children: Vec<String>,
            decode: bool,
        }
        let mut pending = Vec::with_capacity(docs.len());
        let mut wanted: Vec<String> = Vec::new();
        for doc in docs {
            let is_note = matches!(
                doc.get("type").and_then(|v| v.as_str()),
                Some("newnote" | "plain")
            ) && doc.get("_deleted").and_then(|v| v.as_bool()) != Some(true);
            if !is_note {
                pending.push(Ok(None));
                continue;
            }
            let parsed = serde_json::from_value::<LiveSyncNote>(doc.clone())
                .map_err(LiveSyncError::from)
                .and_then(|note| {
                    let (path, mtime, children) = if note.is_path_obfuscated() {
                        let meta = self.decrypt_path_meta(&note.path)?;
                        (meta.path, meta.mtime, meta.children)
                    } else {
                        (note.path.clone(), note.mtime, note.children.clone())
                    };
                    Ok(Pending {
                        decode: !note.deleted && want(&path),
                        note,
                        path,
                        mtime,
                        children,
                    })
                });
            if let Ok(p) = &parsed {
                if p.decode {
                    let eden = EdenStorage::from_json(&p.note.eden);
                    wanted.extend(
                        p.children
                            .iter()
                            .filter(|id| eden.get_chunk(id).is_none())
                            .cloned(),
                    );
                }
            }
            pending.push(parsed.map(Some));
        }
        wanted.sort();
        wanted.dedup();
        let chunks = if wanted.is_empty() {
            HashMap::new()
        } else {
            self.bulk_get_chunk_data(&wanted).await?
        };
        Ok(pending
            .into_iter()
            .map(|entry| {
                let Some(p) = entry? else {
                    return Ok(None);
                };
                if !p.decode {
                    return Ok(Some(NoteDocument {
                        rev: p.note.rev,
                        id: p.note.id,
                        path: p.path,
                        mtime: p.mtime,
                        deleted: p.note.deleted,
                        content: None,
                    }));
                }
                let content = if p.children.is_empty() {
                    if p.note.data.is_empty() {
                        String::new()
                    } else {
                        self.decode_content(&p.note.data)?
                    }
                } else {
                    let eden = EdenStorage::from_json(&p.note.eden);
                    let mut combined = String::new();
                    for id in &p.children {
                        let data = match eden.get_chunk(id) {
                            Some(chunk) => &chunk.data,
                            None => chunks
                                .get(id)
                                .ok_or_else(|| LiveSyncError::MissingChunk(id.clone()))?,
                        };
                        combined.push_str(&self.decode_content(data)?);
                    }
                    combined
                };
                Ok(Some(NoteDocument {
                    rev: p.note.rev,
                    id: p.note.id,
                    path: p.path,
                    mtime: p.mtime,
                    deleted: false,
                    content: Some(content),
                }))
            })
            .collect())
    }

    /// Whether the configured passphrase decrypts `doc`: `None` when the
    /// client has no passphrase or the document holds nothing encrypted
    /// (an internal document, a plaintext note), so it proves nothing.
    pub fn check_passphrase(&self, doc: &serde_json::Value) -> Option<bool> {
        self.crypto.as_ref()?;
        let text = |key: &str| doc.get(key).and_then(|v| v.as_str()).unwrap_or("");
        match text("type") {
            "newnote" | "plain" if text("path").starts_with(OBFUSCATED_PATH_PREFIX) => {
                Some(self.decrypt_path_meta(text("path")).is_ok())
            }
            "leaf"
                if doc.get("e_").and_then(|v| v.as_bool()) == Some(true)
                    && !text("data").is_empty() =>
            {
                Some(self.decode_content(text("data")).is_ok())
            }
            _ => None,
        }
    }

    /// List all notes.
    pub async fn list_notes(&self) -> Result<Vec<NoteListing>> {
        let t0 = Instant::now();

        let docs = self
            .backend
            .list_note_documents()
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;

        debug!(
            "Backend query took {:?}, got {} docs",
            t0.elapsed(),
            docs.len()
        );

        // Phase 1: Parse docs and filter (no network)
        let mut candidates: Vec<(LiveSyncNote, String, i64)> = Vec::new(); // (note, display_path, mtime)
        let mut parse_errors = 0;

        for doc in docs {
            match serde_json::from_value::<LiveSyncNote>(doc.clone()) {
                Ok(note) => {
                    // For obfuscated paths, extract both path and mtime from encrypted metadata
                    let (display_path, mtime) = if note.is_path_obfuscated() {
                        match self.decrypt_path_meta(&note.path) {
                            Ok(meta) => (meta.path, meta.mtime),
                            Err(_) => (note.path.clone(), note.mtime),
                        }
                    } else {
                        (note.path.clone(), note.mtime)
                    };
                    candidates.push((note, display_path, mtime));
                }
                Err(e) => {
                    trace!(error = %e, "Failed to parse as LiveSyncNote");
                    parse_errors += 1;
                }
            }
        }

        debug!(
            "Parsing took {:?}, {} candidates",
            t0.elapsed(),
            candidates.len()
        );

        // Phase 2: Separate inline vs chunked, collect chunk IDs needed
        let mut inline_notes: Vec<(LiveSyncNote, String, i64)> = Vec::new(); // (note, display_path, mtime)
        let mut chunked_notes: Vec<(LiveSyncNote, String, i64, Vec<String>)> = Vec::new(); // (note, display_path, mtime, children)
        let mut chunk_ids_to_fetch: Vec<String> = Vec::new();

        for (note, display_path, mtime) in candidates {
            let children = self.get_note_children(&note)?;
            if children.is_empty() {
                inline_notes.push((note, display_path, mtime));
            } else {
                chunk_ids_to_fetch.push(children[0].clone()); // bulk-fetch first chunk
                chunked_notes.push((note, display_path, mtime, children));
            }
        }

        // Phase 3: Bulk fetch all first chunks in one request
        let chunks_map = if !chunk_ids_to_fetch.is_empty() {
            self.bulk_get_chunk_data(&chunk_ids_to_fetch).await?
        } else {
            HashMap::new()
        };
        debug!(
            "Bulk fetch took {:?}, got {} chunks",
            t0.elapsed(),
            chunks_map.len()
        );

        // Phase 4: Decode content to extract descriptions
        let mut notes = Vec::new();
        let mut decrypt_errors = 0;

        // Process inline notes
        for (note, display_path, mtime) in inline_notes {
            let description = if note.data.is_empty() {
                None
            } else {
                match self.decode_content(&note.data) {
                    Ok(content) => get_description(&content),
                    Err(_) => {
                        decrypt_errors += 1;
                        continue;
                    }
                }
            };
            #[cfg(debug_assertions)]
            {
                let computed_id = self.compute_doc_id(&display_path);
                if note.id != computed_id {
                    tracing::warn!(
                        path = %display_path,
                        stored_id = %note.id,
                        expected_id = %computed_id,
                        "Document ID mismatch - possible orphan or old format"
                    );
                }
            }
            notes.push(NoteListing {
                path: display_path,
                mtime,
                description,
                doc_id: note.id,
            });
        }

        // Process chunked notes - check Eden storage first, then fall back to backend.
        // Read multiple chunks if needed to get complete frontmatter for the description.
        for (note, display_path, mtime, children) in chunked_notes {
            let eden_storage = EdenStorage::from_json(&note.eden);

            // Accumulate content until we have complete frontmatter (or no frontmatter)
            let mut content = String::new();
            let mut had_error = false;

            for chunk_id in &children {
                let chunk_data = eden_storage
                    .get_chunk(chunk_id.as_str())
                    .map(|c| c.data.clone())
                    .or_else(|| chunks_map.get(chunk_id.as_str()).cloned());

                let data = if let Some(d) = chunk_data {
                    d
                } else {
                    // Need to fetch this chunk from backend
                    match self.get_chunk(chunk_id.as_str()).await {
                        Ok(chunk) => chunk.data,
                        Err(_) => {
                            had_error = true;
                            break;
                        }
                    }
                };

                match self.decode_content(&data) {
                    Ok(chunk_content) => content.push_str(&chunk_content),
                    Err(_) => {
                        had_error = true;
                        break;
                    }
                }

                // Stop once we have enough to extract the description:
                // - No frontmatter (doesn't start with ---), or
                // - Complete frontmatter (has closing ---)
                if !content.starts_with("---") || has_complete_frontmatter(&content) {
                    break;
                }
            }

            if had_error || content.is_empty() {
                decrypt_errors += 1;
                continue;
            }

            trace!(
                path = %display_path,
                content_len = content.len(),
                "Extracting description from chunked note"
            );
            #[cfg(debug_assertions)]
            {
                let computed_id = self.compute_doc_id(&display_path);
                if note.id != computed_id {
                    tracing::warn!(
                        path = %display_path,
                        stored_id = %note.id,
                        expected_id = %computed_id,
                        "Document ID mismatch - possible orphan or old format"
                    );
                }
            }
            notes.push(NoteListing {
                path: display_path,
                mtime,
                description: get_description(&content),
                doc_id: note.id,
            });
        }

        debug!(
            elapsed = ?t0.elapsed(),
            found = notes.len(),
            decrypt_errors,
            parse_errors,
            "list_notes complete"
        );

        Ok(notes)
    }

    /// Get a note by path.
    pub async fn get_note(&self, path: &str) -> Result<String> {
        let doc_id = self.compute_doc_id(path);

        let doc = self
            .backend
            .get_document(&doc_id)
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;

        let note: LiveSyncNote = serde_json::from_value(doc)?;
        if note.deleted {
            return Err(LiveSyncError::NoteNotFound(path.to_string()));
        }
        self.get_note_content(&note).await
    }

    /// Create or update a note using configured chunking algorithm.
    ///
    /// Handles:
    /// - Encryption of content when E2EE is enabled
    /// - Path obfuscation (encrypting metadata in path field) when E2EE is enabled
    /// - Chunking using the configured algorithm (V1/V2 fixed-size or V3 CDC)
    /// - Eden incubation for new chunks when enabled
    pub async fn put_note(&self, path: &str, content: &str) -> Result<()> {
        self.put_note_conditional(path, content, WriteCondition::Any)
            .await
    }

    /// Write only if the fetched revision satisfies the condition.
    /// CouchDB rejects a concurrent revision change instead of overwriting it.
    pub async fn put_note_conditional(
        &self,
        path: &str,
        content: &str,
        condition: WriteCondition<'_>,
    ) -> Result<()> {
        self.put_note_conditional_rev(path, content, condition)
            .await
            .map(drop)
    }

    /// [`Self::put_note_conditional`], returning the note document's new
    /// revision when the backend reports it.
    pub async fn put_note_conditional_rev(
        &self,
        path: &str,
        content: &str,
        condition: WriteCondition<'_>,
    ) -> Result<Option<String>> {
        let doc_id = self.compute_doc_id(path);

        let now = chrono::Utc::now().timestamp_millis();
        let content_size = content.len() as i64;
        let encrypted = self.crypto.is_some();

        // Get existing document for revision and Eden state
        let (existing_rev, existing_eden) = match self.backend.get_document(&doc_id).await {
            Ok(doc) => {
                if matches!(condition, WriteCondition::MustNotExist) {
                    return Err(LiveSyncError::PreconditionFailed(
                        "Note already exists".into(),
                    ));
                }
                let rev = doc.get("_rev").and_then(|v| v.as_str()).map(String::from);
                if matches!(condition, WriteCondition::ContentHash(_))
                    && rev.as_deref().unwrap_or("").is_empty()
                {
                    return Err(LiveSyncError::PreconditionFailed(
                        "Existing note has no revision".into(),
                    ));
                }
                if let WriteCondition::ContentHash(expected) = condition {
                    let note: LiveSyncNote = serde_json::from_value(doc.clone())?;
                    if note.deleted {
                        return Err(LiveSyncError::PreconditionFailed("Note was deleted".into()));
                    }
                    let current = self.get_note_content(&note).await?;
                    if content_hash(&current) != expected {
                        return Err(LiveSyncError::PreconditionFailed(
                            "Note changed; read it again before writing".into(),
                        ));
                    }
                }
                let eden = doc
                    .get("eden")
                    .map(|v| EdenStorage::from_json(v))
                    .unwrap_or_default();

                // Debug: log the existing document's stored size vs our new size
                if let Ok(existing_note) = serde_json::from_value::<LiveSyncNote>(doc.clone()) {
                    let existing_size = if existing_note.is_path_obfuscated() {
                        self.decrypt_path_meta(&existing_note.path)
                            .map(|meta| meta.size)
                            .unwrap_or(existing_note.size)
                    } else {
                        existing_note.size
                    };
                    if existing_size != 0 && existing_size != content_size {
                        debug!(
                            path = %path,
                            doc_id = %doc_id,
                            existing_size,
                            new_content_size = content_size,
                            diff = content_size - existing_size,
                            "put_note: size changed (content was modified)"
                        );
                    }
                }

                (rev, eden)
            }
            Err(error) if B::is_not_found(&error) => {
                if matches!(condition, WriteCondition::ContentHash(_)) {
                    return Err(LiveSyncError::PreconditionFailed(
                        "Note does not exist".into(),
                    ));
                }
                (None, EdenStorage::new())
            }
            Err(error) => return Err(LiveSyncError::Backend(Box::new(error))),
        };

        // Split content using configured chunking algorithm
        let chunks = split_content(content, &self.settings.chunking);

        // Verify chunking preserves total size (sanity check for debugging)
        let total_chunk_size: usize = chunks.iter().map(|c| c.len()).sum();
        if total_chunk_size != content.len() {
            warn!(
                path = %path,
                content_len = content.len(),
                total_chunk_size,
                num_chunks = chunks.len(),
                "Chunking size mismatch! This will cause Obsidian corruption errors"
            );
        }

        // Check if content needs chunking (more than one chunk)
        // For encrypted documents, ALWAYS use chunking even for single chunks.
        // Reason: Obsidian's transform only decrypts data in "leaf" type documents (chunks),
        // not in "newnote" type documents. If we store encrypted inline data in a "newnote",
        // Obsidian will see the encrypted string size vs the decrypted metadata size and
        // report corruption. By always using a chunk, the data lives in a "leaf" document
        // which gets properly decrypted.
        let needs_chunking = chunks.len() > 1 || encrypted;

        if needs_chunking {
            let mut chunk_ids = Vec::with_capacity(chunks.len());
            let mut eden_storage = existing_eden;

            for chunk_content in chunks {
                let chunk_id = self.hash_manager.compute_chunk_id(&chunk_content);

                // Check if this chunk should go to Eden or be stored immediately
                if self.eden_manager.is_enabled() && !eden_storage.contains(&chunk_id) {
                    // Check if chunk already exists in storage
                    let chunk_exists = self
                        .backend
                        .get_document_rev(&chunk_id)
                        .await
                        .map_err(|e| LiveSyncError::Backend(Box::new(e)))?
                        .is_some();

                    if !chunk_exists {
                        // New chunk - add to Eden for incubation
                        let encoded_data = self.encode_content(&chunk_content)?;
                        let eden_chunk = EdenChunk::new(encoded_data, now);
                        self.eden_manager.add_chunk(
                            &mut eden_storage,
                            chunk_id.clone(),
                            eden_chunk,
                            now,
                        );
                    }
                }

                // Graduate old chunks from Eden
                let graduating = self.eden_manager.find_graduating_chunks(&eden_storage, now);
                for grad_id in &graduating {
                    if let Some(eden_chunk) = eden_storage.get_chunk(grad_id) {
                        // Store graduated chunk to backend
                        self.store_chunk_with_data(grad_id, &eden_chunk.data)
                            .await?;
                    }
                    self.eden_manager.graduate_chunk(&mut eden_storage, grad_id);
                }

                // Ensure chunk is available (either in Eden or stored)
                if eden_storage.get_chunk(&chunk_id).is_none() {
                    self.store_chunk(&chunk_content).await?;
                }

                chunk_ids.push(chunk_id);
            }

            // Create the parent document
            let (stored_path, mtime, ctime, size, children) = if encrypted {
                let obfuscated = self.obfuscate_path(path, now, now, content_size, &chunk_ids)?;
                (obfuscated, 0i64, 0i64, 0i64, Vec::<String>::new())
            } else {
                (path.to_string(), now, now, content_size, chunk_ids)
            };

            let mut note = serde_json::json!({
                "_id": doc_id,
                "path": stored_path,
                "data": "",
                "mtime": mtime,
                "ctime": ctime,
                "size": size,
                "type": "newnote",
                "children": children,
                "e_": encrypted,
                "eden": eden_storage.to_json(),
            });
            if let Some(rev) = &existing_rev {
                note["_rev"] = serde_json::json!(rev);
            }

            self.backend
                .put_document_rev(&doc_id, existing_rev.as_deref(), note)
                .await
                .map_err(|e| LiveSyncError::Backend(Box::new(e)))
        } else {
            // Single chunk - encode content inline
            let data = self.encode_content(content)?;

            // Create document with obfuscated path if encrypted
            let (stored_path, mtime, ctime, size) = if encrypted {
                let obfuscated = self.obfuscate_path(path, now, now, content_size, &[])?;
                (obfuscated, 0i64, 0i64, 0i64)
            } else {
                (path.to_string(), now, now, content_size)
            };

            let mut note = serde_json::json!({
                "_id": doc_id,
                "path": stored_path,
                "data": data,
                "mtime": mtime,
                "ctime": ctime,
                "size": size,
                "type": "newnote",
                "children": [],
                "e_": encrypted,
            });
            if let Some(rev) = &existing_rev {
                note["_rev"] = serde_json::json!(rev);
            }

            self.backend
                .put_document_rev(&doc_id, existing_rev.as_deref(), note)
                .await
                .map_err(|e| LiveSyncError::Backend(Box::new(e)))
        }
    }

    /// Create or update a note with a custom chunk size (for testing).
    ///
    /// Uses the same chunking algorithm as configured, but with custom target size.
    pub async fn put_note_with_chunk_size(
        &self,
        path: &str,
        content: &str,
        chunk_size: usize,
    ) -> Result<()> {
        let mut config = self.settings.chunking.clone();
        config.target_size = chunk_size;
        config.max_size = chunk_size;

        self.put_note_with_config(path, content, &config).await
    }

    /// Create or update a note with custom chunking configuration.
    pub async fn put_note_with_config(
        &self,
        path: &str,
        content: &str,
        config: &crate::chunking::ChunkingConfig,
    ) -> Result<()> {
        let doc_id = self.compute_doc_id(path);
        let now = chrono::Utc::now().timestamp_millis();
        let content_size = content.len() as i64;
        let encrypted = self.crypto.is_some();

        // Get existing document for revision and Eden state
        let (existing_rev, existing_eden) = match self.backend.get_document(&doc_id).await {
            Ok(doc) => {
                let rev = doc.get("_rev").and_then(|v| v.as_str()).map(String::from);
                let eden = doc
                    .get("eden")
                    .map(|v| EdenStorage::from_json(v))
                    .unwrap_or_default();
                (rev, eden)
            }
            Err(error) if B::is_not_found(&error) => (None, EdenStorage::new()),
            Err(error) => return Err(LiveSyncError::Backend(Box::new(error))),
        };

        // Split content using provided chunking config
        let chunks = split_content(content, config);
        // For encrypted documents, always use chunking (see put_note for explanation)
        let needs_chunking = chunks.len() > 1 || encrypted;

        if needs_chunking {
            let mut chunk_ids = Vec::with_capacity(chunks.len());
            let mut eden_storage = existing_eden;

            for chunk_content in chunks {
                let chunk_id = self.hash_manager.compute_chunk_id(&chunk_content);

                if self.eden_manager.is_enabled() && !eden_storage.contains(&chunk_id) {
                    let chunk_exists = self
                        .backend
                        .get_document_rev(&chunk_id)
                        .await
                        .map_err(|e| LiveSyncError::Backend(Box::new(e)))?
                        .is_some();

                    if !chunk_exists {
                        let encoded_data = self.encode_content(&chunk_content)?;
                        let eden_chunk = EdenChunk::new(encoded_data, now);
                        self.eden_manager.add_chunk(
                            &mut eden_storage,
                            chunk_id.clone(),
                            eden_chunk,
                            now,
                        );
                    }
                }

                let graduating = self.eden_manager.find_graduating_chunks(&eden_storage, now);
                for grad_id in &graduating {
                    if let Some(eden_chunk) = eden_storage.get_chunk(grad_id) {
                        self.store_chunk_with_data(grad_id, &eden_chunk.data)
                            .await?;
                    }
                    self.eden_manager.graduate_chunk(&mut eden_storage, grad_id);
                }

                if eden_storage.get_chunk(&chunk_id).is_none() {
                    self.store_chunk(&chunk_content).await?;
                }

                chunk_ids.push(chunk_id);
            }

            let (stored_path, mtime, ctime, size, children) = if encrypted {
                let obfuscated = self.obfuscate_path(path, now, now, content_size, &chunk_ids)?;
                (obfuscated, 0i64, 0i64, 0i64, Vec::<String>::new())
            } else {
                (path.to_string(), now, now, content_size, chunk_ids)
            };

            let mut note = serde_json::json!({
                "_id": doc_id,
                "path": stored_path,
                "data": "",
                "mtime": mtime,
                "ctime": ctime,
                "size": size,
                "type": "newnote",
                "children": children,
                "e_": encrypted,
                "eden": eden_storage.to_json(),
            });
            if let Some(rev) = &existing_rev {
                note["_rev"] = serde_json::json!(rev);
            }

            self.backend
                .put_document(&doc_id, existing_rev.as_deref(), note)
                .await
                .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;
        } else {
            let data = self.encode_content(content)?;

            let (stored_path, mtime, ctime, size) = if encrypted {
                let obfuscated = self.obfuscate_path(path, now, now, content_size, &[])?;
                (obfuscated, 0i64, 0i64, 0i64)
            } else {
                (path.to_string(), now, now, content_size)
            };

            let mut note = serde_json::json!({
                "_id": doc_id,
                "path": stored_path,
                "data": data,
                "mtime": mtime,
                "ctime": ctime,
                "size": size,
                "type": "newnote",
                "children": [],
                "e_": encrypted,
            });
            if let Some(rev) = &existing_rev {
                note["_rev"] = serde_json::json!(rev);
            }

            self.backend
                .put_document(&doc_id, existing_rev.as_deref(), note)
                .await
                .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;
        }

        Ok(())
    }

    /// Encode content (encrypt if E2EE enabled, otherwise base64).
    fn encode_content(&self, content: &str) -> Result<String> {
        if let Some(crypto) = &self.crypto {
            crypto.encrypt(content)
        } else {
            Ok(BASE64.encode(content.as_bytes()))
        }
    }

    /// Store a chunk and return its ID.
    async fn store_chunk(&self, content: &str) -> Result<String> {
        let chunk_id = self.hash_manager.compute_chunk_id(content);
        let data = self.encode_content(content)?;
        self.store_chunk_with_data(&chunk_id, &data).await?;
        Ok(chunk_id)
    }

    /// Store a chunk with pre-encoded data.
    async fn store_chunk_with_data(&self, chunk_id: &str, data: &str) -> Result<()> {
        // Check if chunk already exists
        let existing_rev = self
            .backend
            .get_document_rev(chunk_id)
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;

        if existing_rev.is_some() {
            // Chunk already exists, no need to store again
            return Ok(());
        }

        let chunk_doc = serde_json::json!({
            "_id": chunk_id,
            "type": "leaf",
            "data": data,
            "e_": self.crypto.is_some(),
        });

        self.backend
            .put_document(chunk_id, None, chunk_doc)
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;

        Ok(())
    }

    /// Create an obfuscated path containing encrypted metadata.
    fn obfuscate_path(
        &self,
        path: &str,
        mtime: i64,
        ctime: i64,
        size: i64,
        children: &[String],
    ) -> Result<String> {
        let crypto = self
            .crypto
            .as_ref()
            .ok_or_else(|| LiveSyncError::Encryption("No passphrase configured".to_string()))?;

        trace!(
            path = %path,
            mtime,
            ctime,
            size,
            num_children = children.len(),
            "obfuscate_path: storing metadata"
        );

        let meta = serde_json::json!({
            "path": path,
            "mtime": mtime,
            "ctime": ctime,
            "size": size,
            "children": children,
        });

        let meta_str =
            serde_json::to_string(&meta).map_err(|e| LiveSyncError::Encoding(e.to_string()))?;

        let encrypted_meta = crypto.encrypt(&meta_str)?;

        Ok(format!("{}{}", OBFUSCATED_PATH_PREFIX, encrypted_meta))
    }

    /// Decrypt an obfuscated path field and return the metadata.
    fn decrypt_path_meta(&self, path: &str) -> Result<DecryptedMeta> {
        if !path.starts_with("/\\:") {
            return Err(LiveSyncError::Decryption(
                "Path is not obfuscated".to_string(),
            ));
        }

        let encrypted_part = &path[3..]; // Skip "/\:"
        let crypto = self
            .crypto
            .as_ref()
            .ok_or_else(|| LiveSyncError::Decryption("No passphrase configured".to_string()))?;
        let decrypted_json = crypto.decrypt(encrypted_part)?;

        serde_json::from_str(&decrypted_json).map_err(|e| {
            LiveSyncError::Decryption(format!("Failed to parse decrypted meta: {}", e))
        })
    }

    /// Compute the correct document ID based on current encryption settings.
    /// Does NOT use cache - always computes fresh to support ID migration.
    fn compute_doc_id(&self, path: &str) -> String {
        if let Some(passphrase) = &self.passphrase {
            obfuscated_doc_id(passphrase, path)
        } else {
            path_to_doc_id(path)
        }
    }

    /// Get children (chunk IDs) for a note, handling path obfuscation.
    fn get_note_children(&self, note: &LiveSyncNote) -> Result<Vec<String>> {
        if note.is_path_obfuscated() {
            // Need crypto to decrypt obfuscated path
            if self.crypto.is_none() {
                // Can't decrypt - treat as no children (will be filtered out)
                return Ok(Vec::new());
            }
            let meta = self.decrypt_path_meta(&note.path)?;
            Ok(meta.children)
        } else {
            Ok(note.children.clone())
        }
    }

    /// Decode content - decrypts if crypto is configured, otherwise base64 decodes.
    fn decode_content(&self, data: &str) -> Result<String> {
        if let Some(crypto) = &self.crypto {
            crypto.decrypt(data)
        } else {
            // Plaintext mode - decode base64
            let bytes = BASE64
                .decode(data)
                .map_err(|e| LiveSyncError::Encoding(e.to_string()))?;
            String::from_utf8(bytes).map_err(|e| LiveSyncError::Encoding(e.to_string()))
        }
    }

    /// Get decoded content from note (handles chunks, Eden storage, and encryption).
    async fn get_note_content(&self, note: &LiveSyncNote) -> Result<String> {
        let children = self.get_note_children(note)?;

        // Get expected size from metadata (handles obfuscated paths)
        let expected_size = if note.is_path_obfuscated() {
            self.decrypt_path_meta(&note.path)
                .map(|meta| meta.size)
                .unwrap_or(note.size)
        } else {
            note.size
        };

        let content = if children.is_empty() {
            // Single document - data is inline
            if note.data.is_empty() {
                return Ok(String::new());
            }
            self.decode_content(&note.data)?
        } else {
            // Chunked document - check Eden storage first, then fetch from backend
            let eden_storage = EdenStorage::from_json(&note.eden);
            trace!(
                children_count = children.len(),
                eden_chunks = eden_storage.len(),
                "Fetching chunks"
            );

            let mut combined = String::new();
            for chunk_id in &children {
                // Check Eden storage first
                let chunk_data = if let Some(eden_chunk) = eden_storage.get_chunk(chunk_id) {
                    eden_chunk.data.clone()
                } else {
                    // Fetch from backend
                    let chunk = self.get_chunk(chunk_id).await?;
                    chunk.data
                };

                let decoded_chunk = self.decode_content(&chunk_data)?;
                combined.push_str(&decoded_chunk);
            }
            combined
        };

        // Verify size matches - this helps debug Obsidian corruption issues
        let actual_size = content.len() as i64;
        if expected_size != 0 && expected_size != actual_size {
            warn!(
                doc_id = %note.id,
                expected_size,
                actual_size,
                diff = actual_size - expected_size,
                is_chunked = !children.is_empty(),
                "Size mismatch detected! This may cause Obsidian corruption errors"
            );
        }

        Ok(content)
    }

    /// Get a chunk document.
    async fn get_chunk(&self, chunk_id: &str) -> Result<LiveSyncChunk> {
        let doc = self
            .backend
            .get_document(chunk_id)
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;

        Ok(serde_json::from_value(doc)?)
    }

    /// Bulk fetch chunk data (encrypted strings) for tag checking.
    async fn bulk_get_chunk_data(&self, chunk_ids: &[String]) -> Result<HashMap<String, String>> {
        let docs = self
            .backend
            .bulk_get_documents(chunk_ids)
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;

        let mut result = HashMap::new();
        for (id, doc) in docs {
            if let Some(data) = doc.get("data").and_then(|d| d.as_str()) {
                result.insert(id, data.to_string());
            }
        }
        Ok(result)
    }
}

/// Convert file path to LiveSync document ID (base64 encoded).
/// Used for plaintext (non-encrypted) documents.
fn path_to_doc_id(path: &str) -> String {
    BASE64.encode(path.as_bytes())
}

/// Compute SHA-256 hash and return as hex string.
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

/// Compute obfuscated document ID for encrypted documents.
/// Format: "f:" + SHA256_hex(SHA256_hex(passphrase) + ":" + path.lowercase())
/// This matches Obsidian LiveSync's path2id_base function with caseInsensitive=true.
pub fn obfuscated_doc_id(passphrase: &str, path: &str) -> String {
    let hashed_passphrase = sha256_hex(passphrase);
    // Obsidian uses caseInsensitive mode - path must be lowercased
    let path_lower = path.to_lowercase();
    let combined = format!("{}:{}", hashed_passphrase, path_lower);
    let doc_id_hash = sha256_hex(&combined);
    format!("{}{}", OBFUSCATED_DOC_ID_PREFIX, doc_id_hash)
}
