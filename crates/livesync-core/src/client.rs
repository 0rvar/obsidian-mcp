use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use tracing::{debug, trace, warn};

use crate::backend::SyncBackend;
use crate::chunking::split_content;
use crate::crypto::LiveSyncCrypto;
use crate::eden::EdenStorage;
use crate::error::{LiveSyncError, Result};
use crate::frontmatter::{get_description, has_complete_frontmatter};
use crate::hash::HashManager;
use crate::types::{
    DecryptedMeta, LiveSyncChunk, LiveSyncNote, LiveSyncSettings, NoteDocument, NoteListing,
    NoteShape, RemoteSettings,
};

/// Obfuscated path prefix
const OBFUSCATED_PATH_PREFIX: &str = "/\\:";

/// Obfuscated document ID prefix - required for Obsidian to recognize encrypted entries
const OBFUSCATED_DOC_ID_PREFIX: &str = "f:";

/// Requirement checked against the revision used for a note write.
#[derive(Clone, Copy, Debug)]
pub enum WriteCondition<'a> {
    Any,
    /// No document exists, not even a soft-deleted one.
    MustNotExist,
    /// No live note exists; a soft-deleted one is written over (undeleted).
    MissingOrDeleted,
    ContentHash(&'a str),
    /// The live note is at exactly this revision and stored under the
    /// given path. Used to rewrite a note without changing its text.
    Revision(&'a str),
}

/// Creation and modification times, in milliseconds since the epoch, to
/// store with a note instead of the ones a write would set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoteTimes {
    pub ctime: i64,
    pub mtime: i64,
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
    /// The salt the database published when this client was opened from
    /// its settings. Every write reads the settings again right before the
    /// note document and stops if the salt changed or writing is blocked.
    opened_salt: Option<String>,
    /// The `encrypt` setting the vault published when this client opened it.
    opened_encrypt: Option<bool>,
    /// Why the settings this client was opened with forbid writing.
    write_block: Option<String>,
}

/// Why [`LiveSyncClient::rewrite_note_at`] failed, and whether the note
/// document had been sent when it did.
#[derive(Debug)]
pub struct WriteFailure {
    pub error: LiveSyncError,
    /// The write of the note document was under way: unless the backend
    /// says it was refused, it may have been stored. `false` means the
    /// failure came before it and the note is as it was.
    pub note_sent: bool,
}

/// How a note's stored pieces hold its text once decrypted.
#[derive(Clone, Copy)]
enum PieceEncoding {
    /// The text itself (`plain`), compressed if marked so.
    Text,
    /// Base64 of the file's bytes (`newnote`, LiveSync's binary type),
    /// compressed if marked so.
    Base64,
    /// The text itself, never compressed: this crate's earlier writer
    /// under E2EE, which stored each piece as it was, so a piece that
    /// starts with LiveSync's compression marker is literal text.
    LiteralText,
    /// Base64 of the text, never compressed: the earlier writer without
    /// E2EE.
    LiteralBase64,
}

impl PieceEncoding {
    fn compressed(self) -> bool {
        matches!(self, PieceEncoding::Text | PieceEncoding::Base64)
    }
}

/// LiveSync's marker for compressed data (`pouchdb/compress.ts`
/// `MARK_SHIFT_COMPRESSED`): raw DEFLATE in base64 follows, after a `~`
/// when the original was itself base64.
const COMPRESSED_MARK: &str = "\u{e}LZ\u{1d}";

/// The most bytes one compressed piece may inflate to.
const MAX_INFLATED_BYTES: usize = 64 << 20;

/// Why LiveSync settings forbid this crate from writing, or `None`:
///
/// - the milestone is locked (a device is rebuilding the database);
/// - file names are case-sensitive, or document IDs are derived with a
///   separate key (`idDerivationVersion` other than 0), either of which
///   gives a note a different ID than this crate derives;
/// - a LiveSync protocol version other than 2 (opening refuses one too);
/// - a path normalisation newer than version 1;
/// - an encrypted vault using an E2EE algorithm other than V2;
/// - encryption or path obfuscation switched to something other than what
///   this client writes (encrypted with obfuscated paths, or neither).
pub fn write_block(settings: &RemoteSettings, encrypted: bool) -> Option<String> {
    let tweaks = &settings.tweak_values;
    let reason = if settings.locked {
        "a LiveSync device is rebuilding the database (it is locked)"
    } else if settings
        .protocol_version
        .is_some_and(|version| version != 2)
    {
        "the vault uses a LiveSync protocol version other than 2"
    } else if tweaks.handle_filename_case_sensitive == Some(true) {
        "the vault treats file names as case-sensitive"
    } else if tweaks.id_derivation_version.is_some_and(|v| v != 0) {
        "the vault derives document IDs with a separate key"
    } else if tweaks.path_normalization_version.is_some_and(|v| v > 1) {
        "the vault uses an unknown path normalisation"
    } else if encrypted && tweaks.e2ee_algorithm.as_deref().is_some_and(|a| a != "v2") {
        "the vault uses an end-to-end encryption format other than V2"
    } else if tweaks.encrypt.is_some_and(|e| e != encrypted)
        || tweaks.use_path_obfuscation.is_some_and(|o| o != encrypted)
    {
        "the vault's encryption or path obfuscation setting changed"
    } else {
        return None;
    };
    Some(reason.to_owned())
}

/// `data` with LiveSync's compression undone, if it is marked compressed.
fn inflate_marked(data: String) -> Result<String> {
    let Some(packed) = data.strip_prefix(COMPRESSED_MARK) else {
        return Ok(data);
    };
    let (was_base64, packed) = match packed.strip_prefix('~') {
        Some(rest) => (true, rest),
        None => (false, packed),
    };
    if packed.is_empty() {
        return Ok(String::new());
    }
    let deflated = BASE64
        .decode(packed)
        .map_err(|e| LiveSyncError::Encoding(format!("compressed data is not base64: {e}")))?;
    let bytes = miniz_oxide::inflate::decompress_to_vec_with_limit(&deflated, MAX_INFLATED_BYTES)
        .map_err(|e| {
        LiveSyncError::Encoding(format!("compressed data does not inflate: {e:?}"))
    })?;
    if was_base64 {
        Ok(BASE64.encode(bytes))
    } else {
        String::from_utf8(bytes).map_err(|e| LiveSyncError::Encoding(e.to_string()))
    }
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

        Ok(Self {
            backend,
            crypto,
            passphrase: passphrase.map(String::from),
            hash_manager,
            settings,
            opened_salt: Some(remote_settings.pbkdf2salt.clone()),
            opened_encrypt: remote_settings.tweak_values.encrypt,
            write_block: write_block(remote_settings, encrypted),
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

        Ok(Self {
            backend,
            crypto,
            passphrase: passphrase.map(String::from),
            hash_manager,
            settings,
            opened_salt: None,
            opened_encrypt: None,
            write_block: None,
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
            ctime: i64,
            mtime: i64,
            size: i64,
            conflicts: Vec<String>,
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
            let conflicts: Vec<String> = doc
                .get("_conflicts")
                .and_then(|c| c.as_array())
                .map(|c| {
                    c.iter()
                        .filter_map(|r| r.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let parsed = self.parse_note(doc).and_then(|note| {
                let (path, ctime, mtime, size, children) = if note.is_path_obfuscated() {
                    let meta = self.decrypt_path_meta(&note.path)?;
                    (meta.path, meta.ctime, meta.mtime, meta.size, meta.children)
                } else {
                    (
                        note.path.clone(),
                        note.ctime,
                        note.mtime,
                        note.size,
                        note.children.clone(),
                    )
                };
                Ok(Pending {
                    decode: !note.deleted && want(&path),
                    conflicts,
                    size,
                    note,
                    path,
                    ctime,
                    mtime,
                    children,
                })
            });
            if let Ok(p) = &parsed {
                if p.decode {
                    let eden = self.eden_texts(&p.note).unwrap_or_default();
                    wanted.extend(
                        p.children
                            .iter()
                            .filter(|id| !eden.contains_key(*id))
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
                        legacy_shape: p.note.shape != NoteShape::LiveSync,
                        shape: p.note.shape,
                        size: p.size,
                        conflicts: p.conflicts,
                        id: p.note.id,
                        path: p.path,
                        ctime: p.ctime,
                        mtime: p.mtime,
                        deleted: p.note.deleted,
                        content: None,
                    }));
                }
                let content = if p.children.is_empty() {
                    if p.note.data.is_empty() {
                        String::new()
                    } else {
                        self.decode_piece(&p.note.data, self.piece_encoding(&p.note))?
                    }
                } else {
                    let eden = self.eden_texts(&p.note)?;
                    let mut combined = String::new();
                    for id in &p.children {
                        match eden.get(id) {
                            Some(text) => combined.push_str(text),
                            None => {
                                let data = chunks
                                    .get(id)
                                    .ok_or_else(|| LiveSyncError::MissingChunk(id.clone()))?;
                                combined.push_str(
                                    &self.decode_piece(data, self.piece_encoding(&p.note))?,
                                );
                            }
                        }
                    }
                    combined
                };
                Ok(Some(NoteDocument {
                    rev: p.note.rev,
                    legacy_shape: p.note.shape != NoteShape::LiveSync,
                    shape: p.note.shape,
                    size: p.size,
                    conflicts: p.conflicts,
                    id: p.note.id,
                    path: p.path,
                    ctime: p.ctime,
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
    /// Besides notes and chunks, LiveSync's `syncinfo` document (random
    /// letters encrypted like a chunk, which LiveSync's negotiation creates
    /// to test the passphrase, `pouchdb/negotiation.ts` `checkSyncInfo`)
    /// is evidence.
    pub fn check_passphrase(&self, doc: &serde_json::Value) -> Option<bool> {
        let crypto = self.crypto.as_ref()?;
        let text = |key: &str| doc.get(key).and_then(|v| v.as_str()).unwrap_or("");
        let marked = doc.get("e_").and_then(|v| v.as_bool()) == Some(true);
        match text("type") {
            "newnote" | "plain" if text("path").starts_with(OBFUSCATED_PATH_PREFIX) => {
                Some(self.decrypt_path_meta(text("path")).is_ok())
            }
            "leaf" | "syncinfo" if marked && !text("data").is_empty() => {
                Some(crypto.decrypt(text("data")).is_ok())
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
            match self.parse_note(&doc) {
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
                match self.decode_piece(&note.data, self.piece_encoding(&note)) {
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

                match self.decode_piece(&data, self.piece_encoding(&note)) {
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
                content_len = content.len(),
                "Extracting description from chunked note"
            );
            #[cfg(debug_assertions)]
            {
                let computed_id = self.compute_doc_id(&display_path);
                if note.id != computed_id {
                    tracing::warn!(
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

        let note = self.parse_note(&doc)?;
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
        self.write_note(
            &doc_id,
            path,
            content,
            condition,
            &self.settings.chunking,
            None,
        )
        .await
    }

    /// [`Self::put_note_conditional_rev`] for a note whose document ID is
    /// already known (as read from the database), rather than derived from
    /// `path`.
    pub async fn put_note_at(
        &self,
        doc_id: &str,
        path: &str,
        content: &str,
        condition: WriteCondition<'_>,
    ) -> Result<Option<String>> {
        self.write_note(
            doc_id,
            path,
            content,
            condition,
            &self.settings.chunking,
            None,
        )
        .await
    }

    /// Rewrites note `doc_id` in the shape LiveSync writes, holding
    /// `content` and stamped with `times` rather than the current time,
    /// provided the live document is still at revision `rev` and stored
    /// under `path`. For repairing a note stored in another shape without
    /// it looking edited: the caller passes the text and times read from
    /// that revision. Fails with [`LiveSyncError::PreconditionFailed`] when
    /// the note is missing, deleted, renamed or at another revision, and
    /// with the backend's conflict error when it changes between that check
    /// and the write. A failure says whether the note document itself was
    /// sent ([`WriteFailure::note_sent`]): one that failed before that
    /// (reading the note or the settings, storing a chunk) left the note as
    /// it was.
    pub async fn rewrite_note_at(
        &self,
        doc_id: &str,
        path: &str,
        content: &str,
        rev: &str,
        times: NoteTimes,
    ) -> std::result::Result<Option<String>, WriteFailure> {
        let sent = AtomicBool::new(false);
        self.write_note(
            doc_id,
            path,
            content,
            WriteCondition::Revision(rev),
            &self.settings.chunking,
            Some((times, &sent)),
        )
        .await
        .map_err(|error| WriteFailure {
            error,
            note_sent: sent.load(Ordering::SeqCst),
        })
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
        self.write_note(&doc_id, path, content, WriteCondition::Any, config, None)
            .await
            .map(drop)
    }

    /// Writes a markdown note the way Self-hosted LiveSync's own writer does
    /// (livesync-commonlib `putDBEntryInternal`, then its E2EE transform):
    ///
    /// - every chunk is stored first as a `leaf` document holding a raw slice
    ///   of the text (encrypted, with `e_: true` and an `h:+` ID, under E2EE);
    /// - then the note document: `type: "plain"`, `children`, `path`,
    ///   `ctime`, `mtime`, `size` (UTF-8 bytes) and `eden: {}`, with no
    ///   `data`, `e_`, `datatype` or `deleted` key. Under E2EE `path` holds
    ///   the encrypted metadata (`path`, `mtime`, `ctime`, `size`,
    ///   `children`) and the outer `mtime`, `ctime`, `size` are 0 and
    ///   `children` is empty.
    ///
    /// Writing over a soft-deleted document (allowed by
    /// [`WriteCondition::MissingOrDeleted`] and [`WriteCondition::Any`])
    /// undeletes it, as LiveSync does when a file is created at that path.
    async fn write_note(
        &self,
        doc_id: &str,
        path: &str,
        content: &str,
        condition: WriteCondition<'_>,
        chunking: &crate::chunking::ChunkingConfig,
        rewrite: Option<(NoteTimes, &AtomicBool)>,
    ) -> Result<Option<String>> {
        if let Some(reason) = &self.write_block {
            return Err(LiveSyncError::WritesBlocked(reason.clone()));
        }
        let now = chrono::Utc::now().timestamp_millis();
        let size = content.len() as i64;
        let encrypted = self.crypto.is_some();

        let (existing_rev, ctime) = match self.backend.get_document(doc_id).await {
            Ok(doc) => {
                // LiveSync never writes over a legacy inline document
                // (`type` `notes` or absent) either.
                let doc_type = doc.get("type").and_then(|t| t.as_str());
                if !matches!(doc_type, Some("plain" | "newnote")) {
                    return Err(LiveSyncError::UnsupportedDocument(
                        doc_type.unwrap_or("untyped").to_owned(),
                    ));
                }
                let note = self.parse_note(&doc)?;
                let deleted = note.deleted;
                match condition {
                    WriteCondition::MustNotExist => {
                        return Err(LiveSyncError::PreconditionFailed(
                            "Note already exists".into(),
                        ));
                    }
                    WriteCondition::MissingOrDeleted if !deleted => {
                        return Err(LiveSyncError::PreconditionFailed(
                            "Note already exists".into(),
                        ));
                    }
                    WriteCondition::ContentHash(expected) => {
                        if note.rev.as_deref().unwrap_or("").is_empty() {
                            return Err(LiveSyncError::PreconditionFailed(
                                "Existing note has no revision".into(),
                            ));
                        }
                        if deleted {
                            return Err(LiveSyncError::PreconditionFailed(
                                "Note was deleted".into(),
                            ));
                        }
                        // A case-only rename keeps the ID; writing the old
                        // spelling back would undo it.
                        let stored_path = if note.is_path_obfuscated() {
                            self.decrypt_path_meta(&note.path)?.path
                        } else {
                            note.path.clone()
                        };
                        if stored_path != path {
                            return Err(LiveSyncError::PreconditionFailed(
                                "Note was renamed; read it again before writing".into(),
                            ));
                        }
                        let current = self.get_note_content(&note).await?;
                        if content_hash(&current) != expected {
                            return Err(LiveSyncError::PreconditionFailed(
                                "Note changed; read it again before writing".into(),
                            ));
                        }
                    }
                    WriteCondition::Revision(expected) => {
                        if expected.is_empty() || note.rev.as_deref() != Some(expected) {
                            return Err(LiveSyncError::PreconditionFailed(
                                "Note changed; read it again before writing".into(),
                            ));
                        }
                        if deleted {
                            return Err(LiveSyncError::PreconditionFailed(
                                "Note was deleted".into(),
                            ));
                        }
                        let stored_path = if note.is_path_obfuscated() {
                            self.decrypt_path_meta(&note.path)?.path
                        } else {
                            note.path.clone()
                        };
                        if stored_path != path {
                            return Err(LiveSyncError::PreconditionFailed(
                                "Note was renamed; read it again before writing".into(),
                            ));
                        }
                    }
                    _ => {}
                }
                // A rewrite keeps the note's creation time; a note written
                // over a deleted one is new.
                let ctime = if deleted {
                    now
                } else if note.is_path_obfuscated() {
                    self.decrypt_path_meta(&note.path)
                        .map(|meta| meta.ctime)
                        .unwrap_or(0)
                } else {
                    note.ctime
                };
                (note.rev, if ctime > 0 { ctime } else { now })
            }
            Err(error) if B::is_not_found(&error) => {
                if matches!(
                    condition,
                    WriteCondition::ContentHash(_) | WriteCondition::Revision(_)
                ) {
                    return Err(LiveSyncError::PreconditionFailed(
                        "Note does not exist".into(),
                    ));
                }
                (None, now)
            }
            Err(error) => return Err(LiveSyncError::Backend(Box::new(error))),
        };

        let (times, sent) = rewrite.unzip();
        let (ctime, mtime) = match times {
            Some(times) => (times.ctime, times.mtime),
            None => (ctime, now),
        };

        // Chunks go first, so a reader never sees a note whose chunks are
        // missing because of this write.
        let pieces = split_content(content, chunking);
        if pieces.concat() != content {
            return Err(LiveSyncError::Encoding(
                "the note's pieces do not rebuild its text".into(),
            ));
        }
        // LiveSync inflates any piece that starts with its compression
        // marker, whatever the vault's compression setting, and will not
        // compress one that already does: such a piece cannot be stored so
        // that it reads back as written.
        if pieces
            .iter()
            .any(|piece| piece.starts_with(COMPRESSED_MARK))
        {
            return Err(LiveSyncError::Unrepresentable(
                "the text holds LiveSync's compression marker (U+000E, \"LZ\", U+001D) where a \
                 chunk begins, which LiveSync would read as compressed data"
                    .into(),
            ));
        }
        let mut children = Vec::new();
        for piece in pieces {
            if piece.is_empty() {
                continue;
            }
            children.push(self.store_chunk(&piece).await?);
        }

        let mut note = if encrypted {
            serde_json::json!({
                "_id": doc_id,
                "path": self.obfuscate_path(path, mtime, ctime, size, &children)?,
                "ctime": 0,
                "mtime": 0,
                "size": 0,
                "children": [],
                "type": "plain",
                "eden": {},
            })
        } else {
            serde_json::json!({
                "_id": doc_id,
                "path": path,
                "ctime": ctime,
                "mtime": mtime,
                "size": size,
                "children": children,
                "type": "plain",
                "eden": {},
            })
        };
        if let Some(rev) = &existing_rev {
            note["_rev"] = serde_json::json!(rev);
        }
        // Read uncached right before the note document: a rebuild while the
        // chunks were stored makes this note unreadable to every device.
        if let Some(salt) = &self.opened_salt {
            let fresh = self
                .backend
                .get_remote_settings()
                .await
                .map_err(|e| LiveSyncError::Backend(Box::new(e)))?;
            if encrypted && fresh.pbkdf2salt != *salt {
                return Err(LiveSyncError::DatabaseRebuilt);
            }
            if let Some(reason) = write_block(&fresh, encrypted) {
                return Err(LiveSyncError::WritesBlocked(reason));
            }
            // Published at open but gone now: the vault would open
            // read-only, since how it stores notes is no longer stated.
            if self.opened_encrypt.is_some() && fresh.tweak_values.encrypt.is_none() {
                return Err(LiveSyncError::WritesBlocked(
                    "the vault no longer publishes its encryption setting".into(),
                ));
            }
        }
        if let Some(sent) = sent {
            sent.store(true, Ordering::SeqCst);
        }
        self.backend
            .put_document_rev(doc_id, existing_rev.as_deref(), note)
            .await
            .map_err(|e| LiveSyncError::Backend(Box::new(e)))
    }

    /// Encode a chunk of text for storage: encrypted under E2EE, else as is
    /// (LiveSync stores `plain` chunks as raw text).
    fn encode_content(&self, content: &str) -> Result<String> {
        if let Some(crypto) = &self.crypto {
            crypto.encrypt(content)
        } else {
            Ok(content.to_string())
        }
    }

    /// Store a chunk and return its ID.
    async fn store_chunk(&self, content: &str) -> Result<String> {
        let chunk_id = self.hash_manager.compute_chunk_id(content);
        self.store_chunk_with_data(&chunk_id, content).await?;
        Ok(chunk_id)
    }

    /// Store a chunk with pre-encoded data.
    /// Stores the chunk `chunk_id` holding `text`, unless it exists. Chunk
    /// IDs are content hashes, so an existing chunk (stored earlier, or
    /// concurrently, which CouchDB answers with a conflict) normally holds
    /// the same text; as LiveSync's `ChunkManager` does, it is read and
    /// compared, and a different text fails the write with
    /// [`LiveSyncError::ChunkCollision`] rather than letting the note point
    /// at someone else's text.
    async fn store_chunk_with_data(&self, chunk_id: &str, text: &str) -> Result<()> {
        if self.chunk_holds(chunk_id, text).await? {
            return Ok(());
        }
        let mut chunk_doc = serde_json::json!({
            "_id": chunk_id,
            "type": "leaf",
            "data": self.encode_content(text)?,
        });
        if self.crypto.is_some() {
            chunk_doc["e_"] = true.into();
        }
        match self.backend.put_document(chunk_id, None, chunk_doc).await {
            Ok(()) => Ok(()),
            Err(error) if B::is_conflict(&error) => {
                if self.chunk_holds(chunk_id, text).await? {
                    Ok(())
                } else {
                    Err(LiveSyncError::Backend(Box::new(error)))
                }
            }
            Err(error) => Err(LiveSyncError::Backend(Box::new(error))),
        }
    }

    /// Whether chunk `chunk_id` exists holding `text`. `Ok(false)` when it
    /// does not exist; an error when it holds anything else.
    async fn chunk_holds(&self, chunk_id: &str, text: &str) -> Result<bool> {
        let existing = match self.backend.get_document(chunk_id).await {
            Ok(doc) => doc,
            Err(error) if B::is_not_found(&error) => return Ok(false),
            Err(error) => return Err(LiveSyncError::Backend(Box::new(error))),
        };
        if existing.get("_deleted").and_then(|v| v.as_bool()) == Some(true) {
            return Ok(false);
        }
        let stored = existing.get("data").and_then(|d| d.as_str()).unwrap_or("");
        // Only a chunk LiveSync's strict reader accepts is trusted: a leaf,
        // and under E2EE marked `e_: true` with `%=` (HKDF) data.
        let trusted = existing.get("type").and_then(|t| t.as_str()) == Some("leaf")
            && (self.crypto.is_none()
                || (existing.get("e_").and_then(|v| v.as_bool()) == Some(true)
                    && stored.starts_with("%=")));
        match self.decode_piece(stored, PieceEncoding::Text) {
            Ok(stored) if trusted && stored == text => Ok(true),
            _ => Err(LiveSyncError::ChunkCollision(chunk_id.to_string())),
        }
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

    /// The decoded text of each chunk a note carries in its `eden` field.
    /// LiveSync no longer writes Eden but still reads it. Under E2EE it
    /// stores the whole map as one encrypted JSON value under
    /// `h:++encrypted-hkdf`, whose entries then hold unencrypted chunk data
    /// (raw text for `plain`, base64 for `newnote`); otherwise each entry
    /// is stored like a chunk document's `data`.
    fn eden_texts(&self, note: &LiveSyncNote) -> Result<HashMap<String, String>> {
        const ENCRYPTED_EDEN: &str = "h:++encrypted-hkdf";
        let eden = EdenStorage::from_json(&note.eden);
        let mut texts = HashMap::new();
        for (id, chunk) in eden.iter() {
            if id == ENCRYPTED_EDEN {
                let Some(crypto) = &self.crypto else {
                    continue;
                };
                let inner: HashMap<String, crate::eden::EdenChunk> =
                    serde_json::from_str(&crypto.decrypt(&chunk.data)?)?;
                let encoding = self.piece_encoding(note);
                for (inner_id, inner_chunk) in inner {
                    texts.insert(inner_id, finish_piece(inner_chunk.data, encoding)?);
                }
            } else if id != "h:++encrypted" {
                texts.insert(
                    id.clone(),
                    self.decode_piece(&chunk.data, self.piece_encoding(note))?,
                );
            }
        }
        Ok(texts)
    }

    /// How `note`'s pieces hold its text. LiveSync stores text as
    /// `plain` and binary as `newnote` (base64); this crate's earlier
    /// writer stored markdown as `newnote` with raw text, and marked the
    /// note document with `e_` or a `data` key, which LiveSync never puts
    /// on a chunked note.
    fn piece_encoding(&self, note: &LiveSyncNote) -> PieceEncoding {
        let by_type = || {
            if note.doc_type == "plain" {
                PieceEncoding::Text
            } else {
                PieceEncoding::Base64
            }
        };
        match note.shape {
            NoteShape::LiveSync => by_type(),
            // Its encoder: encrypted raw text under E2EE, base64 without.
            NoteShape::OldWriter if self.crypto.is_some() => PieceEncoding::LiteralText,
            NoteShape::OldWriter => PieceEncoding::LiteralBase64,
            // A guess: a marked document in an encrypted vault most likely
            // came from a writer like the old one.
            NoteShape::Unknown
                if self.crypto.is_some() && (note.encrypted || !note.data.is_empty()) =>
            {
                PieceEncoding::Text
            }
            NoteShape::Unknown => by_type(),
        }
    }

    /// Parses a stored note document and records its [`NoteShape`].
    fn parse_note(&self, doc: &serde_json::Value) -> Result<LiveSyncNote> {
        let mut note: LiveSyncNote = serde_json::from_value(doc.clone())?;
        note.shape = self.note_shape(doc);
        Ok(note)
    }

    /// Who could have written `doc` (see [`NoteShape`]). A document with
    /// none of the marks LiveSync never writes (`data` or `e_` on the note
    /// document, Eden entries in the clear under E2EE) is LiveSync's. One
    /// with marks is the old writer's only if it is exactly what that
    /// writer stored (`put_note_conditional` at commit 77dc3df):
    ///
    /// - under E2EE: `type: "newnote"`, `data: ""`, `e_: true`, an obfuscated
    ///   `path`, outer `mtime`, `ctime` and `size` 0, `children: []`, and an
    ///   `eden` object whose entries are chunk IDs (`h:+`) holding
    ///   `{data: "%=…", epoch}`; no other keys;
    /// - without: `type: "newnote"`, `e_: false` and a `data` string.
    pub fn note_shape(&self, doc: &serde_json::Value) -> NoteShape {
        let encrypted = self.crypto.is_some();
        let eden = doc.get("eden");
        let eden_in_clear = eden.and_then(|e| e.as_object()).is_some_and(|e| {
            e.keys()
                .any(|k| k != "h:++encrypted-hkdf" && k != "h:++encrypted")
        });
        let marked =
            doc.get("data").is_some() || doc.get("e_").is_some() || (encrypted && eden_in_clear);
        if !marked {
            return NoteShape::LiveSync;
        }
        let str_of = |k: &str| doc.get(k).and_then(|v| v.as_str());
        let newnote = str_of("type") == Some("newnote");
        let old = if encrypted {
            const KEYS: [&str; 11] = [
                "_id", "_rev", "path", "data", "mtime", "ctime", "size", "type", "children", "e_",
                "eden",
            ];
            let only_known_keys = doc.as_object().is_some_and(|o| {
                o.keys()
                    .all(|k| KEYS.contains(&k.as_str()) || k == "_conflicts")
            });
            let zero = |k: &str| doc.get(k).and_then(|v| v.as_i64()) == Some(0);
            let eden_ok = eden.and_then(|e| e.as_object()).is_some_and(|entries| {
                entries.iter().all(|(id, entry)| {
                    id.starts_with("h:+")
                        && entry.as_object().is_some_and(|e| {
                            e.keys().all(|k| k == "data" || k == "epoch")
                                && e.get("data")
                                    .and_then(|d| d.as_str())
                                    .is_some_and(|d| d.starts_with("%="))
                                && e.get("epoch").is_some_and(|v| v.is_number())
                        })
                })
            });
            newnote
                && only_known_keys
                && str_of("data") == Some("")
                && doc.get("e_").and_then(|v| v.as_bool()) == Some(true)
                && str_of("path").is_some_and(|p| p.starts_with(OBFUSCATED_PATH_PREFIX))
                && zero("mtime")
                && zero("ctime")
                && zero("size")
                && doc
                    .get("children")
                    .and_then(|c| c.as_array())
                    .is_some_and(|c| c.is_empty())
                && eden_ok
        } else {
            newnote
                && str_of("data").is_some()
                && doc.get("e_").and_then(|v| v.as_bool()) == Some(false)
        };
        if old {
            NoteShape::OldWriter
        } else {
            NoteShape::Unknown
        }
    }

    /// Checks that `doc` is a markdown note exactly as LiveSync writes it
    /// under E2EE (see `write_note`): its keys, type `plain`, empty outer
    /// `children` and `eden`, zero outer `mtime`, `ctime` and `size`, an
    /// obfuscated `path` whose metadata has exactly `path`, `mtime`,
    /// `ctime`, `size` and `children`, and every child an encrypted
    /// `leaf` (`h:+` ID, `e_: true`, `%=` data) whose texts add up to
    /// `size` bytes. A `_conflicts` key is ignored. `Err` says what
    /// differs; it never holds note text.
    pub async fn check_livesync_shape(
        &self,
        doc: &serde_json::Value,
    ) -> std::result::Result<(), String> {
        let Some(crypto) = &self.crypto else {
            return Err("the vault is not end-to-end encrypted".into());
        };
        let Some(object) = doc.as_object() else {
            return Err("the document is not an object".into());
        };
        let mut keys: Vec<&str> = object
            .keys()
            .map(String::as_str)
            .filter(|k| *k != "_conflicts")
            .collect();
        keys.sort_unstable();
        let expected = [
            "_id", "_rev", "children", "ctime", "eden", "mtime", "path", "size", "type",
        ];
        if keys != expected {
            return Err(format!("its keys are {keys:?}"));
        }
        if doc["type"] != "plain" {
            return Err("its type is not plain".into());
        }
        if doc["children"] != serde_json::json!([]) || doc["eden"] != serde_json::json!({}) {
            return Err("its outer children or eden are not empty".into());
        }
        for zeroed in ["ctime", "mtime", "size"] {
            if doc[zeroed] != 0 {
                return Err(format!("its outer {zeroed} is not 0"));
            }
        }
        let Some(encrypted_meta) = doc["path"]
            .as_str()
            .and_then(|p| p.strip_prefix(OBFUSCATED_PATH_PREFIX))
        else {
            return Err("its path is not obfuscated".into());
        };
        let meta: serde_json::Value = crypto
            .decrypt(encrypted_meta)
            .ok()
            .and_then(|m| serde_json::from_str(&m).ok())
            .ok_or("its path metadata does not decrypt")?;
        let mut meta_keys: Vec<&str> = meta
            .as_object()
            .map(|m| m.keys().map(String::as_str).collect())
            .unwrap_or_default();
        meta_keys.sort_unstable();
        if meta_keys != ["children", "ctime", "mtime", "path", "size"] {
            return Err(format!("its path metadata has the keys {meta_keys:?}"));
        }
        let children: Vec<String> = meta["children"]
            .as_array()
            .and_then(|c| {
                c.iter()
                    .map(|v| v.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            })
            .ok_or("its children are not a list of chunk IDs")?;
        let chunks = self
            .backend
            .bulk_get_documents(&children)
            .await
            .map_err(|_| "its chunks could not be fetched".to_string())?;
        let mut bytes = 0usize;
        for id in &children {
            let Some(chunk) = chunks.get(id) else {
                return Err(format!("its chunk {id} is missing"));
            };
            let mut chunk_keys: Vec<&str> = chunk
                .as_object()
                .map(|c| c.keys().map(String::as_str).collect())
                .unwrap_or_default();
            chunk_keys.sort_unstable();
            let data = chunk["data"].as_str().unwrap_or("");
            if !id.starts_with("h:+")
                || chunk_keys != ["_id", "_rev", "data", "e_", "type"]
                || chunk["type"] != "leaf"
                || chunk["e_"] != true
                || !data.starts_with("%=")
            {
                return Err(format!("its chunk {id} is not an encrypted leaf"));
            }
            // Read as the plugin reads it: a chunk it stored compressed
            // counts with its inflated text.
            bytes += self
                .decode_piece(data, PieceEncoding::Text)
                .map_err(|_| format!("its chunk {id} does not decode"))?
                .len();
        }
        if meta["size"].as_u64() != Some(bytes as u64) {
            return Err("its size is not the byte length of its text".into());
        }
        Ok(())
    }

    /// Decode one stored piece of a note as LiveSync reads it: compression
    /// undone (before and after decrypting, wherever its marker is),
    /// decrypted under E2EE, and base64 decoded for a binary note, whose
    /// bytes must then be UTF-8.
    fn decode_piece(&self, data: &str, encoding: PieceEncoding) -> Result<String> {
        let data = if encoding.compressed() {
            inflate_marked(data.to_owned())?
        } else {
            data.to_owned()
        };
        let text = match &self.crypto {
            Some(crypto) => crypto.decrypt(&data)?,
            None => data,
        };
        finish_piece(text, encoding)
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
            self.decode_piece(&note.data, self.piece_encoding(note))?
        } else {
            // Chunked document - check Eden storage first, then fetch from backend
            let eden_storage = EdenStorage::from_json(&note.eden);
            trace!(
                children_count = children.len(),
                eden_chunks = eden_storage.len(),
                "Fetching chunks"
            );

            let eden = self.eden_texts(note)?;
            let mut combined = String::new();
            for chunk_id in &children {
                if let Some(text) = eden.get(chunk_id) {
                    combined.push_str(text);
                    continue;
                }
                let chunk = self.get_chunk(chunk_id).await?;
                combined.push_str(&self.decode_piece(&chunk.data, self.piece_encoding(note))?);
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

/// A decrypted piece as text: inflated if marked compressed, and decoded
/// from base64 for a binary note.
fn finish_piece(text: String, encoding: PieceEncoding) -> Result<String> {
    let text = if encoding.compressed() {
        inflate_marked(text)?
    } else {
        text
    };
    match encoding {
        PieceEncoding::Text | PieceEncoding::LiteralText => Ok(text),
        PieceEncoding::Base64 | PieceEncoding::LiteralBase64 => {
            let bytes = BASE64
                .decode(&text)
                .map_err(|e| LiveSyncError::Encoding(format!("binary piece is not base64: {e}")))?;
            String::from_utf8(bytes).map_err(|e| LiveSyncError::Encoding(e.to_string()))
        }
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
