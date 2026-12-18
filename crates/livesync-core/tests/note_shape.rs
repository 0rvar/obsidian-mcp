//! The note documents this crate writes, checked against what Self-hosted
//! LiveSync's own writer produces for a markdown file. The expected shapes
//! come from livesync-commonlib (3b17c7bd, 2026-12-17), not from this
//! crate's reader:
//!
//! - `src/managers/EntryManager/EntryManagerImpls.ts` `putDBEntryInternal`
//!   (L361-364: a text blob gives `type = "plain"`; L382-395: the note
//!   document is exactly `children, _id, path, ctime, mtime, size, type,
//!   eden: {}`, plus `deleted` only for a deletion; L388: `size` is the
//!   blob's byte size) and `createChunks` (L201-205: a chunk is
//!   `{_id, data, type: "leaf"}` with the raw text piece as `data`).
//! - `src/pouchdb/encryption.ts` `incomingEncryptHKDF` (chunks with an
//!   `h:+` ID get `data` HKDF-encrypted and `e_ = true`; an `f:` note gets
//!   `path = "/\:" + encrypt(JSON{path, mtime, ctime, size, children})` and
//!   `mtime = ctime = size = 0`, `children = []`) and `encryptMetaWithHKDF`
//!   (L111-128: those five keys).
//! - `src/pouchdb/encryption.eden.ts` `shouldEncryptEdenHKDF` (L16-24: an
//!   empty `eden` stays `{}`).
//! - `src/common/models/shared.const.behabiour.ts` L20-22 (`f:`, `h:`,
//!   `h:+`) and `src/managers/HashManager/HashManagerCore.ts` L11, L129
//!   (`+` before an encrypted chunk hash).

use async_trait::async_trait;
use livesync_core::{
    content_hash, ChangesPage, LiveSyncClient, LiveSyncCrypto, LiveSyncError, LiveSyncSettings,
    NoteTimes, RemoteSettings, SyncBackend, TweakValues, WriteCondition,
};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

const PASS: &str = "correct horse";
const SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA==";

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("missing")]
    Missing,
    #[error("conflict")]
    Conflict,
}

/// Documents and a revision counter; ids whose next read is hidden; the
/// remote settings; and a log of settings reads and document writes.
#[derive(Clone, Default)]
struct Backend(
    Arc<Mutex<(HashMap<String, Value>, u64)>>,
    Arc<Mutex<Vec<String>>>,
    Arc<Mutex<Option<RemoteSettings>>>,
    Arc<Mutex<Vec<String>>>,
);

impl Backend {
    /// The next read of each of `ids` reports it missing, as when another
    /// writer stores it between that read and our write.
    fn hide_once(&self, ids: &[String]) {
        self.1.lock().unwrap().extend(ids.iter().cloned());
    }
}

#[async_trait]
impl SyncBackend for Backend {
    type Error = Error;
    fn is_not_found(e: &Error) -> bool {
        matches!(e, Error::Missing)
    }
    fn is_conflict(e: &Error) -> bool {
        matches!(e, Error::Conflict)
    }
    async fn get_remote_settings(&self) -> Result<RemoteSettings, Error> {
        self.3.lock().unwrap().push("settings".into());
        Ok(self.2.lock().unwrap().clone().expect("remote settings"))
    }
    async fn list_note_documents(&self) -> Result<Vec<Value>, Error> {
        unreachable!()
    }
    async fn get_document_with_conflicts(&self, id: &str) -> Result<Value, Error> {
        self.get_document(id).await
    }
    async fn get_document(&self, id: &str) -> Result<Value, Error> {
        let mut hidden = self.1.lock().unwrap();
        if let Some(at) = hidden.iter().position(|h| h == id) {
            hidden.remove(at);
            return Err(Error::Missing);
        }
        self.0
            .lock()
            .unwrap()
            .0
            .get(id)
            .cloned()
            .ok_or(Error::Missing)
    }
    async fn bulk_get_documents(&self, ids: &[String]) -> Result<HashMap<String, Value>, Error> {
        let s = self.0.lock().unwrap();
        Ok(ids
            .iter()
            .filter_map(|id| s.0.get(id).map(|d| (id.clone(), d.clone())))
            .collect())
    }
    async fn put_document(&self, id: &str, rev: Option<&str>, mut doc: Value) -> Result<(), Error> {
        let mut s = self.0.lock().unwrap();
        if s.0.get(id).and_then(|d| d["_rev"].as_str()) != rev {
            return Err(Error::Conflict);
        }
        s.1 += 1;
        self.3.lock().unwrap().push(format!("put {id}"));
        doc["_rev"] = format!("{}-x", s.1).into();
        s.0.insert(id.into(), doc);
        Ok(())
    }
    async fn get_document_rev(&self, id: &str) -> Result<Option<String>, Error> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .0
            .get(id)
            .and_then(|d| d["_rev"].as_str().map(str::to_owned)))
    }
    async fn delete_document(&self, _: &str) -> Result<Option<String>, Error> {
        unreachable!()
    }
    async fn list_document_ids(
        &self,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> Result<Vec<String>, Error> {
        unreachable!()
    }
    async fn changes(
        &self,
        _: &str,
        _: Option<std::time::Duration>,
        _: Option<usize>,
    ) -> Result<ChangesPage, Error> {
        unreachable!()
    }
}

fn encrypted() -> (LiveSyncClient<Backend>, Backend) {
    let backend = Backend::default();
    let client = LiveSyncClient::with_local_settings(
        backend.clone(),
        Some(PASS),
        Some(SALT),
        LiveSyncSettings::default(),
    )
    .unwrap();
    (client, backend)
}

fn crypto() -> LiveSyncCrypto {
    use base64::Engine;
    let salt = base64::engine::general_purpose::STANDARD
        .decode(SALT)
        .unwrap();
    LiveSyncCrypto::new(PASS, &salt).unwrap()
}

fn keys(doc: &Value) -> BTreeSet<&str> {
    doc.as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

fn meta(doc: &Value) -> Value {
    let path = doc["path"].as_str().unwrap();
    let encrypted = path.strip_prefix("/\\:").expect("obfuscated path");
    serde_json::from_str(&crypto().decrypt(encrypted).unwrap()).unwrap()
}

#[tokio::test]
async fn an_encrypted_markdown_note_is_written_as_livesync_writes_it() {
    let (client, backend) = encrypted();
    let content = "# Title\n\nSome text with ünïcode.\n".repeat(40);
    client
        .put_note_with_chunk_size("Notes/a.md", &content, 200)
        .await
        .unwrap();
    let docs = backend.0.lock().unwrap().0.clone();
    let id = client.doc_id("Notes/a.md");
    assert!(id.starts_with("f:"));
    let meta = assert_livesync_shape(&docs, &id, "Notes/a.md", &content);
    assert!(meta["mtime"].as_i64().unwrap() > 0);
    assert!(meta["ctime"].as_i64().unwrap() > 0);
    assert!(meta["children"].as_array().unwrap().len() > 1);
    // Nothing else was written.
    assert_eq!(docs.len(), 1 + note_children(&docs, &id).len());
}

/// Asserts that note `id` in `docs` has the shape LiveSync writes for the
/// markdown note `path` holding `content`, with every chunk it names, and
/// returns its decrypted metadata.
fn assert_livesync_shape(
    docs: &HashMap<String, Value>,
    id: &str,
    path: &str,
    content: &str,
) -> Value {
    let note = &docs[id];
    assert_eq!(
        keys(note),
        BTreeSet::from([
            "_id", "_rev", "children", "ctime", "eden", "mtime", "path", "size", "type"
        ])
    );
    assert_eq!(note["type"], "plain");
    assert_eq!(note["children"], json!([]));
    assert_eq!(note["eden"], json!({}));
    for zeroed in ["ctime", "mtime", "size"] {
        assert_eq!(note[zeroed], 0, "{zeroed}");
    }

    let meta = meta(note);
    assert_eq!(
        keys(&meta),
        BTreeSet::from(["children", "ctime", "mtime", "path", "size"])
    );
    assert_eq!(meta["path"], path);
    assert_eq!(meta["size"], content.len());
    let children: Vec<&str> = meta["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();

    let mut joined = String::new();
    for child in children {
        assert!(child.starts_with("h:+"), "{child}");
        let chunk = &docs[child];
        assert_eq!(
            keys(chunk),
            BTreeSet::from(["_id", "_rev", "data", "e_", "type"])
        );
        assert_eq!(chunk["type"], "leaf");
        assert_eq!(chunk["e_"], true);
        let data = chunk["data"].as_str().unwrap();
        assert!(data.starts_with("%="), "HKDF format");
        // The plaintext of a `plain` chunk is the raw text, not base64.
        joined.push_str(&crypto().decrypt(data).unwrap());
    }
    assert_eq!(joined, content);
    meta
}

fn note_children(docs: &HashMap<String, Value>, id: &str) -> BTreeSet<String> {
    meta(&docs[id])["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn an_empty_note_has_no_chunks() {
    let (client, backend) = encrypted();
    client.put_note("e.md", "").await.unwrap();
    let doc = backend.0.lock().unwrap().0[&client.doc_id("e.md")].clone();
    assert_eq!(meta(&doc)["children"], json!([]));
    assert_eq!(meta(&doc)["size"], 0);
    assert_eq!(client.get_note("e.md").await.unwrap(), "");
}

#[tokio::test]
async fn a_plaintext_note_has_raw_chunks_and_no_encryption_marks() {
    let backend = Backend::default();
    let client = LiveSyncClient::with_local_settings(
        backend.clone(),
        None,
        None,
        LiveSyncSettings::default(),
    )
    .unwrap();
    client.put_note("p.md", "plain text\n").await.unwrap();
    let docs = backend.0.lock().unwrap().0.clone();
    let note = &docs[&client.doc_id("p.md")];
    assert_eq!(
        keys(note),
        BTreeSet::from([
            "_id", "_rev", "children", "ctime", "eden", "mtime", "path", "size", "type"
        ])
    );
    assert_eq!(note["type"], "plain");
    assert_eq!(note["path"], "p.md");
    assert_eq!(note["size"], 11);
    let chunk = &docs[note["children"][0].as_str().unwrap()];
    assert_eq!(keys(chunk), BTreeSet::from(["_id", "_rev", "data", "type"]));
    assert_eq!(chunk["data"], "plain text\n");
}

/// The shape this crate wrote before: `type: "newnote"`, `data: ""` and
/// `e_: true` on the note, raw text in the encrypted chunks.
fn legacy_note(client: &LiveSyncClient<Backend>, backend: &Backend, path: &str, text: &str) {
    let crypto = crypto();
    let chunk_id = "h:+legacy0001".to_string();
    let meta = json!({"path": path, "mtime": 1000, "ctime": 500, "size": text.len(), "children": [chunk_id]});
    let note = json!({
        "_id": client.doc_id(path),
        "_rev": "1-legacy",
        "path": format!("/\\:{}", crypto.encrypt(&meta.to_string()).unwrap()),
        "data": "",
        "mtime": 0, "ctime": 0, "size": 0,
        "type": "newnote",
        "children": [],
        "e_": true,
        "eden": {},
    });
    let chunk = json!({"_id": chunk_id, "_rev": "1-c", "type": "leaf", "data": crypto.encrypt(text).unwrap(), "e_": true});
    let mut s = backend.0.lock().unwrap();
    s.0.insert(chunk_id, chunk);
    s.0.insert(client.doc_id(path), note);
}

#[tokio::test]
async fn an_old_shape_note_reads_and_a_rewrite_fixes_its_shape() {
    let (client, backend) = encrypted();
    legacy_note(&client, &backend, "Old.md", "written by the old writer\n");
    let doc = backend.0.lock().unwrap().0[&client.doc_id("Old.md")].clone();
    let decoded = client
        .decode_note_documents(&[doc], &|_| true)
        .await
        .unwrap()
        .remove(0)
        .unwrap()
        .unwrap();
    assert!(decoded.legacy_shape);
    assert_eq!(
        decoded.content.as_deref(),
        Some("written by the old writer\n")
    );
    assert_eq!(
        client.get_note("Old.md").await.unwrap(),
        "written by the old writer\n"
    );

    client
        .put_note_conditional(
            "Old.md",
            "rewritten\n",
            WriteCondition::ContentHash(&content_hash("written by the old writer\n")),
        )
        .await
        .unwrap();
    let doc = backend.0.lock().unwrap().0[&client.doc_id("Old.md")].clone();
    assert!(doc.get("data").is_none() && doc.get("e_").is_none());
    assert_eq!(doc["type"], "plain");
    // The rewrite keeps the note's creation time.
    assert_eq!(meta(&doc)["ctime"], 500);
    let decoded = client
        .decode_note_documents(&[doc], &|_| true)
        .await
        .unwrap()
        .remove(0)
        .unwrap()
        .unwrap();
    assert!(!decoded.legacy_shape);
    assert_eq!(decoded.content.as_deref(), Some("rewritten\n"));
}

#[tokio::test]
async fn creating_over_a_soft_deleted_note_undeletes_it_on_its_revision() {
    let (client, backend) = encrypted();
    client.put_note("d.md", "old\n").await.unwrap();
    let id = client.doc_id("d.md");
    {
        let mut s = backend.0.lock().unwrap();
        let doc = s.0.get_mut(&id).unwrap();
        doc["deleted"] = true.into();
    }
    assert!(matches!(
        client
            .put_note_conditional("d.md", "x", WriteCondition::MustNotExist)
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
    let rev = client
        .put_note_conditional_rev("d.md", "new\n", WriteCondition::MissingOrDeleted)
        .await
        .unwrap();
    let doc = backend.0.lock().unwrap().0[&id].clone();
    // This test backend does not report revisions.
    assert_eq!(rev, None);
    assert_eq!(doc["_rev"], "4-x", "written on the deleted revision");
    assert!(doc.get("deleted").is_none());
    assert_eq!(client.get_note("d.md").await.unwrap(), "new\n");
    assert!(matches!(
        client
            .put_note_conditional("d.md", "again", WriteCondition::MissingOrDeleted)
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
    // A conditional write names the spelling it read; another spelling is a
    // rename it has not seen.
    assert!(matches!(
        client
            .put_note_at(
                &id,
                "D.md",
                "by id\n",
                WriteCondition::ContentHash(&content_hash("new\n"))
            )
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
    client
        .put_note_at(
            &id,
            "d.md",
            "by id\n",
            WriteCondition::ContentHash(&content_hash("new\n")),
        )
        .await
        .unwrap();
    assert_eq!(client.get_note("d.md").await.unwrap(), "by id\n");
}

/// LiveSync encrypts a note's Eden map as one value under
/// `h:++encrypted-hkdf` (`encryption.eden.ts`), with raw text inside for a
/// `plain` note.
#[tokio::test]
async fn an_encrypted_eden_is_read() {
    let (client, backend) = encrypted();
    let crypto = crypto();
    let eden = json!({"h:+eden1": {"data": "from eden\n", "epoch": 3}});
    let meta =
        json!({"path": "e.md", "mtime": 1, "ctime": 1, "size": 10, "children": ["h:+eden1"]});
    let id = client.doc_id("e.md");
    let note = json!({
        "_id": id, "_rev": "1-a",
        "path": format!("/\\:{}", crypto.encrypt(&meta.to_string()).unwrap()),
        "mtime": 0, "ctime": 0, "size": 0, "children": [], "type": "plain",
        "eden": {"h:++encrypted-hkdf": {"data": crypto.encrypt(&eden.to_string()).unwrap(), "epoch": 999999}},
    });
    backend.0.lock().unwrap().0.insert(id.clone(), note.clone());
    assert_eq!(client.get_note("e.md").await.unwrap(), "from eden\n");
    let decoded = client
        .decode_note_documents(&[note], &|_| true)
        .await
        .unwrap()
        .remove(0)
        .unwrap()
        .unwrap();
    assert_eq!(decoded.content.as_deref(), Some("from eden\n"));
    assert!(!decoded.legacy_shape);
}

/// Chunk IDs are content hashes. A chunk that already exists, or that
/// another writer stores at the same moment (a conflict), counts as stored
/// when it holds the same text, and fails the write when it holds other
/// text (livesync-commonlib `ChunkManager`: "Inconsistent chunk data").
#[tokio::test]
async fn an_existing_chunk_is_reused_only_when_it_holds_the_same_text() {
    let (client, backend) = encrypted();
    client.put_note("a.md", "shared text\n").await.unwrap();
    let chunk = meta(&backend.0.lock().unwrap().0[&client.doc_id("a.md")])["children"][0]
        .as_str()
        .unwrap()
        .to_string();
    // Another writer stored the identical chunk just before us.
    backend.hide_once(std::slice::from_ref(&chunk));
    client.put_note("b.md", "shared text\n").await.unwrap();
    assert_eq!(client.get_note("b.md").await.unwrap(), "shared text\n");
    // A different text under the same ID.
    {
        let mut s = backend.0.lock().unwrap();
        let doc = s.0.get_mut(&chunk).unwrap();
        doc["data"] = crypto().encrypt("other text\n").unwrap().into();
    }
    assert!(matches!(
        client.put_note("c.md", "shared text\n").await,
        Err(LiveSyncError::ChunkCollision(_))
    ));
    assert!(backend
        .0
        .lock()
        .unwrap()
        .0
        .get(&client.doc_id("c.md"))
        .is_none());
}

fn remote(salt: &str, tweaks: TweakValues, locked: bool) -> RemoteSettings {
    RemoteSettings {
        pbkdf2salt: salt.into(),
        protocol_version: None,
        tweak_values: TweakValues {
            encrypt: Some(true),
            use_path_obfuscation: Some(true),
            ..tweaks
        },
        locked,
    }
}

/// A client opened from the database's own settings, as the vault opens it.
fn opened(tweaks: TweakValues) -> (LiveSyncClient<Backend>, Backend) {
    let backend = Backend::default();
    let settings = remote(SALT, tweaks, false);
    *backend.2.lock().unwrap() = Some(settings.clone());
    let client =
        LiveSyncClient::from_remote_settings(backend.clone(), Some(PASS), &settings).unwrap();
    (client, backend)
}

fn first_chunk(client: &LiveSyncClient<Backend>, backend: &Backend, path: &str) -> String {
    meta(&backend.0.lock().unwrap().0[&client.doc_id(path)])["children"][0]
        .as_str()
        .unwrap()
        .to_string()
}

/// LiveSync's strict E2EE reader refuses a chunk without `e_: true` and
/// one whose data lacks the `%=` prefix (encryption.policy.ts,
/// encryption.ts), so neither may be reused by a new note.
#[tokio::test]
async fn an_unmarked_or_unprefixed_chunk_is_not_reused() {
    let (client, backend) = encrypted();
    client.put_note("a.md", "shared text\n").await.unwrap();
    let chunk = first_chunk(&client, &backend, "a.md");
    backend
        .0
        .lock()
        .unwrap()
        .0
        .get_mut(&chunk)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("e_");
    assert!(matches!(
        client.put_note("b.md", "shared text\n").await,
        Err(LiveSyncError::ChunkCollision(_))
    ));
    {
        let mut s = backend.0.lock().unwrap();
        let doc = s.0.get_mut(&chunk).unwrap();
        doc["e_"] = true.into();
        let data = doc["data"]
            .as_str()
            .unwrap()
            .strip_prefix("%=")
            .unwrap()
            .to_string();
        doc["data"] = data.into();
    }
    assert!(matches!(
        client.put_note("c.md", "shared text\n").await,
        Err(LiveSyncError::ChunkCollision(_))
    ));
    assert!(
        client.get_note("a.md").await.is_err(),
        "prefix-less chunk data was decrypted"
    );
}

fn plugin_binary_note(
    client: &LiveSyncClient<Backend>,
    backend: &Backend,
    path: &str,
    bytes: &[u8],
) -> Value {
    use base64::Engine;
    let crypto = crypto();
    let chunk_id = "h:+plugin0001".to_string();
    let meta = json!({"path": path, "mtime": 1000, "ctime": 500, "size": bytes.len(), "children": [chunk_id]});
    let note = json!({
        "_id": client.doc_id(path),
        "_rev": "1-p",
        "path": format!("/\\:{}", crypto.encrypt(&meta.to_string()).unwrap()),
        "mtime": 0, "ctime": 0, "size": 0,
        "type": "newnote",
        "children": [],
        "eden": {},
    });
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let chunk = json!({"_id": chunk_id, "_rev": "1-c", "type": "leaf", "data": crypto.encrypt(&b64).unwrap(), "e_": true});
    let mut s = backend.0.lock().unwrap();
    s.0.insert(chunk_id, chunk);
    s.0.insert(client.doc_id(path), note.clone());
    note
}

/// LiveSync stores a file it reads as binary as `newnote` with base64
/// chunks; only this crate's earlier writer (marked by `data` or `e_` on
/// the note document) stored raw text under that type.
#[tokio::test]
async fn a_plugin_binary_note_is_decoded_from_base64() {
    let (client, backend) = encrypted();
    let note = plugin_binary_note(&client, &backend, "bin.md", b"hello\n");
    assert_eq!(client.get_note("bin.md").await.unwrap(), "hello\n");
    let decoded = client
        .decode_note_documents(&[note], &|_| true)
        .await
        .unwrap();
    let doc = decoded.into_iter().next().unwrap().unwrap().unwrap();
    assert_eq!(doc.content.as_deref(), Some("hello\n"));

    let note = plugin_binary_note(&client, &backend, "raw.md", &[0xff, 0xfe, 0]);
    assert!(client.get_note("raw.md").await.is_err());
    let decoded = client
        .decode_note_documents(&[note], &|_| true)
        .await
        .unwrap();
    assert!(decoded.into_iter().next().unwrap().is_err());
}

/// LiveSync refuses to write over a legacy inline document (`type`
/// `notes`), EntryManagerImpls.ts L350-358.
#[tokio::test]
async fn a_legacy_inline_document_is_never_overwritten() {
    let (client, backend) = encrypted();
    let id = client.doc_id("old.md");
    let old =
        json!({"_id": id, "_rev": "1-old", "path": "old.md", "type": "notes", "data": "inline"});
    backend.0.lock().unwrap().0.insert(id.clone(), old.clone());
    assert!(client.put_note("old.md", "new\n").await.is_err());
    let mut deleted = old.clone();
    deleted["deleted"] = true.into();
    backend
        .0
        .lock()
        .unwrap()
        .0
        .insert(id.clone(), deleted.clone());
    assert!(client
        .put_note_conditional("old.md", "new\n", WriteCondition::MissingOrDeleted)
        .await
        .is_err());
    assert_eq!(backend.0.lock().unwrap().0[&id], deleted);
}

/// LiveSync marks compressed data with `\u{e}LZ\u{1d}` and raw DEFLATE in
/// base64 (pouchdb/compress.ts); it reads it after decrypting
/// (diagnostics/couchdb.ts L108). The vector is `zlib.deflateRawSync`.
#[tokio::test]
async fn compressed_chunks_are_inflated() {
    const DEFLATED: &str = "y0jNyclXSM7PLShKLS5OTeECAA==";
    let (client, backend) = encrypted();
    client.put_note("c.md", "placeholder\n").await.unwrap();
    let chunk = first_chunk(&client, &backend, "c.md");
    let marked = format!("\u{e}LZ\u{1d}{DEFLATED}");
    backend.0.lock().unwrap().0.get_mut(&chunk).unwrap()["data"] =
        crypto().encrypt(&marked).unwrap().into();
    assert_eq!(client.get_note("c.md").await.unwrap(), "hello compressed\n");
}

/// A case-only rename keeps the document ID; an edit made against the old
/// spelling must not write it back.
#[tokio::test]
async fn an_edit_against_an_old_spelling_does_not_undo_a_rename() {
    let (client, backend) = encrypted();
    client.put_note("Plan.md", "a\n").await.unwrap();
    client.put_note("plan.md", "a\n").await.unwrap();
    let result = client
        .put_note_conditional(
            "Plan.md",
            "b\n",
            WriteCondition::ContentHash(&content_hash("a\n")),
        )
        .await;
    assert!(
        matches!(result, Err(LiveSyncError::PreconditionFailed(_))),
        "{result:?}"
    );
    let doc = backend.0.lock().unwrap().0[&client.doc_id("plan.md")].clone();
    assert_eq!(meta(&doc)["path"], "plan.md");
}

#[tokio::test]
async fn the_core_writer_refuses_settings_it_does_not_write() {
    let (client, backend) = opened(TweakValues {
        handle_filename_case_sensitive: Some(true),
        ..Default::default()
    });
    assert!(client.put_note("a.md", "x\n").await.is_err());
    assert!(backend.0.lock().unwrap().0.is_empty());
}

/// The salt and lock are read again after the chunks and right before the
/// note document, so a rebuild during the write leaves no note encrypted
/// with the old key.
#[tokio::test]
async fn the_salt_and_lock_are_checked_right_before_the_note_is_written() {
    let (client, backend) = opened(TweakValues::default());
    client.put_note("a.md", "first\n").await.unwrap();
    let log = backend.3.lock().unwrap().clone();
    let note_put = log.iter().position(|e| e.starts_with("put f:")).unwrap();
    let last_chunk = log.iter().rposition(|e| e.starts_with("put h:")).unwrap();
    assert_eq!(log[note_put - 1], "settings", "{log:?}");
    assert!(last_chunk < note_put - 1, "{log:?}");

    *backend.2.lock().unwrap() = Some(remote(
        "b3RoZXJzYWx0b3RoZXJzYQ==",
        TweakValues::default(),
        false,
    ));
    assert!(matches!(
        client.put_note("b.md", "second\n").await,
        Err(LiveSyncError::DatabaseRebuilt)
    ));
    assert!(!backend
        .0
        .lock()
        .unwrap()
        .0
        .contains_key(&client.doc_id("b.md")));

    *backend.2.lock().unwrap() = Some(remote(SALT, TweakValues::default(), true));
    assert!(matches!(
        client.put_note("c.md", "third\n").await,
        Err(LiveSyncError::WritesBlocked(_))
    ));
    assert!(!backend
        .0
        .lock()
        .unwrap()
        .0
        .contains_key(&client.doc_id("c.md")));
}

/// A shape repair rewrites an old-shape note in LiveSync's shape with the
/// same text and the same creation and modification times, on top of the
/// revision it was read at.
#[tokio::test]
async fn a_shape_repair_keeps_text_and_times() {
    let (client, backend) = encrypted();
    let text = "written by the old writer\n";
    legacy_note(&client, &backend, "Old.md", text);
    let id = client.doc_id("Old.md");
    let rev = client
        .rewrite_note_at(
            &id,
            "Old.md",
            text,
            "1-legacy",
            NoteTimes {
                ctime: 500,
                mtime: 1000,
            },
        )
        .await
        .unwrap();
    let docs = backend.0.lock().unwrap().0.clone();
    // This backend does not report the new revision.
    assert_eq!(rev, None);
    assert_ne!(docs[&id]["_rev"], "1-legacy");
    let meta = assert_livesync_shape(&docs, &id, "Old.md", text);
    assert_eq!(meta["ctime"], 500);
    assert_eq!(meta["mtime"], 1000);
    let decoded = client
        .decode_note_documents(&[docs[&id].clone()], &|_| true)
        .await
        .unwrap()
        .remove(0)
        .unwrap()
        .unwrap();
    assert!(!decoded.legacy_shape);
    assert_eq!((decoded.ctime, decoded.mtime), (500, 1000));
}

/// A shape repair is written only over the revision it was read at.
#[tokio::test]
async fn a_shape_repair_of_another_revision_is_refused() {
    let (client, backend) = encrypted();
    legacy_note(&client, &backend, "Old.md", "old\n");
    let id = client.doc_id("Old.md");
    let before = backend.0.lock().unwrap().0[&id].clone();
    let result = client
        .rewrite_note_at(
            &id,
            "Old.md",
            "old\n",
            "1-other",
            NoteTimes {
                ctime: 500,
                mtime: 1000,
            },
        )
        .await;
    assert!(
        matches!(
            result,
            Err(livesync_core::WriteFailure {
                error: LiveSyncError::PreconditionFailed(_),
                note_sent: false
            })
        ),
        "{result:?}"
    );
    assert_eq!(backend.0.lock().unwrap().0[&id], before);
    let missing = client
        .rewrite_note_at(
            &client.doc_id("None.md"),
            "None.md",
            "x",
            "1-legacy",
            NoteTimes { ctime: 1, mtime: 1 },
        )
        .await;
    assert!(
        matches!(
            missing,
            Err(livesync_core::WriteFailure {
                error: LiveSyncError::PreconditionFailed(_),
                note_sent: false
            })
        ),
        "{missing:?}"
    );
}

/// A change to the encryption or path-obfuscation settings while a write
/// is under way stops it before the note document: the note would be
/// stored in a form the vault no longer uses. LiveSync marks both as
/// needing a rebuild (`tweak.definition.ts`, `reconstruction: "required"`),
/// which may keep the salt.
#[tokio::test]
async fn a_change_to_encryption_settings_stops_the_write() {
    for change in [
        |t: &mut TweakValues| t.use_path_obfuscation = Some(false),
        |t: &mut TweakValues| t.encrypt = Some(false),
    ] {
        let (client, backend) = opened(TweakValues::default());
        let mut settings = remote(SALT, TweakValues::default(), false);
        change(&mut settings.tweak_values);
        *backend.2.lock().unwrap() = Some(settings);
        assert!(matches!(
            client.put_note("a.md", "text\n").await,
            Err(LiveSyncError::WritesBlocked(_))
        ));
        assert!(!backend
            .0
            .lock()
            .unwrap()
            .0
            .contains_key(&client.doc_id("a.md")));
    }
}

/// LiveSync inflates a piece that starts with its compression marker, so a
/// text with the marker where a chunk begins is refused before anything is
/// stored.
#[tokio::test]
async fn text_with_the_compression_marker_at_a_chunk_start_is_refused() {
    let (client, backend) = opened(TweakValues::default());
    let before = backend.0.lock().unwrap().0.len();
    assert!(matches!(
        client.put_note("m.md", "\u{e}LZ\u{1d}q6hAAAA=").await,
        Err(LiveSyncError::Unrepresentable(_))
    ));
    assert_eq!(backend.0.lock().unwrap().0.len(), before);
    client
        .put_note("n.md", "text with \u{e}LZ\u{1d} inside\n")
        .await
        .unwrap();
}

/// Chunk IDs match LiveSync's, so a write can meet a chunk the plugin
/// stored for the same text. It is read the way the reader reads chunks:
/// one that decodes to the same text is reused, as the plugin does; one
/// that decodes to other text, or that the reader cannot decode, is a
/// collision and nothing of the note is written. The reader decodes V2
/// (HKDF, `%=`) data, compressed or not; it cannot decrypt the formats
/// before HKDF (`%` without `=`) or V1 (`[…]`), so those are collisions.
#[tokio::test]
async fn an_existing_chunk_is_reused_only_when_it_decodes_to_the_same_text() {
    use base64::Engine;
    let text = "hello compressed\n";
    let deflated = base64::engine::general_purpose::STANDARD
        .encode(miniz_oxide::deflate::compress_to_vec(text.as_bytes(), 6));
    let cases: Vec<(&str, String, bool)> = vec![
        ("V2", crypto().encrypt(text).unwrap(), true),
        (
            "V2 compressed",
            crypto()
                .encrypt(&format!("\u{e}LZ\u{1d}{deflated}"))
                .unwrap(),
            true,
        ),
        ("V2 other text", crypto().encrypt("other\n").unwrap(), false),
        (
            "before HKDF",
            format!("%{}", &crypto().encrypt(text).unwrap()[2..]),
            false,
        ),
        (
            "V1",
            "[\"aGVsbG8=\",\"aXY=\",\"c2FsdA==\"]".to_string(),
            false,
        ),
    ];
    for (scheme, data, reused) in cases {
        let (client, backend) = encrypted();
        client.put_note("a.md", text).await.unwrap();
        let chunk = first_chunk(&client, &backend, "a.md");
        backend.0.lock().unwrap().0.get_mut(&chunk).unwrap()["data"] = data.clone().into();
        let result = client.put_note("b.md", text).await;
        let stored = backend.0.lock().unwrap().0[&chunk]["data"].clone();
        assert_eq!(stored, data, "{scheme}: the existing chunk was rewritten");
        if reused {
            assert!(result.is_ok(), "{scheme}: {result:?}");
            assert_eq!(first_chunk(&client, &backend, "b.md"), chunk, "{scheme}");
            assert_eq!(client.get_note("b.md").await.unwrap(), text, "{scheme}");
        } else {
            assert!(
                matches!(result, Err(LiveSyncError::ChunkCollision(_))),
                "{scheme}: {result:?}"
            );
            assert!(
                !backend
                    .0
                    .lock()
                    .unwrap()
                    .0
                    .contains_key(&client.doc_id("b.md")),
                "{scheme}"
            );
        }
    }
}

/// The check right before the note document also stops a write when the
/// vault stops publishing its encryption setting (it would then open
/// read-only) or moves to another LiveSync protocol version (it would not
/// open at all).
#[tokio::test]
async fn a_vanished_encrypt_setting_or_new_protocol_stops_the_write() {
    let changes: [fn(&mut RemoteSettings); 2] = [
        |s| s.tweak_values.encrypt = None,
        |s| s.protocol_version = Some(3),
    ];
    for change in changes {
        let (client, backend) = opened(TweakValues::default());
        let mut settings = remote(SALT, TweakValues::default(), false);
        change(&mut settings);
        *backend.2.lock().unwrap() = Some(settings);
        assert!(matches!(
            client.put_note("a.md", "text\n").await,
            Err(LiveSyncError::WritesBlocked(_))
        ));
        assert!(!backend
            .0
            .lock()
            .unwrap()
            .0
            .contains_key(&client.doc_id("a.md")));
    }
}
