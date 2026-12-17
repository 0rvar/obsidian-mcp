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
    RemoteSettings, SyncBackend, WriteCondition,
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

#[derive(Clone, Default)]
struct Backend(
    Arc<Mutex<(HashMap<String, Value>, u64)>>,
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
        unreachable!()
    }
    async fn list_note_documents(&self) -> Result<Vec<Value>, Error> {
        unreachable!()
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
    let note = &docs[&id];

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
    assert_eq!(meta["path"], "Notes/a.md");
    assert_eq!(meta["size"], content.len());
    assert!(meta["mtime"].as_i64().unwrap() > 0);
    assert!(meta["ctime"].as_i64().unwrap() > 0);
    let children: Vec<&str> = meta["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert!(children.len() > 1);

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
    // Nothing else was written.
    assert_eq!(docs.len(), 1 + note_children(&docs, &id).len());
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
    // A write at a known document ID uses that ID, whatever the path derives.
    client
        .put_note_at(
            &id,
            "D.md",
            "by id\n",
            WriteCondition::ContentHash(&content_hash("new\n")),
        )
        .await
        .unwrap();
    assert_eq!(meta(&backend.0.lock().unwrap().0[&id])["path"], "D.md");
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
