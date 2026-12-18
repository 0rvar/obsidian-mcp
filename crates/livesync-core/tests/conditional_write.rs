use async_trait::async_trait;
use livesync_core::{
    content_hash, LiveSyncClient, LiveSyncError, LiveSyncSettings, RemoteSettings, SyncBackend,
    WriteCondition,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("missing")]
    Missing,
    #[error("unavailable")]
    Unavailable,
    #[error("conflict")]
    Conflict,
}
#[derive(Default)]
struct State {
    docs: HashMap<String, Value>,
    unavailable: bool,
    race: bool,
    writes: usize,
}
#[derive(Clone, Default)]
struct Backend(Arc<Mutex<State>>);
#[async_trait]
impl SyncBackend for Backend {
    type Error = Error;
    fn is_not_found(e: &Error) -> bool {
        matches!(e, Error::Missing)
    }
    async fn get_remote_settings(&self) -> Result<RemoteSettings, Error> {
        unreachable!()
    }
    async fn list_note_documents(&self) -> Result<Vec<Value>, Error> {
        Ok(self.0.lock().unwrap().docs.values().cloned().collect())
    }
    async fn get_document_with_conflicts(&self, id: &str) -> Result<Value, Error> {
        self.get_document(id).await
    }
    async fn get_document(&self, id: &str) -> Result<Value, Error> {
        let mut s = self.0.lock().unwrap();
        if s.unavailable {
            return Err(Error::Unavailable);
        }
        let doc = s.docs.get(id).cloned().ok_or(Error::Missing)?;
        if s.race {
            s.docs.get_mut(id).unwrap()["_rev"] = "2-concurrent".into();
        }
        Ok(doc)
    }
    async fn bulk_get_documents(&self, ids: &[String]) -> Result<HashMap<String, Value>, Error> {
        let s = self.0.lock().unwrap();
        Ok(ids
            .iter()
            .filter_map(|id| s.docs.get(id).map(|d| (id.clone(), d.clone())))
            .collect())
    }
    async fn put_document(&self, id: &str, rev: Option<&str>, mut doc: Value) -> Result<(), Error> {
        let mut s = self.0.lock().unwrap();
        let current = s.docs.get(id).and_then(|v| v["_rev"].as_str());
        if current != rev {
            return Err(Error::Conflict);
        }
        doc["_rev"] = "1-written".into();
        s.docs.insert(id.into(), doc);
        // Only note documents count; chunks may be stored ahead of a write
        // that then fails its condition.
        if s.docs[id]["type"] != "leaf" {
            s.writes += 1;
        }
        Ok(())
    }
    async fn get_document_rev(&self, id: &str) -> Result<Option<String>, Error> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .docs
            .get(id)
            .and_then(|v| v["_rev"].as_str().map(str::to_owned)))
    }
    async fn delete_document(&self, _: &str) -> Result<Option<String>, Error> {
        unreachable!()
    }
    async fn list_document_ids(
        &self,
        start: Option<&str>,
        end: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, Error> {
        let s = self.0.lock().unwrap();
        let mut ids: Vec<String> = s
            .docs
            .keys()
            .filter(|id| {
                start.is_none_or(|k| id.as_str() >= k) && end.is_none_or(|k| id.as_str() <= k)
            })
            .cloned()
            .collect();
        ids.sort();
        ids.truncate(limit);
        Ok(ids)
    }
    async fn changes(
        &self,
        _: &str,
        _: Option<std::time::Duration>,
        _: Option<usize>,
    ) -> Result<livesync_core::ChangesPage, Error> {
        unreachable!()
    }
}
fn setup() -> (LiveSyncClient<Backend>, Backend) {
    let backend = Backend::default();
    let client = LiveSyncClient::with_local_settings(
        backend.clone(),
        None,
        None,
        LiveSyncSettings::default(),
    )
    .unwrap();
    (client, backend)
}

#[tokio::test]
async fn create_requires_absence_and_update_requires_matching_content() {
    let (client, backend) = setup();
    client
        .put_note_conditional("a.md", "original", WriteCondition::MustNotExist)
        .await
        .unwrap();
    assert!(matches!(
        client
            .put_note_conditional("a.md", "overwrite", WriteCondition::MustNotExist)
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
    assert!(matches!(
        client
            .put_note_conditional(
                "a.md",
                "overwrite",
                WriteCondition::ContentHash(&content_hash("stale"))
            )
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
    assert_eq!(backend.0.lock().unwrap().writes, 1);
    client
        .put_note_conditional(
            "a.md",
            "updated",
            WriteCondition::ContentHash(&content_hash("original")),
        )
        .await
        .unwrap();
    assert_eq!(client.get_note("a.md").await.unwrap(), "updated");
}

#[tokio::test]
async fn concurrent_revision_cannot_be_overwritten_after_hash_check() {
    let (client, backend) = setup();
    client.put_note("a.md", "original").await.unwrap();
    backend.0.lock().unwrap().race = true;
    let result = client
        .put_note_conditional(
            "a.md",
            "overwrite",
            WriteCondition::ContentHash(&content_hash("original")),
        )
        .await;
    assert!(result.unwrap_err().to_string().contains("conflict"));
    assert_eq!(backend.0.lock().unwrap().writes, 1);
}

#[tokio::test]
async fn unavailable_fetch_is_never_treated_as_absence() {
    let (client, backend) = setup();
    backend.0.lock().unwrap().unavailable = true;
    assert!(client
        .put_note_conditional("a.md", "new", WriteCondition::MustNotExist)
        .await
        .unwrap_err()
        .to_string()
        .contains("unavailable"));
    assert_eq!(backend.0.lock().unwrap().writes, 0);
}

#[tokio::test]
async fn update_requires_existing_note_and_revision() {
    let (client, backend) = setup();
    assert!(matches!(
        client
            .put_note_conditional(
                "a.md",
                "new",
                WriteCondition::ContentHash(&content_hash(""))
            )
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
    client.put_note("a.md", "original").await.unwrap();
    for doc in backend.0.lock().unwrap().docs.values_mut() {
        doc.as_object_mut().unwrap().remove("_rev");
    }
    assert!(matches!(
        client
            .put_note_conditional(
                "a.md",
                "new",
                WriteCondition::ContentHash(&content_hash("original"))
            )
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
}

#[tokio::test]
async fn archive_paths_are_discoverable() {
    let (client, _) = setup();
    client.put_note("Archive/old.md", "old note").await.unwrap();
    let notes = client.list_notes().await.unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].path, "Archive/old.md");
}

#[test]
fn legacy_encryption_returns_error_for_short_iv() {
    let crypto = livesync_core::LiveSyncCrypto::new("test", &[0; 16]).unwrap();
    assert!(crypto
        .decrypt(r#"["","","00"]"#)
        .unwrap_err()
        .to_string()
        .contains("unsupported"));
}

#[tokio::test]
async fn soft_deleted_notes_cannot_be_read_or_resurrected_by_hash() {
    let (client, backend) = setup();
    client.put_note("a.md", "original").await.unwrap();
    for doc in backend.0.lock().unwrap().docs.values_mut() {
        doc["deleted"] = true.into();
    }
    assert!(matches!(
        client.get_note("a.md").await,
        Err(LiveSyncError::NoteNotFound(_))
    ));
    assert!(matches!(
        client
            .put_note_conditional(
                "a.md",
                "resurrected",
                WriteCondition::ContentHash(&content_hash("original"))
            )
            .await,
        Err(LiveSyncError::PreconditionFailed(_))
    ));
    assert_eq!(backend.0.lock().unwrap().writes, 1);
}

#[test]
fn remote_encryption_settings_must_match_local_credentials() {
    use livesync_core::TweakValues;
    let mut remote = RemoteSettings {
        pbkdf2salt: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        protocol_version: None,
        locked: false,
        tweak_values: TweakValues {
            encrypt: Some(false),
            use_path_obfuscation: Some(false),
            ..Default::default()
        },
    };
    assert!(LiveSyncClient::from_remote_settings(Backend::default(), None, &remote).is_ok());
    assert!(
        LiveSyncClient::from_remote_settings(Backend::default(), Some("secret"), &remote).is_err()
    );
    remote.tweak_values.encrypt = Some(true);
    remote.tweak_values.use_path_obfuscation = Some(true);
    assert!(LiveSyncClient::from_remote_settings(Backend::default(), None, &remote).is_err());
    assert!(LiveSyncClient::from_remote_settings(Backend::default(), Some(""), &remote).is_err());
    remote.tweak_values.use_path_obfuscation = Some(false);
    assert!(
        LiveSyncClient::from_remote_settings(Backend::default(), Some("secret"), &remote).is_err()
    );
    remote.tweak_values.encrypt = Some(false);
    remote.tweak_values.use_path_obfuscation = Some(true);
    assert!(LiveSyncClient::from_remote_settings(Backend::default(), None, &remote).is_err());
}

#[test]
fn missing_encryption_metadata_is_distinct_from_explicit_plaintext() {
    let mut remote = RemoteSettings {
        pbkdf2salt: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        protocol_version: None,
        locked: false,
        tweak_values: serde_json::from_value(serde_json::json!({})).unwrap(),
    };
    assert_eq!(remote.tweak_values.encrypt, None);
    assert!(LiveSyncClient::from_remote_settings(Backend::default(), None, &remote).is_ok());
    assert!(
        LiveSyncClient::from_remote_settings(Backend::default(), Some("secret"), &remote).is_ok()
    );
    remote.tweak_values =
        serde_json::from_value(serde_json::json!({"encrypt":false,"usePathObfuscation":false}))
            .unwrap();
    assert!(LiveSyncClient::from_remote_settings(Backend::default(), None, &remote).is_ok());
    remote.protocol_version = Some(2);
    assert!(LiveSyncClient::from_remote_settings(Backend::default(), None, &remote).is_ok());
    for version in [0, 1, 3] {
        remote.protocol_version = Some(version);
        assert!(LiveSyncClient::from_remote_settings(Backend::default(), None, &remote).is_err());
    }
}

#[tokio::test]
async fn note_documents_decode_with_their_chunks_and_soft_delete_flag() {
    let (client, backend) = setup();
    let long = "chunked content line\n".repeat(50);
    client
        .put_note_with_chunk_size("long.md", &long, 64)
        .await
        .unwrap();
    client.put_note("short.md", "inline").await.unwrap();
    client.put_note("gone.md", "x").await.unwrap();
    let docs = backend.0.lock().unwrap().docs.clone();
    let doc = |path: &str| docs[&client.doc_id(path)].clone();
    let mut gone = doc("gone.md");
    gone["deleted"] = true.into();
    let leaf = docs.values().find(|d| d["type"] == "leaf").unwrap().clone();
    let tombstone = serde_json::json!({"_id": "x", "_deleted": true});
    let decoded = client
        .decode_note_documents(
            &[doc("long.md"), doc("short.md"), gone, leaf, tombstone],
            &|_| true,
        )
        .await
        .unwrap();
    let decoded: Vec<_> = decoded.into_iter().map(Result::unwrap).collect();
    let long_doc = decoded[0].as_ref().unwrap();
    assert_eq!(
        (long_doc.path.as_str(), long_doc.content.as_deref()),
        ("long.md", Some(long.as_str()))
    );
    assert_eq!(
        decoded[1].as_ref().unwrap().content.as_deref(),
        Some("inline")
    );
    let gone = decoded[2].as_ref().unwrap();
    assert!(gone.deleted && gone.content.is_none() && gone.path == "gone.md");
    assert!(decoded[3].is_none() && decoded[4].is_none());

    // A chunk the database does not have fails that document alone.
    let mut broken = doc("long.md");
    broken["children"][0] = "h:missing".into();
    let decoded = client
        .decode_note_documents(&[broken, doc("short.md")], &|p| p != "short.md")
        .await
        .unwrap();
    assert!(matches!(decoded[0], Err(LiveSyncError::MissingChunk(_))));
    // A note the caller does not want comes back without its content.
    let skipped = decoded[1].as_ref().unwrap().as_ref().unwrap();
    assert!(skipped.content.is_none() && !skipped.deleted);
    // Plaintext documents prove nothing about a passphrase.
    assert_eq!(client.check_passphrase(&doc("short.md")), None);
}
