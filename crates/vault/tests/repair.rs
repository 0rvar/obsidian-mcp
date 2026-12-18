//! Repairing notes stored by this crate's earlier writer (commit 77dc3df)
//! in the shape LiveSync writes. The old documents are built here exactly
//! as that writer stored them (`put_note_conditional` there): the note
//! document `{_id, path: "/\:" + encrypted meta, data: "", mtime: 0,
//! ctime: 0, size: 0, type: "newnote", children: [], e_: true, eden}`,
//! chunks `{_id, type: "leaf", data: encrypted raw text, e_: true}`, Eden
//! entries `{data: encrypted raw text, epoch}` keyed by chunk ID, and the
//! metadata `{path, mtime, ctime, size, children}`.

use std::time::{Duration, Instant};

use base64::Engine;
use livesync_core::{LiveSyncClient, LiveSyncCrypto, NoteDocument, SyncBackend};
use obsidian_vault::memory::{MemoryBackend, SALT};
use obsidian_vault::{LegacyNote, RepairOutcome, SkipReason, Vault, VaultError, VaultOptions};
use serde_json::{json, Value};

/// A note's text in pieces, each kept in Eden (`true`) or as a chunk.
type Pieces<'a> = Vec<(&'a str, bool)>;
/// A change made to a note document as it is stored.
type Change = Box<dyn FnOnce(&mut Value) + Send>;

const PASS: &str = "correct horse";
/// 2023-11-14, long before any test runs: a repair that stamped the
/// current time would show.
const OLD_MTIME: i64 = 1_700_000_000_000;

fn options() -> VaultOptions {
    VaultOptions {
        ready_timeout: Duration::from_secs(5),
        longpoll_timeout: Duration::from_millis(200),
        ..Default::default()
    }
}

async fn start(backend: &MemoryBackend) -> Vault<MemoryBackend> {
    let vault = Vault::start(backend.clone(), Some(PASS), options())
        .await
        .unwrap();
    vault.wait_ready(Duration::from_secs(5)).await.unwrap();
    vault
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

fn version(content: &str) -> String {
    livesync_core::content_hash(content)[..12].to_string()
}

fn crypto() -> LiveSyncCrypto {
    let salt = base64::engine::general_purpose::STANDARD
        .decode(SALT)
        .unwrap();
    LiveSyncCrypto::new(PASS, &salt).unwrap()
}

async fn vault_and_client() -> (MemoryBackend, LiveSyncClient<MemoryBackend>) {
    let b = MemoryBackend::encrypted();
    let c = LiveSyncClient::new(b.clone(), Some(PASS)).await.unwrap();
    c.put_note("current.md", "in the current shape\n")
        .await
        .unwrap();
    (b, c)
}

/// Stores `path` as the old writer did, its text split into `pieces`,
/// each kept in Eden (`true`) or as a chunk document. `ctime: None` leaves
/// the creation time out of the metadata. Returns the document ID.
async fn old_writer_note(
    b: &MemoryBackend,
    c: &LiveSyncClient<MemoryBackend>,
    path: &str,
    pieces: &[(&str, bool)],
    ctime: Option<i64>,
) -> String {
    let crypto = crypto();
    let id = c.doc_id(path);
    let mut children = Vec::new();
    let mut eden = serde_json::Map::new();
    for (i, (piece, in_eden)) in pieces.iter().enumerate() {
        let chunk_id = format!("h:+old{}{i}", &id[2..12]);
        let data = crypto.encrypt(piece).unwrap();
        if *in_eden {
            eden.insert(chunk_id.clone(), json!({"data": data, "epoch": OLD_MTIME}));
        } else {
            b.put_document_rev(
                &chunk_id,
                None,
                json!({"_id": chunk_id, "type": "leaf", "data": data, "e_": true}),
            )
            .await
            .unwrap();
        }
        children.push(chunk_id);
    }
    let text: String = pieces.iter().map(|(p, _)| *p).collect();
    let mut meta =
        json!({"path": path, "mtime": OLD_MTIME, "size": text.len(), "children": children});
    if let Some(ctime) = ctime {
        meta["ctime"] = ctime.into();
    }
    let note = json!({
        "_id": id,
        "path": format!("/\\:{}", crypto.encrypt(&meta.to_string()).unwrap()),
        "data": "",
        "mtime": 0,
        "ctime": 0,
        "size": 0,
        "type": "newnote",
        "children": [],
        "e_": true,
        "eden": Value::Object(eden),
    });
    b.put_document_rev(&id, None, note).await.unwrap();
    id
}

/// A binary file as the LiveSync plugin stores it: `newnote`, base64 in
/// the chunk, no `data` or `e_` on the note document.
async fn plugin_binary_note(
    b: &MemoryBackend,
    c: &LiveSyncClient<MemoryBackend>,
    path: &str,
    bytes: &[u8],
) -> String {
    let crypto = crypto();
    let id = c.doc_id(path);
    let chunk_id = format!("h:+bin{}", &id[2..12]);
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    b.put_document_rev(
        &chunk_id,
        None,
        json!({"_id": chunk_id, "type": "leaf", "data": crypto.encrypt(&b64).unwrap(), "e_": true}),
    )
    .await
    .unwrap();
    let meta = json!({"path": path, "mtime": OLD_MTIME, "ctime": OLD_MTIME, "size": bytes.len(), "children": [chunk_id]});
    b.put_document_rev(
        &id,
        None,
        json!({
            "_id": id,
            "path": format!("/\\:{}", crypto.encrypt(&meta.to_string()).unwrap()),
            "mtime": 0, "ctime": 0, "size": 0,
            "type": "newnote",
            "children": [],
            "eden": {},
        }),
    )
    .await
    .unwrap();
    id
}

async fn decoded(b: &MemoryBackend, c: &LiveSyncClient<MemoryBackend>, id: &str) -> NoteDocument {
    let doc = b.document(id).unwrap();
    c.decode_note_documents(&[doc], &|_| true)
        .await
        .unwrap()
        .remove(0)
        .unwrap()
        .unwrap()
}

/// Rewrites the encrypted metadata of a note document with `change`.
fn retouch_meta(doc: &mut Value, change: impl FnOnce(&mut Value)) {
    let crypto = crypto();
    let path = doc["path"].as_str().unwrap();
    let mut meta: Value =
        serde_json::from_str(&crypto.decrypt(path.strip_prefix("/\\:").unwrap()).unwrap()).unwrap();
    change(&mut meta);
    doc["path"] = format!("/\\:{}", crypto.encrypt(&meta.to_string()).unwrap()).into();
}

fn rev_of(b: &MemoryBackend, id: &str) -> String {
    b.document(id).unwrap()["_rev"].as_str().unwrap().to_owned()
}

fn unverified_reason(outcome: RepairOutcome, id: &str, rev: Option<&str>) -> String {
    match outcome {
        RepairOutcome::Unverified {
            id: got,
            rev: got_rev,
            reason,
        } => {
            assert_eq!(got, id);
            assert_eq!(got_rev.as_deref(), rev);
            reason
        }
        other => panic!("{other:?}"),
    }
}

/// What the old writer stored is listed, sorted by path, with its stamps;
/// a note in the current shape and a binary file as the plugin stores it
/// (`newnote` without the old writer's marks) are not.
#[tokio::test]
async fn old_writer_notes_are_listed_and_plugin_documents_are_not() {
    let (b, c) = vault_and_client().await;
    old_writer_note(&b, &c, "b.md", &[("bee\n", false)], Some(OLD_MTIME)).await;
    old_writer_note(&b, &c, "A/a.md", &[("ay\n", true)], Some(OLD_MTIME)).await;
    plugin_binary_note(&b, &c, "bin.md", b"hello\n").await;
    let v = start(&b).await;
    assert_eq!(
        v.legacy_shape_notes().await.unwrap(),
        vec![
            LegacyNote {
                path: "A/a.md".into(),
                mtime: OLD_MTIME,
                bytes: 3,
                version: version("ay\n"),
                conflicts: 0,
                blocked: None,
            },
            LegacyNote {
                path: "b.md".into(),
                mtime: OLD_MTIME,
                bytes: 4,
                version: version("bee\n"),
                conflicts: 0,
                blocked: None,
            },
        ]
    );
    assert_eq!(v.read("bin.md", None, None).await.unwrap().content, "hello");
    let writes = b.writes();
    assert_eq!(
        v.repair_legacy_shape("bin.md").await,
        RepairOutcome::Skipped {
            reason: SkipReason::NotLegacyShape
        }
    );
    assert_eq!(b.writes(), writes);
}

/// Every kind of note the old writer stored is rewritten in LiveSync's
/// exact shape with byte-identical text, the same ID, path and times, and
/// the mirror shows it at once.
#[tokio::test]
async fn old_writer_notes_repair_to_identical_text() {
    let big_line = "Ünïcødé 😀 line\r\n";
    let big: String = big_line.repeat(3000);
    let (first, second) = big.split_at(big_line.len() * 1500);
    let cases: Vec<(&str, Pieces, Option<i64>)> = vec![
        (
            "bom-crlf.md",
            vec![("\u{feff}# Title\r\nline\r\n", true)],
            Some(OLD_MTIME - 5000),
        ),
        ("empty.md", vec![], Some(OLD_MTIME - 5000)),
        (
            "two-chunks.md",
            vec![(first, false), (second, false)],
            Some(OLD_MTIME - 5000),
        ),
        (
            "eden-and-chunk.md",
            vec![("from eden\n", true), ("from a chunk\n", false)],
            Some(OLD_MTIME - 5000),
        ),
        (
            "no-newline.md",
            vec![("no trailing newline", false)],
            Some(OLD_MTIME - 5000),
        ),
        (
            "no-ctime.md",
            vec![("written without ctime\n", false)],
            None,
        ),
    ];
    let (b, c) = vault_and_client().await;
    let mut ids = Vec::new();
    for (path, pieces, ctime) in &cases {
        ids.push(old_writer_note(&b, &c, path, pieces, *ctime).await);
    }
    let v = start(&b).await;
    assert_eq!(v.legacy_shape_notes().await.unwrap().len(), cases.len());
    b.pause_feed(true);
    for ((path, pieces, ctime), id) in cases.iter().zip(&ids) {
        let text: String = pieces.iter().map(|(p, _)| *p).collect();
        let outcome = v.repair_legacy_shape(path).await;
        assert_eq!(
            outcome,
            RepairOutcome::Repaired {
                id: id.clone(),
                rev: rev_of(&b, id),
                version: version(&text),
            },
            "{path}"
        );
        let doc = b.document(id).unwrap();
        c.check_livesync_shape(&doc).await.unwrap();
        let after = decoded(&b, &c, id).await;
        assert_eq!(after.content.as_deref(), Some(text.as_str()), "{path}");
        assert_eq!(after.path, *path);
        assert_eq!(after.mtime, OLD_MTIME, "{path}");
        // A missing creation time becomes the modification time.
        assert_eq!(after.ctime, ctime.unwrap_or(OLD_MTIME), "{path}");
        assert_eq!(c.get_note(path).await.unwrap(), text, "{path}");
    }
    assert!(v.legacy_shape_notes().await.unwrap().is_empty());
    assert!(v.legacy_shape_paths().is_empty());
}

/// The guide is repaired like any other note: its text does not change.
#[tokio::test]
async fn a_repair_rewrites_the_guide() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(
        &b,
        &c,
        "AGENTS.md",
        &[("Plans live in Work.\n", false)],
        Some(OLD_MTIME),
    )
    .await;
    let v = start(&b).await;
    let outcome = v.repair_legacy_shape("AGENTS.md").await;
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    assert!(!decoded(&b, &c, &id).await.legacy_shape);
}

/// A document with marks LiveSync never writes, but not exactly the old
/// writer's, is listed and readable, and never rewritten: what its text is
/// would be a guess. Here `data: ""` without `e_` on a `newnote` whose
/// chunk could be raw text or base64 ("YWJj" or "abc").
#[tokio::test]
async fn a_document_of_unknown_shape_is_listed_and_not_repaired() {
    let (b, c) = vault_and_client().await;
    let crypto = crypto();
    let id = c.doc_id("odd.md");
    b.put_document_rev(
        "h:+odd1",
        None,
        json!({"_id": "h:+odd1", "type": "leaf", "data": crypto.encrypt("YWJj").unwrap(), "e_": true}),
    )
    .await
    .unwrap();
    let meta = json!({"path": "odd.md", "mtime": OLD_MTIME, "ctime": OLD_MTIME, "size": 4, "children": ["h:+odd1"]});
    b.put_document_rev(
        &id,
        None,
        json!({
            "_id": id,
            "path": format!("/\\:{}", crypto.encrypt(&meta.to_string()).unwrap()),
            "data": "",
            "mtime": 0, "ctime": 0, "size": 0,
            "type": "newnote",
            "children": [],
            "eden": {},
        }),
    )
    .await
    .unwrap();
    let v = start(&b).await;
    let listed: Vec<String> = v
        .legacy_shape_notes()
        .await
        .unwrap()
        .into_iter()
        .map(|n| n.path)
        .collect();
    assert_eq!(listed, ["odd.md"]);
    let blocked = v.legacy_shape_notes().await.unwrap()[0].blocked.clone();
    assert!(blocked.is_some_and(|b| b.contains("best guess")));
    assert_eq!(v.legacy_shape_paths(), ["odd.md"]);
    let before = b.document(&id).unwrap();
    let outcome = v.repair_legacy_shape("odd.md").await;
    assert!(
        matches!(&outcome, RepairOutcome::Failed(VaultError::InvalidArgument(reason)) if reason.contains("shape")),
        "{outcome:?}"
    );
    assert_eq!(b.document(&id).unwrap(), before);
}

/// An old-writer note whose metadata declares another size than its text
/// has is refused rather than rewritten with the size of a guess.
#[tokio::test]
async fn an_old_writer_note_with_a_wrong_size_is_not_repaired() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "sized.md", &[("four", false)], Some(OLD_MTIME)).await;
    let mut doc = b.document(&id).unwrap();
    retouch_meta(&mut doc, |meta| meta["size"] = 3.into());
    b.replace_document(&id, doc.clone());
    let v = start(&b).await;
    let outcome = v.repair_legacy_shape("sized.md").await;
    assert!(
        matches!(&outcome, RepairOutcome::Failed(VaultError::InvalidArgument(reason)) if reason.contains("size")),
        "{outcome:?}"
    );
    assert_eq!(b.document(&id).unwrap(), doc);
}

/// A note with another live leaf revision is listed with it and not
/// repaired: only the plugin can settle which text wins.
#[tokio::test]
async fn a_note_with_conflicting_revisions_is_not_repaired() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    b.add_conflict(&id, "1-otherdevice");
    let v = start(&b).await;
    assert_eq!(v.legacy_shape_notes().await.unwrap()[0].conflicts, 1);
    let before = b.document(&id).unwrap();
    assert_eq!(
        v.repair_legacy_shape("c.md").await,
        RepairOutcome::Skipped {
            reason: SkipReason::Conflicted { revisions: 1 }
        }
    );
    assert_eq!(b.document(&id).unwrap(), before);
}

/// A conflicting revision that appears while the repair is written makes
/// it unverified: it landed, but the plugin will see two leaves.
#[tokio::test]
async fn a_conflict_appearing_during_the_write_is_reported() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.hold_next_put();
    let repair = tokio::spawn({
        let v = v.clone();
        async move { v.repair_legacy_shape("c.md").await }
    });
    eventually("the held write", async || b.put_held()).await;
    b.add_conflict(&id, "2-otherdevice");
    b.release_put();
    let rev = rev_of(&b, &id);
    let reason = unverified_reason(repair.await.unwrap(), &id, Some(&rev));
    assert!(reason.contains("landed"), "{reason}");
    assert!(reason.contains("conflict"), "{reason}");
}

/// When the winning revision afterwards is not the one the write created,
/// the repair is not reported as done.
#[tokio::test]
async fn a_different_winner_after_the_write_is_reported() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.hold_next_put();
    let repair = tokio::spawn({
        let v = v.clone();
        async move { v.repair_legacy_shape("c.md").await }
    });
    eventually("the held write", async || b.put_held()).await;
    let mut other = b.document(&id).unwrap();
    other["_rev"] = "9-otherwinner".into();
    b.replace_document(&id, other);
    b.release_put();
    let reason = unverified_reason(repair.await.unwrap(), &id, Some("9-otherwinner"));
    assert!(reason.contains("landed"), "{reason}");
}

/// The read-back is checked key for key against LiveSync's shape and
/// against the text, times and path the note had; any difference makes the
/// repair unverified, saying the write landed.
#[tokio::test]
async fn a_repair_that_reads_back_wrong_is_reported() {
    let changes: Vec<(&str, Change)> = vec![
        (
            "outer size",
            Box::new(|doc: &mut Value| doc["size"] = 123.into()),
        ),
        ("e_", Box::new(|doc: &mut Value| doc["e_"] = true.into())),
        (
            "declared size",
            Box::new(|doc: &mut Value| retouch_meta(doc, |m| m["size"] = 99.into())),
        ),
        (
            "mtime",
            Box::new(|doc: &mut Value| retouch_meta(doc, |m| m["mtime"] = 5.into())),
        ),
        (
            "ctime",
            Box::new(|doc: &mut Value| retouch_meta(doc, |m| m["ctime"] = 5.into())),
        ),
        (
            "text",
            Box::new(|doc: &mut Value| {
                retouch_meta(doc, |m| {
                    let first = m["children"][0].clone();
                    m["children"] = json!([first.clone(), first]);
                    m["size"] = 10.into();
                })
            }),
        ),
    ];
    for (what, change) in changes {
        let (b, c) = vault_and_client().await;
        let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
        let v = start(&b).await;
        b.tamper_next_put(change);
        let outcome = v.repair_legacy_shape("c.md").await;
        let rev = rev_of(&b, &id);
        let reason = unverified_reason(outcome, &id, Some(&rev));
        assert!(reason.contains("landed"), "{what}: {reason}");
    }
}

/// A note changed between the repair's read and its write is skipped and
/// left as the other writer left it.
#[tokio::test]
async fn a_repair_skips_a_note_changed_meanwhile() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.hold_next_settings_read();
    let repair = tokio::spawn({
        let v = v.clone();
        async move { v.repair_legacy_shape("c.md").await }
    });
    eventually("the repair's settings check", async || {
        b.settings_read_held()
    })
    .await;
    c.put_note("c.md", "changed elsewhere\n").await.unwrap();
    let theirs = b.document(&id).unwrap();
    b.release_settings_read();
    assert_eq!(
        repair.await.unwrap(),
        RepairOutcome::Skipped {
            reason: SkipReason::Changed
        }
    );
    assert_eq!(b.document(&id).unwrap(), theirs);
}

/// A note whose text in the database differs from the mirror's is
/// skipped without a write.
#[tokio::test]
async fn a_repair_skips_a_note_the_mirror_has_not_caught_up_with() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.pause_feed(true);
    let mut doc = b.document(&id).unwrap();
    retouch_meta(&mut doc, |m| {
        m["children"] = json!([]);
        m["size"] = 0.into();
    });
    b.replace_document(&id, doc.clone());
    assert_eq!(
        v.repair_legacy_shape("c.md").await,
        RepairOutcome::Skipped {
            reason: SkipReason::Changed
        }
    );
    assert_eq!(b.document(&id).unwrap(), doc);
}

/// A note in the current shape, or no note at all, is skipped without a
/// write.
#[tokio::test]
async fn a_repair_skips_a_note_not_in_the_old_shape() {
    let (b, _c) = vault_and_client().await;
    let v = start(&b).await;
    let writes = b.writes();
    assert_eq!(
        v.repair_legacy_shape("current.md").await,
        RepairOutcome::Skipped {
            reason: SkipReason::NotLegacyShape
        }
    );
    assert_eq!(
        v.repair_legacy_shape("Nowhere.md").await,
        RepairOutcome::Skipped {
            reason: SkipReason::NotFound
        }
    );
    assert_eq!(b.writes(), writes);
}

/// A locked vault refuses the repair before the note is written.
#[tokio::test]
async fn a_repair_fails_in_a_locked_vault() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    let before = b.document(&id).unwrap();
    b.edit_settings(|s| s.locked = true);
    let outcome = v.repair_legacy_shape("c.md").await;
    assert!(
        matches!(outcome, RepairOutcome::Failed(VaultError::ReadOnly { .. })),
        "{outcome:?}"
    );
    assert_eq!(b.document(&id).unwrap(), before);
}

/// A repair whose answer is lost after it was stored counts once the note
/// reads back repaired.
#[tokio::test]
async fn a_repair_with_a_lost_response_is_confirmed_by_reading_back() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.lose_write_responses(1);
    let outcome = v.repair_legacy_shape("c.md").await;
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    assert!(!decoded(&b, &c, &id).await.legacy_shape);
}

/// A write that got no answer and is not stored yet is neither failed nor
/// done: it may still land, and the outcome says so.
#[tokio::test]
async fn a_repair_that_may_still_land_says_so() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    let old_rev = rev_of(&b, &id);
    b.defer_next_put();
    let outcome = v.repair_legacy_shape("c.md").await;
    let reason = unverified_reason(outcome, &id, Some(&old_rev));
    assert!(reason.contains("may"), "{reason}");
    assert!(b.apply_deferred_put());
    assert!(!decoded(&b, &c, &id).await.legacy_shape);
    eventually("the late write in the mirror", async || {
        v.legacy_shape_paths().is_empty()
    })
    .await;
}

/// When the document under the note's ID is no longer a note, the repair
/// writes nothing and the mirror drops the note at once.
#[tokio::test]
async fn a_note_replaced_by_another_kind_of_document_leaves_the_mirror() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.pause_feed(true);
    let rev = rev_of(&b, &id);
    b.replace_document(
        &id,
        json!({"_id": id, "_rev": rev, "type": "notes", "data": "x"}),
    );
    assert_eq!(
        v.repair_legacy_shape("c.md").await,
        RepairOutcome::Skipped {
            reason: SkipReason::NotFound
        }
    );
    assert!(v.legacy_shape_paths().is_empty());
    assert!(v.legacy_shape_notes().await.unwrap().is_empty());
    assert!(matches!(
        v.read("c.md", None, None).await,
        Err(VaultError::NotFound)
    ));
}

/// An old-writer note hidden behind another spelling of the same path is
/// still listed, and neither spelling is repaired while both exist.
#[tokio::test]
async fn an_old_writer_note_behind_another_spelling_is_listed() {
    let (b, c) = vault_and_client().await;
    c.put_note("Caf\u{e9}.md", "composed\n").await.unwrap();
    old_writer_note(
        &b,
        &c,
        "Cafe\u{301}.md",
        &[("decomposed\n", false)],
        Some(OLD_MTIME),
    )
    .await;
    let v = start(&b).await;
    let listed: Vec<String> = v
        .legacy_shape_notes()
        .await
        .unwrap()
        .into_iter()
        .map(|n| n.path)
        .collect();
    assert_eq!(listed, ["Cafe\u{301}.md"]);
    let blocked = v.legacy_shape_notes().await.unwrap()[0].blocked.clone();
    assert!(blocked.is_some_and(|b| b.contains("Unicode")));
    // The health count includes the hidden note.
    assert_eq!(v.legacy_shape_paths(), ["Cafe\u{301}.md"]);
    for path in ["Caf\u{e9}.md", "Cafe\u{301}.md"] {
        assert_eq!(
            v.repair_legacy_shape(path).await,
            RepairOutcome::Failed(VaultError::DuplicatePath),
            "{path}"
        );
    }
}

/// The old writer stored each piece's text as it was, never compressed, so
/// a piece that happens to begin with LiveSync's compression marker is
/// literal text and reads as such. LiveSync inflates any piece that starts
/// with that marker, so the text cannot be stored in its shape: the repair
/// refuses and leaves the note as it is.
#[tokio::test]
async fn an_old_writer_piece_that_looks_compressed_is_literal_text() {
    let text = "\u{e}LZ\u{1d}q6hAAAA=";
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "z.md", &[(text, false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    assert_eq!(v.read("z.md", None, None).await.unwrap().content, text);
    assert_eq!(c.get_note("z.md").await.unwrap(), text);
    let before = b.document(&id).unwrap();
    let outcome = v.repair_legacy_shape("z.md").await;
    assert!(
        matches!(&outcome, RepairOutcome::Failed(VaultError::InvalidArgument(reason)) if reason.contains("compression marker")),
        "{outcome:?}"
    );
    assert_eq!(b.document(&id).unwrap(), before);
}

/// A repair can reuse a chunk LiveSync stored compressed for the same text;
/// the check afterwards measures the text, not the compressed data, and
/// the repair counts.
#[tokio::test]
async fn a_repair_that_reuses_a_compressed_chunk_is_verified() {
    let text = "hello compressed\n";
    let (b, c) = vault_and_client().await;
    c.put_note("plugin.md", text).await.unwrap();
    let plugin_doc = b.document(&c.doc_id("plugin.md")).unwrap();
    let meta: Value = serde_json::from_str(
        &crypto()
            .decrypt(
                plugin_doc["path"]
                    .as_str()
                    .unwrap()
                    .strip_prefix("/\\:")
                    .unwrap(),
            )
            .unwrap(),
    )
    .unwrap();
    let chunk = meta["children"][0].as_str().unwrap().to_owned();
    let deflated = base64::engine::general_purpose::STANDARD
        .encode(miniz_oxide::deflate::compress_to_vec(text.as_bytes(), 6));
    let mut stored = b.document(&chunk).unwrap();
    stored["data"] = crypto()
        .encrypt(&format!("\u{e}LZ\u{1d}{deflated}"))
        .unwrap()
        .into();
    b.replace_document(&chunk, stored.clone());
    let id = old_writer_note(&b, &c, "z.md", &[(text, false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    let outcome = v.repair_legacy_shape("z.md").await;
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    assert_eq!(b.document(&chunk).unwrap(), stored);
    assert_eq!(decoded(&b, &c, &id).await.content.as_deref(), Some(text));
}

/// Text, times, path and shape are all checked on one read of the note,
/// at the revision the write returned: the note document is read once
/// before the write and once after it.
#[tokio::test]
async fn a_repair_reads_the_note_once_after_writing() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.pause_feed(true);
    let reads = b.fetches(&id);
    let outcome = v.repair_legacy_shape("c.md").await;
    assert!(
        matches!(outcome, RepairOutcome::Repaired { .. }),
        "{outcome:?}"
    );
    // One read by the repair before the write, one by the writer's own
    // revision check, one after.
    assert_eq!(b.fetches(&id) - reads, 3);
}

/// A write answered without a revision cannot be matched to what the
/// database holds, so the repair is not confirmed.
#[tokio::test]
async fn a_write_answered_without_a_revision_is_unverified() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    b.answer_next_put_without_revision();
    let reason = unverified_reason(v.repair_legacy_shape("c.md").await, &id, None);
    assert!(reason.contains("without a revision"), "{reason}");
}

/// A failure before the note document is sent (here a chunk write whose
/// answer is lost) leaves the note as it was: the repair failed, it did
/// not "maybe land".
#[tokio::test]
async fn a_failure_before_the_note_is_sent_is_a_failure() {
    let (b, c) = vault_and_client().await;
    let id = old_writer_note(&b, &c, "c.md", &[("text\n", false)], Some(OLD_MTIME)).await;
    let v = start(&b).await;
    let before = b.document(&id).unwrap();
    b.lose_next_chunk_response();
    let outcome = v.repair_legacy_shape("c.md").await;
    assert!(
        matches!(outcome, RepairOutcome::Failed(VaultError::Unavailable)),
        "{outcome:?}"
    );
    assert_eq!(b.document(&id).unwrap(), before);
}
