use std::time::{Duration, Instant};

use livesync_core::{content_hash, LiveSyncClient, SyncBackend};
use obsidian_vault::memory::MemoryBackend;
use obsidian_vault::{
    ChangeContext, Credentials, Edit, ListEntry, ListSort, Vault, VaultError, VaultOptions,
    VaultState,
};

const PASS: &str = "correct horse";

fn options() -> VaultOptions {
    VaultOptions {
        ready_timeout: Duration::from_secs(5),
        longpoll_timeout: Duration::from_millis(200),
        ..Default::default()
    }
}

async fn outside(
    backend: &MemoryBackend,
    passphrase: Option<&str>,
) -> LiveSyncClient<MemoryBackend> {
    LiveSyncClient::new(backend.clone(), passphrase)
        .await
        .unwrap()
}

async fn start(backend: &MemoryBackend, passphrase: Option<&str>) -> Vault<MemoryBackend> {
    let vault = Vault::start(backend.clone(), passphrase, options())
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

fn edit(old: &str, new: &str) -> Edit {
    Edit {
        old_string: old.into(),
        new_string: new.into(),
        replace_all: false,
    }
}

fn version(content: &str) -> String {
    content_hash(content)[..12].to_string()
}

async fn seeded(passphrase: Option<&str>) -> (MemoryBackend, LiveSyncClient<MemoryBackend>) {
    let backend = match passphrase {
        Some(_) => MemoryBackend::encrypted(),
        None => MemoryBackend::plaintext(),
    };
    let client = outside(&backend, passphrase).await;
    for (path, content) in [
        ("AGENTS.md", "Plans live in Work.\n"),
        (
            "Work/a.md",
            "---\ndescription: The A note\ntags: [x]\n---\n# A\nalpha\n",
        ),
        ("Work/B/c.md", "gamma\n"),
        ("Work/B/d.md", "delta\n"),
        ("Archive/old.md", "old\n"),
        ("image.png", "not a note"),
        ("_templates/t.md", "internal"),
    ] {
        client.put_note(path, content).await.unwrap();
    }
    (backend, client)
}

#[tokio::test]
async fn guide_and_listing_come_from_the_mirror() {
    let (backend, _) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    assert!(vault.ready());
    assert_eq!(vault.note_count(), 5);
    assert_eq!(
        vault.guide().await.unwrap().as_deref(),
        Some("Plans live in Work.\n")
    );
    let root = vault.list(None, false, None, None).await.unwrap();
    let paths: Vec<_> = root
        .entries
        .iter()
        .map(|e| match e {
            ListEntry::Folder { path, notes, .. } => format!("{path}({notes})"),
            ListEntry::Note { path, .. } => path.clone(),
        })
        .collect();
    assert_eq!(paths, ["AGENTS.md", "Archive/(1)", "Work/(3)"]);
    assert_eq!(root.next_after, None);

    let work = vault.list(Some("Work/"), false, None, None).await.unwrap();
    assert!(
        matches!(&work.entries[0], ListEntry::Folder { path, notes: 2, .. } if path == "Work/B/")
    );
    assert!(matches!(&work.entries[1],
        ListEntry::Note { path, description: Some(d), .. } if path == "Work/a.md" && d == "The A note"));

    let first = vault.list(Some("Work"), true, Some(2), None).await.unwrap();
    assert_eq!(first.entries.len(), 2);
    assert_eq!(first.next_after.as_deref(), Some("Work/B/d.md"));
    let rest = vault
        .list(Some("Work"), true, Some(2), first.next_after.as_deref())
        .await
        .unwrap();
    assert_eq!(rest.entries.len(), 1);
    assert_eq!(rest.next_after, None);
    let json = serde_json::to_value(&rest).unwrap();
    assert_eq!(json["entries"][0]["kind"], "note");
    assert_eq!(json["entries"][0]["path"], "Work/a.md");

    assert!(matches!(
        vault.list(Some("../x"), false, None, None).await,
        Err(VaultError::InvalidPath(_))
    ));
    assert!(matches!(
        vault.list(None, false, Some(201), None).await,
        Err(VaultError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn reads_come_in_windows_of_whole_lines() {
    let backend = MemoryBackend::encrypted();
    // 1000 lines of 30 bytes: 645 of them fit in 20,000 bytes.
    let text: String = (1..=1000).map(|i| format!("{i:029}\n")).collect();
    outside(&backend, Some(PASS))
        .await
        .put_note("long.md", &text)
        .await
        .unwrap();
    let vault = start(&backend, Some(PASS)).await;
    let head = vault.read("long.md", None, None).await.unwrap();
    assert_eq!(head.version, version(&text));
    assert_eq!((head.total_lines, head.first_line), (1000, 1));
    assert!(head.truncated);
    assert_eq!(head.next_offset, Some(667));
    assert_eq!(head.content, text[..666 * 30 - 1]);
    let next = vault.read("long.md", Some(667), None).await.unwrap();
    assert!(next.content.starts_with(&format!("{:029}", 667)));
    assert!(!next.truncated);
    assert_eq!(next.next_offset, None);
    let range = vault.read("long.md", Some(10), Some(2)).await.unwrap();
    assert_eq!(range.content, format!("{:029}\n{:029}", 10, 11));
    assert!(!range.truncated);
    assert_eq!(range.next_offset, Some(12));
    for (offset, limit) in [
        (Some(0), None),
        (Some(1001), None),
        (None, Some(0)),
        (None, Some(2001)),
    ] {
        assert!(matches!(
            vault.read("long.md", offset, limit).await,
            Err(VaultError::InvalidArgument(_))
        ));
    }
    assert_eq!(
        vault.read("missing.md", None, None).await.unwrap_err(),
        VaultError::NotFound
    );
    assert!(matches!(
        vault.read("long.txt", None, None).await,
        Err(VaultError::InvalidPath(_))
    ));
}

#[tokio::test]
async fn outline_lists_headings_and_front_matter_keys() {
    let (backend, _) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    let outline = vault.outline("Work/a.md").await.unwrap();
    assert_eq!(outline.frontmatter_keys, ["description", "tags"]);
    assert_eq!(outline.headings.len(), 1);
    assert_eq!(
        (
            outline.headings[0].level,
            outline.headings[0].text.as_str(),
            outline.headings[0].line
        ),
        (1, "A", 5)
    );
    assert_eq!(outline.total_lines, 6);
}

#[tokio::test]
async fn an_edit_writes_through_and_updates_the_mirror_at_once() {
    let (backend, client) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    backend.pause_feed(true);
    let before = vault.read("Work/a.md", None, None).await.unwrap();
    let result = vault
        .edit("Work/a.md", &before.version, &[edit("alpha", "ALPHA")])
        .await
        .unwrap();
    let expected = "---\ndescription: The A note\ntags: [x]\n---\n# A\nALPHA\n";
    assert_eq!(result.version, version(expected));
    assert_eq!(result.replacements, 1);
    assert_eq!(
        result.changes,
        [ChangeContext {
            first_line: 5,
            text: "# A\nALPHA".into()
        }]
    );
    // The feed is paused: the mirror took the write itself.
    let after = vault.read("Work/a.md", None, None).await.unwrap();
    assert_eq!(after.version, result.version);
    assert_eq!(client.get_note("Work/a.md").await.unwrap(), expected);
    // A version from before the edit is stale now.
    assert_eq!(
        vault
            .edit("Work/a.md", &before.version, &[edit("ALPHA", "x")])
            .await
            .unwrap_err(),
        VaultError::VersionMismatch {
            current_version: result.version.clone()
        }
    );
    // The full hash works as a version too.
    vault
        .edit(
            "Work/a.md",
            &content_hash(expected),
            &[edit("ALPHA", "beta")],
        )
        .await
        .unwrap();
    assert!(matches!(
        vault.edit("Work/a.md", "zzz", &[edit("a", "b")]).await,
        Err(VaultError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn an_outside_change_the_mirror_has_not_seen_fails_as_a_version_mismatch() {
    let (backend, client) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    backend.pause_feed(true);
    let seen = vault.read("Work/B/c.md", None, None).await.unwrap();
    client
        .put_note("Work/B/c.md", "gamma changed\n")
        .await
        .unwrap();
    let writes = backend.writes();
    assert_eq!(
        vault
            .edit("Work/B/c.md", &seen.version, &[edit("gamma", "GAMMA")])
            .await
            .unwrap_err(),
        VaultError::VersionMismatch {
            current_version: version("gamma changed\n")
        }
    );
    assert_eq!(backend.writes(), writes);
    assert_eq!(
        client.get_note("Work/B/c.md").await.unwrap(),
        "gamma changed\n"
    );
    // The failed write brought the mirror up to date.
    let now = vault.read("Work/B/c.md", None, None).await.unwrap();
    assert_eq!(now.content, "gamma changed");
}

#[tokio::test]
async fn edits_are_all_or_nothing_and_matches_must_be_unique() {
    let backend = MemoryBackend::encrypted();
    outside(&backend, Some(PASS))
        .await
        .put_note("n.md", "x one x two x\naaa\n")
        .await
        .unwrap();
    let vault = start(&backend, Some(PASS)).await;
    let v = vault.read("n.md", None, None).await.unwrap().version;
    let writes = backend.writes();
    assert_eq!(
        vault
            .edit("n.md", &v, &[edit("one", "ONE"), edit("missing", "y")])
            .await
            .unwrap_err(),
        VaultError::NoMatch { edit_index: 1 }
    );
    assert_eq!(
        vault.edit("n.md", &v, &[edit("x", "y")]).await.unwrap_err(),
        VaultError::AmbiguousMatch {
            edit_index: 0,
            count: 3,
            lines: vec![1]
        }
    );
    assert_eq!(
        vault
            .edit("n.md", &v, &[edit("aa", "b")])
            .await
            .unwrap_err(),
        VaultError::AmbiguousMatch {
            edit_index: 0,
            count: 2,
            lines: vec![2]
        }
    );
    assert_eq!(backend.writes(), writes);
    assert_eq!(vault.read("n.md", None, None).await.unwrap().version, v);
    let all = vault
        .edit(
            "n.md",
            &v,
            &[Edit {
                old_string: "x".into(),
                new_string: "y".into(),
                replace_all: true,
            }],
        )
        .await
        .unwrap();
    assert_eq!(all.replacements, 3);
    assert_eq!(
        vault.read("n.md", None, None).await.unwrap().content,
        "y one y two y\naaa"
    );
    assert_eq!(
        vault
            .edit("missing.md", &v, &[edit("a", "b")])
            .await
            .unwrap_err(),
        VaultError::NotFound
    );
}

#[tokio::test]
async fn create_refuses_existing_notes_and_writes_over_soft_deleted_ones() {
    let (backend, client) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    let created = vault.create("New/n.md", "hello\n").await.unwrap();
    assert_eq!(created.version, version("hello\n"));
    assert_eq!(client.get_note("New/n.md").await.unwrap(), "hello\n");
    assert_eq!(
        vault.read("New/n.md", None, None).await.unwrap().content,
        "hello"
    );
    assert_eq!(
        vault.create("Work/a.md", "x").await.unwrap_err(),
        VaultError::AlreadyExists
    );
    backend.soft_delete(&client.doc_id("Archive/old.md"));
    eventually("the soft delete to reach the mirror", async || {
        vault.read("Archive/old.md", None, None).await == Err(VaultError::NotFound)
    })
    .await;
    let id = client.doc_id("Archive/old.md");
    let deleted_rev = backend.document(&id).unwrap()["_rev"].clone();
    vault.create("Archive/old.md", "again\n").await.unwrap();
    let doc = backend.document(&id).unwrap();
    assert!(doc.get("deleted").is_none());
    let generation = |rev: &serde_json::Value| -> u64 {
        rev.as_str()
            .unwrap()
            .split_once('-')
            .unwrap()
            .0
            .parse()
            .unwrap()
    };
    assert_eq!(generation(&doc["_rev"]), generation(&deleted_rev) + 1);
    assert_eq!(client.get_note("Archive/old.md").await.unwrap(), "again\n");
    assert_eq!(
        vault
            .create("big.md", &"x".repeat(256 * 1024 + 1))
            .await
            .unwrap_err(),
        VaultError::TooLarge
    );
    assert!(matches!(
        vault.create(".obsidian/x.md", "x").await,
        Err(VaultError::InvalidPath(_))
    ));
}

#[tokio::test]
async fn append_goes_to_the_end_or_the_end_of_a_section() {
    let backend = MemoryBackend::encrypted();
    let client = outside(&backend, Some(PASS)).await;
    client
        .put_note("t.md", "# Tasks\n- one\n\n## Later\n- two\n# Done\n- three")
        .await
        .unwrap();
    let vault = start(&backend, Some(PASS)).await;
    let under = vault.append("t.md", "- new", Some("Tasks")).await.unwrap();
    assert_eq!(under.first_line, 6);
    let end = vault.append("t.md", "- last\n", None).await.unwrap();
    let expected = "# Tasks\n- one\n\n## Later\n- two\n- new\n# Done\n- three\n- last";
    assert_eq!(end.version, version(expected));
    assert_eq!(client.get_note("t.md").await.unwrap(), expected);
    assert_eq!(
        vault.append("t.md", "x", Some("Nope")).await.unwrap_err(),
        VaultError::HeadingNotFound {
            available: vec!["Tasks".into(), "Later".into(), "Done".into()]
        }
    );
    assert_eq!(
        vault.append("none.md", "x", None).await.unwrap_err(),
        VaultError::NotFound
    );
}

#[tokio::test]
async fn append_retries_against_a_concurrent_change() {
    let backend = MemoryBackend::encrypted();
    let client = outside(&backend, Some(PASS)).await;
    client.put_note("log.md", "first\n").await.unwrap();
    let vault = start(&backend, Some(PASS)).await;
    backend.pause_feed(true);
    client.put_note("log.md", "first\nsecond\n").await.unwrap();
    vault.append("log.md", "third", None).await.unwrap();
    assert_eq!(
        client.get_note("log.md").await.unwrap(),
        "first\nsecond\n\nthird\n"
    );
}

#[tokio::test]
async fn the_feed_applies_updates_deletes_and_redeliveries() {
    let (backend, client) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    client.put_note("Work/B/c.md", "gamma 2\n").await.unwrap();
    client.put_note("Fresh.md", "fresh\n").await.unwrap();
    eventually("the update", async || {
        vault
            .read("Work/B/c.md", None, None)
            .await
            .map(|r| r.content)
            == Ok("gamma 2".into())
    })
    .await;
    eventually("the new note", async || {
        vault.read("Fresh.md", None, None).await.is_ok()
    })
    .await;

    backend.soft_delete(&client.doc_id("Work/B/d.md"));
    backend
        .delete_document(&client.doc_id("Archive/old.md"))
        .await
        .unwrap();
    eventually("both deletions", async || {
        vault.read("Work/B/d.md", None, None).await == Err(VaultError::NotFound)
            && vault.read("Archive/old.md", None, None).await == Err(VaultError::NotFound)
    })
    .await;

    let count = vault.note_count();
    backend.redeliver(&client.doc_id("Work/B/c.md"));
    backend.redeliver(&client.doc_id("Archive/old.md"));
    client.put_note("Marker.md", "m").await.unwrap();
    eventually("the marker", async || {
        vault.read("Marker.md", None, None).await.is_ok()
    })
    .await;
    assert_eq!(vault.note_count(), count + 1);
    assert_eq!(
        vault.read("Work/B/c.md", None, None).await.unwrap().content,
        "gamma 2"
    );
}

#[tokio::test]
async fn search_ranks_title_hits_first_and_matches_phrases() {
    let backend = MemoryBackend::encrypted();
    let client = outside(&backend, Some(PASS)).await;
    for (path, content) in [
        ("Notes/budget.md", "plan\n"),
        ("Notes/many.md", "budget budget budget plan\n"),
        ("Notes/heading.md", "# Budget\nplan\n"),
        ("Other/budget plan.md", "nothing\n"),
        ("Notes/phrase.md", "the annual budget plan is here\n"),
        (
            "Notes/åäö.md",
            &format!("{}Budget plan{}\n", "ö".repeat(150), "å".repeat(150)),
        ),
    ] {
        client.put_note(path, content).await.unwrap();
    }
    let vault = start(&backend, Some(PASS)).await;
    let hits = vault.search("BUDGET plan", None, None).await.unwrap();
    assert_eq!(hits.total, 6);
    let order: Vec<_> = hits.results.iter().map(|h| h.path.as_str()).collect();
    assert!(order[..3].contains(&"Notes/heading.md"));
    assert!(order[..3].contains(&"Notes/budget.md"));
    assert!(order[..3].contains(&"Other/budget plan.md"));
    assert_eq!(order[3], "Notes/many.md");

    let phrase = vault
        .search("\"budget plan\"", Some("Notes"), Some(10))
        .await
        .unwrap();
    let paths: Vec<_> = phrase.results.iter().map(|h| h.path.as_str()).collect();
    assert_eq!(paths.len(), 3);
    assert!(paths.contains(&"Notes/phrase.md") && paths.contains(&"Notes/åäö.md"));
    assert!(paths.contains(&"Notes/many.md"));
    let multibyte = phrase
        .results
        .iter()
        .find(|h| h.path == "Notes/åäö.md")
        .unwrap();
    assert_eq!(multibyte.snippets[0].line, 1);
    assert!(multibyte.snippets[0].text.contains("Budget plan"));
    assert!(multibyte.snippets[0].text.starts_with('…'));

    let limited = vault.search("plan", None, Some(2)).await.unwrap();
    assert_eq!((limited.results.len(), limited.total), (2, 6));
    assert!(matches!(
        vault.search("  ", None, None).await,
        Err(VaultError::InvalidArgument(_))
    ));
    assert!(matches!(
        vault.search("x", None, Some(51)).await,
        Err(VaultError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn an_encrypted_vault_with_obfuscated_paths_mirrors_and_writes() {
    let (backend, client) = seeded(Some(PASS)).await;
    // Every stored ID and path is obfuscated.
    let id = client.doc_id("Work/a.md");
    assert!(id.starts_with("f:"));
    assert!(!backend.document(&id).unwrap()["path"]
        .as_str()
        .unwrap()
        .contains("Work"));
    let vault = start(&backend, Some(PASS)).await;
    assert_eq!(vault.note_count(), 5);
    let a = vault.read("Work/a.md", None, None).await.unwrap();
    vault
        .edit("Work/a.md", &a.version, &[edit("alpha", "secret alpha")])
        .await
        .unwrap();
    assert!(client
        .get_note("Work/a.md")
        .await
        .unwrap()
        .contains("secret alpha"));
    client
        .put_note("Work/B/c.md", "changed elsewhere\n")
        .await
        .unwrap();
    eventually("the encrypted update", async || {
        vault
            .read("Work/B/c.md", None, None)
            .await
            .map(|r| r.content)
            == Ok("changed elsewhere".into())
    })
    .await;
    backend.soft_delete(&client.doc_id("Work/B/d.md"));
    eventually("the encrypted soft delete", async || {
        vault.read("Work/B/d.md", None, None).await == Err(VaultError::NotFound)
    })
    .await;
    vault.create("Work/B/d.md", "x").await.unwrap();
    assert_eq!(client.get_note("Work/B/d.md").await.unwrap(), "x");
}

#[tokio::test]
async fn credentials_are_checked_before_anything_loads() {
    let (backend, _) = seeded(Some(PASS)).await;
    for passphrase in [Some("wrong"), None, Some("")] {
        assert_eq!(
            Vault::start(backend.clone(), passphrase, options())
                .await
                .err(),
            Some(VaultError::CredentialsRejected),
            "{passphrase:?}"
        );
    }
    backend.set_unauthorized(true);
    assert_eq!(
        Vault::start(backend.clone(), Some(PASS), options())
            .await
            .err(),
        Some(VaultError::CredentialsRejected)
    );
    backend.set_unauthorized(false);
    backend.set_unavailable(true);
    assert_eq!(
        Vault::start(backend.clone(), Some(PASS), options())
            .await
            .err(),
        Some(VaultError::Unavailable)
    );
    let plain = MemoryBackend::plaintext();
    assert_eq!(
        Vault::start(plain, Some(PASS), options()).await.err(),
        Some(VaultError::CredentialsRejected)
    );
}

#[tokio::test]
async fn operations_wait_for_the_first_load_and_then_give_up() {
    let (backend, _) = seeded(Some(PASS)).await;
    let vault = Vault::start(backend.clone(), Some(PASS), options())
        .await
        .unwrap();
    // The load has not run yet on this single-threaded runtime.
    backend.set_unavailable(true);
    let impatient = vault.with_ready_timeout(Duration::from_millis(100));
    assert_eq!(impatient.guide().await.unwrap_err(), VaultError::NotReady);
    assert!(!vault.ready());
    backend.set_unavailable(false);
    assert_eq!(
        vault.guide().await.unwrap().as_deref(),
        Some("Plans live in Work.\n")
    );
    assert!(vault.ready());
}

#[tokio::test]
async fn a_write_that_cannot_be_confirmed_says_so() {
    let (backend, _) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    let v = vault.read("Work/B/c.md", None, None).await.unwrap().version;
    backend.set_unavailable(true);
    assert_eq!(
        vault
            .edit("Work/B/c.md", &v, &[edit("gamma", "x")])
            .await
            .unwrap_err(),
        VaultError::WriteUnconfirmed
    );
    backend.set_unauthorized(true);
    assert_eq!(
        vault.create("x.md", "x").await.unwrap_err(),
        VaultError::CredentialsRejected
    );
}

#[test]
fn secrets_stay_out_of_debug_output_and_error_messages() {
    let credentials = Credentials {
        username: "me".into(),
        password: "hunter2".into(),
        passphrase: Some("open sesame".into()),
    };
    let shown = format!("{credentials:?}");
    assert!(shown.contains("me"));
    assert!(!shown.contains("hunter2") && !shown.contains("open sesame"));
    let message = VaultError::AmbiguousMatch {
        edit_index: 2,
        count: 3,
        lines: vec![4, 9],
    }
    .to_string();
    assert!(message.contains("index 2") && message.contains("lines 4, 9"));
    assert!(VaultError::VersionMismatch {
        current_version: "abc".into()
    }
    .to_string()
    .contains("Read it again"));
}

#[tokio::test]
async fn a_wrong_or_missing_passphrase_is_rejected_whatever_the_settings_say() {
    let (backend, client) = seeded(Some(PASS)).await;
    // Chunks and other documents come first in the feed; the check must not
    // depend on which documents it happens to see.
    for i in 0..40 {
        client
            .put_note(&format!("Bulk/{i}.md"), &format!("note {i}\n"))
            .await
            .unwrap();
    }
    for encrypt in [Some(true), None] {
        backend.set_encrypt_setting(encrypt);
        for passphrase in [Some("wrong"), None] {
            assert_eq!(
                Vault::start(backend.clone(), passphrase, options())
                    .await
                    .err(),
                Some(VaultError::CredentialsRejected),
                "{encrypt:?} {passphrase:?}"
            );
        }
        let vault = start(&backend, Some(PASS)).await;
        assert_eq!(vault.note_count(), 45);
    }
}

#[tokio::test]
async fn the_first_load_lists_ids_and_fetches_bodies_in_batches() {
    let backend = MemoryBackend::encrypted();
    let client = outside(&backend, Some(PASS)).await;
    // More notes than one page of IDs, and a chunked note.
    for i in 0..1050 {
        client
            .put_note(&format!("N/{i:04}.md"), &format!("note {i}\n"))
            .await
            .unwrap();
    }
    let long = "a line of a long note\n".repeat(400);
    client
        .put_note_with_chunk_size("Long.md", &long, 1000)
        .await
        .unwrap();
    let chunks = backend
        .list_document_ids(Some("h:"), Some("h:\u{fff0}"), 10_000)
        .await
        .unwrap();
    assert!(chunks.len() > 1051, "{}", chunks.len());
    let vault = start(&backend, Some(PASS)).await;
    assert_eq!(vault.note_count(), 1051);
    assert_eq!(
        vault.read("Long.md", None, Some(1)).await.unwrap().version,
        version(&long)
    );
    let (id_listings, body_listings) = backend.listings();
    assert_eq!(body_listings, 0);
    assert!(id_listings >= 3, "{id_listings}");
}

#[tokio::test]
async fn the_feed_never_puts_an_older_revision_over_a_local_write() {
    let (backend, _) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    let id = outside(&backend, Some(PASS)).await.doc_id("Work/B/c.md");
    let v = vault.read("Work/B/c.md", None, None).await.unwrap().version;
    // The feed starts fetching the document, and the fetch reads it as it
    // was before the edit below but answers after it.
    backend.hold_next_bulk_get();
    backend.redeliver(&id);
    eventually("the feed's fetch", async || backend.bulk_get_held()).await;
    let edited = vault
        .edit("Work/B/c.md", &v, &[edit("gamma", "GAMMA")])
        .await
        .unwrap();
    // No later change reaches the mirror until the stale fetch is applied.
    backend.pause_feed(true);
    backend.release_bulk_get();
    settle().await;
    assert_eq!(
        vault.read("Work/B/c.md", None, None).await.unwrap().version,
        edited.version
    );
    backend.pause_feed(false);
    let marker = outside(&backend, Some(PASS)).await;
    marker.put_note("Marker.md", "m").await.unwrap();
    eventually("the marker", async || {
        vault.read("Marker.md", None, None).await.is_ok()
    })
    .await;
    let now = vault.read("Work/B/c.md", None, None).await.unwrap();
    assert_eq!(now.version, edited.version);
    assert_eq!(now.content, "GAMMA");
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(800)).await;
}

/// CouchDB settles a conflict on the leaf that was not winning, so the
/// winner's revision sorts below the one the mirror holds.
#[tokio::test]
async fn a_conflict_winner_with_a_lower_revision_reaches_the_mirror() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("a.md", "the phone's text\n").await.unwrap();
    let id = c.doc_id("a.md");
    let phone_branch = b.document(&id).unwrap();
    c.put_note("a.md", "our text\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    assert_eq!(
        v.read("a.md", None, None).await.unwrap().content,
        "our text"
    );
    let mut doc = phone_branch;
    let held = b.document(&id).unwrap()["_rev"]
        .as_str()
        .unwrap()
        .to_string();
    let generation = held.split_once('-').unwrap().0;
    doc["_rev"] = format!("{generation}-00000000").into();
    b.replace_document(&id, doc);
    b.redeliver(&id);
    eventually("the conflict winner", async || {
        v.read("a.md", None, None).await.map(|r| r.content) == Ok("the phone's text".into())
    })
    .await;
    let r = v.read("a.md", None, None).await.unwrap();
    v.edit("a.md", &r.version, &[edit("phone's", "phone")])
        .await
        .unwrap();
    assert_eq!(c.get_note("a.md").await.unwrap(), "the phone text\n");
}

/// A path given in decomposed Unicode names the note stored in composed
/// form, and writes keep the stored document and spelling.
#[tokio::test]
async fn paths_in_another_unicode_form_name_the_same_note() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    let nfc = "Caf\u{e9}.md";
    let nfd = "Cafe\u{301}.md";
    c.put_note(nfc, "original\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    assert_eq!(
        v.create(nfd, "duplicate\n").await.unwrap_err(),
        VaultError::AlreadyExists
    );
    let r = v.read(nfd, None, None).await.unwrap();
    v.edit(nfd, &r.version, &[edit("original", "edited")])
        .await
        .unwrap();
    v.append(nfd, "more", None).await.unwrap();
    assert_eq!(c.get_note(nfc).await.unwrap(), "edited\n\nmore\n");
    assert_eq!(v.note_count(), 1);
    assert_eq!(
        b.list_document_ids(Some("f:"), Some("f:\u{fff0}"), 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// Writes go to the document the note was read from, even when the path
/// would derive another ID (a note stored under an ID LiveSync derived
/// differently).
#[tokio::test]
async fn writes_use_the_document_the_note_came_from() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("Seed.md", "x\n").await.unwrap();
    let derived = c.doc_id("Odd.md");
    c.put_note("Odd.md", "odd\n").await.unwrap();
    let mut doc = b.document(&derived).unwrap();
    let other = "f:0000000000000000000000000000000000000000000000000000000000000000";
    doc.as_object_mut().unwrap().remove("_rev");
    b.put_document(other, None, doc).await.unwrap();
    b.delete_document(&derived).await.unwrap();
    let v = start(&b, Some(PASS)).await;
    let r = v.read("Odd.md", None, None).await.unwrap();
    v.edit("Odd.md", &r.version, &[edit("odd", "even")])
        .await
        .unwrap();
    assert!(b.document(&derived).is_none());
    assert!(b.document(other).unwrap()["_rev"]
        .as_str()
        .unwrap()
        .starts_with("2-"));
}

/// The document this crate writes for a note is the one LiveSync writes.
#[tokio::test]
async fn created_notes_have_livesyncs_shape() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("seed.md", "x\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    v.create("n.md", "# Title\n\nSome text.\n").await.unwrap();
    let doc = b.document(&c.doc_id("n.md")).unwrap();
    assert_eq!(doc["type"], "plain");
    for absent in ["data", "e_", "datatype", "deleted"] {
        assert!(doc.get(absent).is_none(), "{absent}");
    }
    assert_eq!(doc["eden"], serde_json::json!({}));
    assert_eq!(doc["children"], serde_json::json!([]));
}

/// Notes in the shape this crate wrote before are listed, read, and
/// rewritten in LiveSync's shape by an edit.
#[tokio::test]
async fn old_shape_notes_are_listed_and_fixed_by_an_edit() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("new.md", "fine\n").await.unwrap();
    c.put_note("old.md", "old shape\n").await.unwrap();
    let id = c.doc_id("old.md");
    let mut doc = b.document(&id).unwrap();
    doc["type"] = "newnote".into();
    doc["data"] = "".into();
    doc["e_"] = true.into();
    b.replace_document(&id, doc);
    let v = start(&b, Some(PASS)).await;
    assert_eq!(v.legacy_shape_paths(), vec!["old.md".to_string()]);
    let r = v.read("old.md", None, None).await.unwrap();
    assert_eq!(r.content, "old shape");
    v.edit("old.md", &r.version, &[edit("old shape", "new shape")])
        .await
        .unwrap();
    let doc = b.document(&id).unwrap();
    assert_eq!(doc["type"], "plain");
    assert!(doc.get("data").is_none() && doc.get("e_").is_none());
    eventually("the rewrite to reach the mirror", async || {
        v.legacy_shape_paths().is_empty()
    })
    .await;
}

/// A note already over the size limit can be edited to shrink.
#[tokio::test]
async fn an_oversized_note_can_be_shrunk() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    let big = format!("remove me\n{}", "y".repeat(300 * 1024));
    c.put_note("big.md", &big).await.unwrap();
    let v = start(&b, Some(PASS)).await;
    let r = v.read("big.md", None, Some(1)).await.unwrap();
    v.edit("big.md", &r.version, &[edit("remove me\n", "")])
        .await
        .unwrap();
    assert_eq!(
        c.get_note("big.md").await.unwrap(),
        big["remove me\n".len()..]
    );
}

/// A note whose chunks are missing at the first load comes in once they
/// arrive.
#[tokio::test]
async fn a_note_loads_when_its_late_chunks_arrive() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("seed.md", "x\n").await.unwrap();
    let seed_chunks = b
        .list_document_ids(Some("h:"), Some("h:\u{fff0}"), 100)
        .await
        .unwrap();
    c.put_note("late.md", "late text\n").await.unwrap();
    let saved: Vec<_> = b
        .list_document_ids(Some("h:"), Some("h:\u{fff0}"), 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|i| !seed_chunks.contains(i))
        .map(|i| (i.clone(), b.document(&i).unwrap()))
        .collect();
    for (i, _) in &saved {
        b.delete_document(i).await.unwrap();
    }
    let v = start(&b, Some(PASS)).await;
    assert_eq!(
        v.read("late.md", None, None).await.unwrap_err(),
        VaultError::NotFound
    );
    assert_eq!(v.status().undecodable_notes, 1);
    for (i, mut d) in saved {
        d.as_object_mut().unwrap().remove("_rev");
        b.put_document(&i, None, d).await.unwrap();
    }
    eventually("the late note", async || {
        v.read("late.md", None, None).await.is_ok()
    })
    .await;
    eventually("the status", async || v.status().undecodable_notes == 0).await;
}

/// Appending to a CRLF note keeps CRLF throughout.
#[tokio::test]
async fn append_into_a_crlf_note_keeps_crlf() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("crlf.md", "a\r\nb\r\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    v.append("crlf.md", "c\nd", None).await.unwrap();
    let text = c.get_note("crlf.md").await.unwrap();
    assert!(!text.replace("\r\n", "").contains('\n'), "{text:?}");
}

/// A write whose response was lost but which reached the database counts
/// as done, and an append is never made twice.
#[tokio::test]
async fn a_write_with_a_lost_response_is_confirmed_by_reading_it_back() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("log.md", "first\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    b.lose_write_responses(1);
    let appended = v.append("log.md", "second", None).await.unwrap();
    assert_eq!(c.get_note("log.md").await.unwrap(), "first\n\nsecond\n");
    assert_eq!(appended.version, version("first\n\nsecond\n"));
    b.lose_write_responses(1);
    v.create("new.md", "n\n").await.unwrap();
    let r = v.read("new.md", None, None).await.unwrap();
    b.lose_write_responses(1);
    v.edit("new.md", &r.version, &[edit("n", "m")])
        .await
        .unwrap();
    assert_eq!(c.get_note("new.md").await.unwrap(), "m\n");
}

/// The guide note is read-only through the tools, in any spelling.
#[tokio::test]
async fn the_guide_cannot_be_changed() {
    let (backend, _) = seeded(Some(PASS)).await;
    let vault = start(&backend, Some(PASS)).await;
    let v = vault.read("AGENTS.md", None, None).await.unwrap().version;
    for path in ["AGENTS.md", "agents.md", "Agents.md"] {
        assert_eq!(
            vault.append(path, "x", None).await.unwrap_err(),
            VaultError::ProtectedNote
        );
        assert_eq!(
            vault.create(path, "x").await.unwrap_err(),
            VaultError::ProtectedNote
        );
        assert_eq!(
            vault
                .edit(path, &v, &[edit("Plans", "x")])
                .await
                .unwrap_err(),
            VaultError::ProtectedNote
        );
    }
    assert!(vault.create("Work/AGENTS.md", "x").await.is_ok());
}

/// Settings that change how IDs are derived or notes stored make the vault
/// read-only, and an unencrypted vault is read-only too.
#[tokio::test]
async fn unsupported_settings_make_the_vault_read_only() {
    let plain = MemoryBackend::plaintext();
    outside(&plain, None)
        .await
        .put_note("p.md", "plain\n")
        .await
        .unwrap();
    let v = start(&plain, None).await;
    assert_eq!(v.read("p.md", None, None).await.unwrap().content, "plain");
    assert!(matches!(
        v.create("q.md", "x").await,
        Err(VaultError::ReadOnly { .. })
    ));
    assert!(v.status().read_only.is_some());

    for change in 0..2 {
        let (b, _) = seeded(Some(PASS)).await;
        b.edit_tweaks(|t| match change {
            0 => t.handle_filename_case_sensitive = Some(true),
            _ => t.id_derivation_version = Some(1),
        });
        let v = start(&b, Some(PASS)).await;
        assert!(v.read("Work/a.md", None, None).await.is_ok());
        let r = v.append("Work/a.md", "x", None).await.unwrap_err();
        assert!(matches!(r, VaultError::ReadOnly { .. }), "{change}: {r:?}");
    }
    let (b, _) = seeded(Some(PASS)).await;
    b.edit_tweaks(|t| t.use_path_obfuscation = Some(false));
    assert!(matches!(
        Vault::start(b.clone(), Some(PASS), options()).await.err(),
        Some(VaultError::Unsupported { .. })
    ));
    b.edit_tweaks(|t| {
        t.use_path_obfuscation = Some(true);
        t.e2ee_algorithm = Some("forceV1".into());
    });
    assert!(matches!(
        Vault::start(b.clone(), Some(PASS), options()).await.err(),
        Some(VaultError::Unsupported { .. })
    ));
    b.edit_tweaks(|t| t.e2ee_algorithm = Some("v2".into()));
    assert!(start(&b, Some(PASS)).await.read_only().is_none());
}

/// The feed being refused stops sync and says so; repeated other failures
/// mark the vault stalled until the feed recovers.
#[tokio::test]
async fn status_reports_refused_credentials_and_stalls() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    let status = v.status();
    assert_eq!(status.state, VaultState::Ready);
    assert_eq!(status.notes, v.note_count());
    assert!(status
        .last_sync
        .as_deref()
        .is_some_and(|t| t.ends_with('Z')));
    b.set_unavailable(true);
    eventually("the stall", async || {
        v.status().state == VaultState::Stalled
    })
    .await;
    b.set_unavailable(false);
    eventually("the recovery", async || {
        v.status().state == VaultState::Ready
    })
    .await;
    b.set_unauthorized(true);
    eventually("the refusal", async || {
        v.status().state == VaultState::CredentialsRejected
    })
    .await;
    b.set_unauthorized(false);
    settle().await;
    assert_eq!(v.status().state, VaultState::CredentialsRejected);
    assert_eq!(
        v.read("Work/a.md", None, None).await.unwrap_err(),
        VaultError::CredentialsRejected
    );
}

/// A search with no full match names the terms no note has, and offers
/// notes lacking just one term.
#[tokio::test]
async fn a_search_without_matches_explains_itself() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("Trip.md", "Packing list for the trip to Oslo\n")
        .await
        .unwrap();
    c.put_note("Budget.md", "Budget for Oslo\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    let r = v.search("oslo packing zanzibar", None, None).await.unwrap();
    assert_eq!(r.total, 0);
    assert_eq!(r.unmatched_terms, vec!["zanzibar".to_string()]);
    assert_eq!(r.results.len(), 1);
    assert!(r.results[0].partial);
    assert_eq!(r.results[0].missing_term.as_deref(), Some("zanzibar"));
    let r = v.search("oslo", None, None).await.unwrap();
    assert!(r.unmatched_terms.is_empty() && r.results.iter().all(|h| !h.partial));
    assert!(r.results[0].mtime.ends_with('Z'));
    let r = v.search("nothing here", None, None).await.unwrap();
    assert!(r.results.is_empty());
    assert_eq!(
        r.unmatched_terms,
        vec!["nothing".to_string(), "here".to_string()]
    );
}

/// A listing can be sorted by modification time, newest first.
#[tokio::test]
async fn list_sorts_by_modification_time() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    for name in ["a.md", "F/x.md", "b.md"] {
        c.put_note(name, "x\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let v = start(&b, Some(PASS)).await;
    let paths = |page: &obsidian_vault::ListPage| -> Vec<String> {
        page.entries
            .iter()
            .map(|e| match e {
                ListEntry::Folder { path, .. } | ListEntry::Note { path, .. } => path.clone(),
            })
            .collect()
    };
    let page = v
        .list_sorted(None, false, Some(2), None, ListSort::Modified)
        .await
        .unwrap();
    assert_eq!(paths(&page), ["b.md", "F/"]);
    let rest = v
        .list_sorted(
            None,
            false,
            Some(2),
            page.next_after.as_deref(),
            ListSort::Modified,
        )
        .await
        .unwrap();
    assert_eq!(paths(&rest), ["a.md"]);
    let by_path = v.list(None, false, None, None).await.unwrap();
    assert_eq!(paths(&by_path), ["F/", "a.md", "b.md"]);
    match &by_path.entries[1] {
        ListEntry::Note { mtime, .. } => assert!(mtime.ends_with('Z')),
        other => panic!("{other:?}"),
    }
}

/// A rebuild lock or a new encryption salt stops writes (once the settings
/// are checked again), and the status says why.
#[tokio::test]
async fn a_rebuild_stops_writes() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = Vault::start(
        b.clone(),
        Some(PASS),
        VaultOptions {
            settings_recheck: Duration::ZERO,
            ..options()
        },
    )
    .await
    .unwrap();
    v.wait_ready(Duration::from_secs(5)).await.unwrap();
    v.append("Work/a.md", "one", None).await.unwrap();
    b.edit_settings(|s| s.locked = true);
    assert!(matches!(
        v.append("Work/a.md", "two", None).await,
        Err(VaultError::ReadOnly { .. })
    ));
    assert!(v.status().read_only.is_some_and(|r| r.contains("rebuild")));
    b.edit_settings(|s| s.locked = false);
    v.append("Work/a.md", "three", None).await.unwrap();
    assert!(v.status().read_only.is_none());
    b.edit_settings(|s| s.pbkdf2salt = "AAAAAAAAAAAAAAAAAAAAAA==".into());
    assert_eq!(
        v.create("n.md", "x").await.unwrap_err(),
        VaultError::Rebuilt
    );
    // A connection opened while the vault is locked starts read-only.
    let (b, _) = seeded(Some(PASS)).await;
    b.edit_settings(|s| s.locked = true);
    let v = start(&b, Some(PASS)).await;
    assert!(v.read_only().is_some());
}

/// A hard deletion reported by the same long poll as a local write still
/// removes the note.
#[tokio::test]
async fn a_hard_deletion_right_after_a_local_write_is_applied() {
    let (b, c) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    let r = v.read("Work/B/c.md", None, None).await.unwrap();
    v.edit("Work/B/c.md", &r.version, &[edit("gamma", "GAMMA")])
        .await
        .unwrap();
    b.delete_document(&c.doc_id("Work/B/c.md")).await.unwrap();
    eventually("the deletion", async || {
        v.read("Work/B/c.md", None, None).await == Err(VaultError::NotFound)
    })
    .await;
}

/// A passphrase with characters outside ASCII works end to end.
#[tokio::test]
async fn a_non_ascii_passphrase_works() {
    let b = MemoryBackend::encrypted();
    let pass = Some("pässwörd 日本");
    outside(&b, pass)
        .await
        .put_note("a.md", "x\n")
        .await
        .unwrap();
    let v = Vault::start(b.clone(), pass, options()).await.unwrap();
    v.wait_ready(Duration::from_secs(5)).await.unwrap();
    v.append("a.md", "y", None).await.unwrap();
    assert_eq!(
        outside(&b, pass).await.get_note("a.md").await.unwrap(),
        "x\n\ny\n"
    );
    assert_eq!(
        Vault::start(b.clone(), Some("pässwörd 日"), options())
            .await
            .err(),
        Some(VaultError::CredentialsRejected)
    );
}

#[tokio::test]
async fn searches_are_limited_in_terms() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    let many: Vec<String> = (0..21).map(|i| format!("t{i}")).collect();
    assert!(matches!(
        v.search(&many.join(" "), None, None).await,
        Err(VaultError::InvalidArgument(_))
    ));
    // Repeated terms count once.
    assert!(v.search(&"plan ".repeat(40), None, None).await.is_ok());
}

/// A rebuild changes the salt. A write that meets it (here inside the 30
/// seconds a settings check is trusted, caught by the check right before
/// the note document) puts the vault in a state the server acts on.
#[tokio::test]
async fn a_rebuild_met_by_a_write_needs_a_new_sign_in() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    v.create("before.md", "x").await.unwrap();
    b.edit_settings(|s| s.pbkdf2salt = "AAAAAAAAAAAAAAAAAAAAAA==".into());
    assert_eq!(
        v.create("n.md", "x").await.unwrap_err(),
        VaultError::Rebuilt
    );
    assert_eq!(v.status().state, VaultState::Rebuilt);
    assert_eq!(
        v.read("Work/B/c.md", None, None).await.unwrap_err(),
        VaultError::Rebuilt
    );
    let n = outside(&b, Some(PASS)).await.doc_id("n.md");
    assert!(
        b.document(&n).is_none(),
        "a note was written with the old key"
    );
}

/// Without any write, sync notices the rebuild and stops serving the old
/// mirror.
#[tokio::test]
async fn a_rebuild_is_noticed_by_sync() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = Vault::start(
        b.clone(),
        Some(PASS),
        VaultOptions {
            settings_recheck: Duration::from_millis(100),
            ..options()
        },
    )
    .await
    .unwrap();
    v.wait_ready(Duration::from_secs(5)).await.unwrap();
    b.edit_settings(|s| s.pbkdf2salt = "AAAAAAAAAAAAAAAAAAAAAA==".into());
    eventually("the rebuilt state", async || {
        v.status().state == VaultState::Rebuilt
    })
    .await;
    assert_eq!(
        v.search("gamma", None, None).await.unwrap_err(),
        VaultError::Rebuilt
    );
}

/// CouchDB answers 403 when a validation function refuses a write: the
/// login still works.
#[tokio::test]
async fn a_refused_write_is_not_a_refused_login() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    b.forbid_writes(true);
    assert_eq!(
        v.create("n.md", "x").await.unwrap_err(),
        VaultError::WriteForbidden
    );
    assert_eq!(v.status().state, VaultState::Ready);
    assert!(v.read("Work/B/c.md", None, None).await.is_ok());
    // A 403 that an authenticated read of the settings confirms is.
    b.forbid_writes(false);
    b.set_forbidden(true);
    assert_eq!(
        v.create("m.md", "x").await.unwrap_err(),
        VaultError::CredentialsRejected
    );
}

/// The feed's fetch of a note began, the note was hard-deleted (the fetch
/// finds it gone), and a create of the same path was sent in between and
/// acknowledged after the fetch reported the deletion.
#[tokio::test]
async fn a_create_racing_a_hard_deletion_is_readable_at_once() {
    let (b, c) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    let id = c.doc_id("A.md");
    b.hold_next_bulk_get();
    b.hide_in_next_bulk_get(&id);
    c.put_note("A.md", "obsidian\n").await.unwrap();
    eventually("the feed's fetch", async || b.bulk_get_held()).await;
    b.delete_document(&id).await.unwrap();
    b.hold_next_settings_read();
    let create = tokio::spawn({
        let v = v.clone();
        async move { v.create("A.md", "mine\n").await }
    });
    eventually("the create's settings check", async || {
        b.settings_read_held()
    })
    .await;
    b.pause_feed(true);
    b.release_bulk_get();
    settle().await;
    b.release_settings_read();
    create.await.unwrap().unwrap();
    assert_eq!(v.read("A.md", None, None).await.unwrap().content, "mine");
}

/// A local write is stored, then LiveSync settles a conflict on a sibling
/// whose revision sorts lower, and the feed applies that winner before the
/// write's acknowledgement arrives.
#[tokio::test]
async fn a_late_acknowledgement_does_not_restore_a_losing_revision() {
    let (b, c) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    let id = c.doc_id("Work/B/c.md");
    b.hold_next_put();
    let append = tokio::spawn({
        let v = v.clone();
        async move { v.append("Work/B/c.md", "local", None).await }
    });
    eventually("the held write", async || b.put_held()).await;
    let ours = b.document(&id).unwrap()["_rev"]
        .as_str()
        .unwrap()
        .to_string();
    let generation = ours.split_once('-').unwrap().0.to_string();
    b.pause_feed(true);
    c.put_note("Work/B/c.md", "winner\n").await.unwrap();
    let mut winner = b.document(&id).unwrap();
    winner["_rev"] = format!("{generation}-00000000").into();
    b.replace_document(&id, winner);
    b.redeliver(&id);
    b.pause_feed(false);
    eventually("the winner in the mirror", async || {
        v.read("Work/B/c.md", None, None)
            .await
            .is_ok_and(|r| r.content == "winner")
    })
    .await;
    b.pause_feed(true);
    b.release_put();
    append.await.unwrap().unwrap();
    settle().await;
    assert_eq!(
        v.read("Work/B/c.md", None, None).await.unwrap().content,
        "winner"
    );
}

/// A note whose chunk is missing is fetched again only when that chunk
/// changes, not on every chunk change in the vault.
#[tokio::test]
async fn unrelated_chunks_do_not_refetch_undecodable_notes() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("seed.md", "x\n").await.unwrap();
    let seed_chunks = b
        .list_document_ids(Some("h:"), Some("h:\u{fff0}"), 100)
        .await
        .unwrap();
    c.put_note("broken.md", "broken text\n").await.unwrap();
    for id in b
        .list_document_ids(Some("h:"), Some("h:\u{fff0}"), 100)
        .await
        .unwrap()
        .into_iter()
        .filter(|i| !seed_chunks.contains(i))
    {
        b.delete_document(&id).await.unwrap();
    }
    let v = start(&b, Some(PASS)).await;
    assert_eq!(v.status().undecodable_notes, 1);
    let broken = c.doc_id("broken.md");
    let write = async |i: usize| {
        let path = format!("n{i}.md");
        c.put_note(&path, &format!("note {i}\n")).await.unwrap();
        eventually("the new note", async || {
            v.read(&path, None, None).await.is_ok()
        })
        .await;
    };
    // Enough rounds to use up the quick retries.
    for i in 0..8 {
        write(i).await;
    }
    let fetched = b.fetches(&broken);
    for i in 8..14 {
        write(i).await;
    }
    assert_eq!(b.fetches(&broken), fetched);
}

/// Older LiveSync versions publish no settings: whether paths are
/// obfuscated, and how IDs are derived, is then unknown.
#[tokio::test]
async fn an_encrypted_vault_without_published_settings_is_read_only() {
    let (b, _) = seeded(Some(PASS)).await;
    b.set_encrypt_setting(None);
    let v = start(&b, Some(PASS)).await;
    assert!(matches!(
        v.create("n.md", "x").await,
        Err(VaultError::ReadOnly { .. })
    ));
    assert!(v.read("Work/B/c.md", None, None).await.is_ok());
}

/// With path normalisation version 0, a composed and a decomposed spelling
/// are two documents. Neither is written through the shared name, and
/// neither hides the other for good.
#[tokio::test]
async fn two_unicode_spellings_of_one_name_are_kept_apart() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("Caf\u{e9}.md", "composed\n").await.unwrap();
    c.put_note("Cafe\u{301}.md", "decomposed\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    assert_eq!(
        v.append("Caf\u{e9}.md", "more", None).await.unwrap_err(),
        VaultError::DuplicatePath
    );
    let shown = v.read("Caf\u{e9}.md", None, None).await.unwrap().content;
    let (gone, kept) = if shown == "composed" {
        ("Caf\u{e9}.md", "decomposed")
    } else {
        ("Cafe\u{301}.md", "composed")
    };
    b.soft_delete(&c.doc_id(gone));
    eventually("the other spelling", async || {
        v.read("Caf\u{e9}.md", None, None)
            .await
            .is_ok_and(|r| r.content == kept)
    })
    .await;
    v.append("Caf\u{e9}.md", "more", None).await.unwrap();
}

/// LiveSync proves a passphrase with its `syncinfo` document; with nothing
/// to prove it against, sign-in is refused.
#[tokio::test]
async fn a_passphrase_must_be_proven() {
    let empty = MemoryBackend::encrypted();
    assert!(matches!(
        Vault::start(empty.clone(), Some(PASS), options()).await,
        Err(VaultError::Unsupported { .. })
    ));
    let b = MemoryBackend::encrypted_for(PASS);
    assert!(Vault::start(b.clone(), Some(PASS), options()).await.is_ok());
    assert_eq!(
        Vault::start(b.clone(), Some("wrong"), options())
            .await
            .err(),
        Some(VaultError::CredentialsRejected)
    );
}

#[tokio::test]
async fn search_input_is_bounded() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    let long = "x".repeat(100_000);
    assert!(matches!(
        v.search(&long, None, None).await,
        Err(VaultError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn writes_report_the_note_before_and_after() {
    let backend = MemoryBackend::encrypted();
    let client = outside(&backend, Some(PASS)).await;
    client.put_note("log.md", "first\n").await.unwrap();
    let vault = start(&backend, Some(PASS)).await;
    let created = vault.create("new.md", "abc").await.unwrap();
    assert_eq!(created.after.bytes, 3);
    assert_eq!(created.after.version, version("abc"));
    backend.pause_feed(true);
    client.put_note("log.md", "first\nsecond\n").await.unwrap();
    let appended = vault.append("log.md", "third", None).await.unwrap();
    assert_eq!(appended.before.version, version("first\nsecond\n"));
    assert_eq!(appended.before.bytes, 13);
    assert_eq!(appended.after.bytes, "first\nsecond\n\nthird\n".len());
}

/// A winning revision this key cannot decrypt is not served from the old
/// content.
#[tokio::test]
async fn a_winner_that_does_not_decrypt_is_not_served_stale() {
    let (b, c) = seeded(Some(PASS)).await;
    let v = start(&b, Some(PASS)).await;
    let id = c.doc_id("Work/B/c.md");
    let mut doc = b.document(&id).unwrap();
    let other =
        livesync_core::LiveSyncCrypto::new("another passphrase", b"saltsaltsaltsalt").unwrap();
    doc["path"] = format!("/\\:{}", other.encrypt("{}").unwrap()).into();
    b.replace_document(&id, doc);
    b.redeliver(&id);
    eventually("the note to go", async || {
        v.read("Work/B/c.md", None, None).await == Err(VaultError::NotFound)
    })
    .await;
    assert_eq!(v.status().undecodable_notes, 1);
}

/// A caller waiting for the first load learns at once that CouchDB refused
/// the credentials during it, rather than after the ready timeout.
#[tokio::test]
async fn a_refusal_during_the_first_load_ends_the_wait() {
    let (b, _) = seeded(Some(PASS)).await;
    let v = Vault::start(b.clone(), Some(PASS), options())
        .await
        .unwrap();
    b.hold_next_bulk_get();
    eventually("the load's fetch", async || b.bulk_get_held()).await;
    assert!(!v.ready());
    let read = tokio::spawn({
        let v = v.clone();
        async move { v.read("Work/B/c.md", None, None).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.set_unauthorized(true);
    b.release_bulk_get();
    let started = Instant::now();
    assert_eq!(
        read.await.unwrap().unwrap_err(),
        VaultError::CredentialsRejected
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

/// A write that may have landed and cannot be read back is unconfirmed,
/// whatever stopped the read-back: reporting the refusal instead would
/// tell the caller nothing changed, and an append retried on that would
/// land twice. The refused credentials are still recorded, so the next
/// request reports them.
#[tokio::test]
async fn a_lost_write_whose_read_back_is_refused_is_unconfirmed() {
    let b = MemoryBackend::encrypted();
    let c = outside(&b, Some(PASS)).await;
    c.put_note("log.md", "first\n").await.unwrap();
    let v = start(&b, Some(PASS)).await;
    b.lose_write_responses(1);
    b.refuse_credentials_after_lost_write();
    assert_eq!(
        v.append("log.md", "second", None).await.err(),
        Some(VaultError::WriteUnconfirmed)
    );
    assert_eq!(v.status().state, VaultState::CredentialsRejected);
    assert_eq!(
        v.read("log.md", None, None).await.err(),
        Some(VaultError::CredentialsRejected)
    );
}
