use std::time::{Duration, Instant};

use livesync_core::{content_hash, LiveSyncClient, SyncBackend};
use obsidian_vault::memory::MemoryBackend;
use obsidian_vault::{
    ChangeContext, Credentials, Edit, ListEntry, Vault, VaultError, VaultOptions,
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
    let (backend, _) = seeded(None).await;
    let vault = start(&backend, None).await;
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
            ListEntry::Folder { path, notes } => format!("{path}({notes})"),
            ListEntry::Note { path, .. } => path.clone(),
        })
        .collect();
    assert_eq!(paths, ["AGENTS.md", "Archive/(1)", "Work/(3)"]);
    assert_eq!(root.next_after, None);

    let work = vault.list(Some("Work/"), false, None, None).await.unwrap();
    assert!(matches!(&work.entries[0], ListEntry::Folder { path, notes: 2 } if path == "Work/B/"));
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
    let backend = MemoryBackend::plaintext();
    // 1000 lines of 30 bytes: 645 of them fit in 20,000 bytes.
    let text: String = (1..=1000).map(|i| format!("{i:029}\n")).collect();
    outside(&backend, None)
        .await
        .put_note("long.md", &text)
        .await
        .unwrap();
    let vault = start(&backend, None).await;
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
    let (backend, _) = seeded(None).await;
    let vault = start(&backend, None).await;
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
    let (backend, client) = seeded(None).await;
    let vault = start(&backend, None).await;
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
    let (backend, client) = seeded(None).await;
    let vault = start(&backend, None).await;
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
    let backend = MemoryBackend::plaintext();
    outside(&backend, None)
        .await
        .put_note("n.md", "x one x two x\naaa\n")
        .await
        .unwrap();
    let vault = start(&backend, None).await;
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
async fn create_refuses_existing_and_soft_deleted_notes() {
    let (backend, client) = seeded(None).await;
    let vault = start(&backend, None).await;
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
    assert_eq!(
        vault.create("Archive/old.md", "again").await.unwrap_err(),
        VaultError::SoftDeleted
    );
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
    let backend = MemoryBackend::plaintext();
    let client = outside(&backend, None).await;
    client
        .put_note("t.md", "# Tasks\n- one\n\n## Later\n- two\n# Done\n- three")
        .await
        .unwrap();
    let vault = start(&backend, None).await;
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
    let backend = MemoryBackend::plaintext();
    let client = outside(&backend, None).await;
    client.put_note("log.md", "first\n").await.unwrap();
    let vault = start(&backend, None).await;
    backend.pause_feed(true);
    client.put_note("log.md", "first\nsecond\n").await.unwrap();
    vault.append("log.md", "third", None).await.unwrap();
    assert_eq!(
        client.get_note("log.md").await.unwrap(),
        "first\nsecond\nthird\n"
    );
}

#[tokio::test]
async fn the_feed_applies_updates_deletes_and_redeliveries() {
    let (backend, client) = seeded(None).await;
    let vault = start(&backend, None).await;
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
    let backend = MemoryBackend::plaintext();
    let client = outside(&backend, None).await;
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
    let vault = start(&backend, None).await;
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
    assert_eq!(
        vault.create("Work/B/d.md", "x").await.unwrap_err(),
        VaultError::SoftDeleted
    );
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
    let (backend, _) = seeded(None).await;
    let vault = Vault::start(backend.clone(), None, options())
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
async fn a_failed_write_reports_the_database_as_unavailable() {
    let (backend, _) = seeded(None).await;
    let vault = start(&backend, None).await;
    let v = vault.read("Work/B/c.md", None, None).await.unwrap().version;
    backend.set_unavailable(true);
    assert_eq!(
        vault
            .edit("Work/B/c.md", &v, &[edit("gamma", "x")])
            .await
            .unwrap_err(),
        VaultError::Unavailable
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
async fn an_encrypted_vault_without_notes_accepts_any_passphrase() {
    let backend = MemoryBackend::encrypted();
    let vault = start(&backend, Some("anything")).await;
    assert_eq!(vault.note_count(), 0);
    // Without the encrypt setting and without notes, nothing marks it encrypted.
    backend.set_encrypt_setting(None);
    assert!(Vault::start(backend.clone(), None, options()).await.is_ok());
}

#[tokio::test]
async fn the_first_load_lists_ids_and_fetches_bodies_in_batches() {
    let backend = MemoryBackend::plaintext();
    let client = outside(&backend, None).await;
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
    assert!(
        backend.document(&client.doc_id("Long.md")).unwrap()["children"]
            .as_array()
            .is_some_and(|c| c.len() > 1)
    );
    let vault = start(&backend, None).await;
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
    let (backend, _) = seeded(None).await;
    let vault = start(&backend, None).await;
    let id = outside(&backend, None).await.doc_id("Work/B/c.md");
    let old = backend.document(&id).unwrap();
    let v = vault.read("Work/B/c.md", None, None).await.unwrap().version;
    let edited = vault
        .edit("Work/B/c.md", &v, &[edit("gamma", "GAMMA")])
        .await
        .unwrap();
    // The feed now fetches the document as it was before the edit.
    backend.replace_document(&id, old);
    backend.redeliver(&id);
    backend.redeliver(&id);
    let marker = outside(&backend, None).await;
    marker.put_note("Marker.md", "m").await.unwrap();
    eventually("the marker", async || {
        vault.read("Marker.md", None, None).await.is_ok()
    })
    .await;
    let now = vault.read("Work/B/c.md", None, None).await.unwrap();
    assert_eq!(now.version, edited.version);
    assert_eq!(now.content, "GAMMA");
}
