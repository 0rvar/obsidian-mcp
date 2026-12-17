//! The in-memory copy of the vault's notes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use livesync_core::{content_hash, get_description, NoteDocument};

use crate::paths::{is_note_path, nfc};

/// Characters of the content hash that make up a note's version.
pub const VERSION_LEN: usize = 12;

/// One note as the mirror holds it.
#[derive(Debug, Clone)]
pub struct Note {
    pub id: String,
    /// The path as stored in the database. The mirror's key is its NFC form.
    pub path: String,
    /// Stored in a shape LiveSync itself does not write; the next write
    /// through these tools replaces it.
    pub legacy_shape: bool,
    pub content: String,
    pub mtime: i64,
    /// Full SHA-256 of the content, hex.
    pub hash: String,
    pub description: Option<String>,
}

impl Note {
    pub fn version(&self) -> &str {
        &self.hash[..VERSION_LEN]
    }
}

/// Orders CouchDB revisions as CouchDB picks a winner: by generation (the
/// number before the dash), then by the hash after it.
fn compare_revs(a: &str, b: &str) -> Ordering {
    let split = |rev: &str| match rev.split_once('-') {
        Some((n, hash)) => (n.parse::<u64>().unwrap_or(0), hash.to_string()),
        None => (0, rev.to_string()),
    };
    split(a).cmp(&split(b))
}

/// What the mirror last heard about one document, live or removed.
#[derive(Debug, Clone)]
struct Seen {
    rev: Option<String>,
    /// The epoch at which it was recorded.
    touched: u64,
}

/// Notes by path, and each note's path by document ID (a deletion arrives
/// by ID, and with path obfuscation the ID does not reveal the path).
///
/// Everything that puts a document's state into the mirror (a fetch by the
/// changes feed, a deletion from the feed, a re-read after a failed write,
/// the acknowledgement of a local write) is a report about that document,
/// made with the epoch read before its information was obtained (before
/// the fetch began, before the write was sent). One rule decides whether a
/// report applies:
///
/// - the mirror has recorded nothing about the document since that epoch:
///   the report is the newest information there is, and applies whatever
///   its revision (CouchDB can settle a conflict on a revision that sorts
///   below the one held);
/// - otherwise it applies only when both revisions are known and the
///   report's is not older than the one recorded.
///
/// Removals are recorded too (a tombstone with the deleting revision), so a
/// report obtained before a deletion cannot bring the note back.
#[derive(Debug, Default)]
pub struct Mirror {
    pub notes: BTreeMap<String, Arc<Note>>,
    ids: HashMap<String, String>,
    seen: HashMap<String, Seen>,
    epoch: u64,
}

impl Mirror {
    /// The current epoch; read it before obtaining anything to apply later.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether a report about document `id` at `rev`, obtained when the
    /// epoch was `since`, applies (see [`Mirror`]).
    fn is_current(&self, id: &str, rev: Option<&str>, since: u64) -> bool {
        let Some(seen) = self.seen.get(id) else {
            return true;
        };
        if seen.touched <= since {
            return true;
        }
        match (seen.rev.as_deref(), rev) {
            (Some(held), Some(rev)) => compare_revs(rev, held) != Ordering::Less,
            _ => false,
        }
    }

    fn record(&mut self, id: &str, rev: Option<String>) {
        self.epoch += 1;
        self.seen.insert(
            id.to_string(),
            Seen {
                rev,
                touched: self.epoch,
            },
        );
    }

    /// Records the acknowledgement of a local write of document `id` at
    /// revision `rev`, sent when the epoch was `since`.
    pub fn record_write(
        &mut self,
        path: String,
        id: String,
        rev: Option<String>,
        content: String,
        mtime: i64,
        since: u64,
    ) -> bool {
        if !self.is_current(&id, rev.as_deref(), since) {
            return false;
        }
        self.upsert(path, id, rev, content, mtime, false);
        true
    }

    /// Inserts or replaces the note at `path` (as stored), kept under
    /// document `id` at revision `rev`, unconditionally.
    pub fn upsert(
        &mut self,
        path: String,
        id: String,
        rev: Option<String>,
        content: String,
        mtime: i64,
        legacy_shape: bool,
    ) {
        let key = nfc(&path);
        if let Some(old_key) = self.ids.get(&id) {
            if *old_key != key {
                let old_key = old_key.clone();
                self.notes.remove(&old_key);
            }
        }
        if let Some(previous) = self.notes.get(&key) {
            if previous.id != id {
                let previous = previous.id.clone();
                self.ids.remove(&previous);
            }
        }
        self.record(&id, rev);
        self.ids.insert(id.clone(), key.clone());
        let note = Note {
            id,
            path,
            legacy_shape,
            hash: content_hash(&content),
            description: get_description(&content),
            content,
            mtime,
        };
        self.notes.insert(key, Arc::new(note));
    }

    /// Removes whatever note is stored under document `id`, unconditionally,
    /// recording the removal at revision `rev`.
    pub fn remove_id(&mut self, id: &str, rev: Option<String>) -> bool {
        self.record(id, rev);
        match self.ids.remove(id) {
            Some(path) => self.notes.remove(&path).is_some(),
            None => false,
        }
    }

    /// Removes document `id`, reported gone (at tombstone revision `rev`,
    /// when known) by information obtained at epoch `since`. Returns whether
    /// the report applied.
    pub fn remove_fetched(&mut self, id: &str, rev: Option<String>, since: u64) -> bool {
        if !self.is_current(id, rev.as_deref(), since) {
            return false;
        }
        self.remove_id(id, rev);
        true
    }

    /// Applies a document fetched when the epoch was `since`: a live note
    /// with a usable path is kept, anything else (soft-deleted, not
    /// markdown) leaves the mirror. Returns whether it applied.
    pub fn apply(&mut self, doc: NoteDocument, since: u64) -> bool {
        if !self.is_current(&doc.id, doc.rev.as_deref(), since) {
            return false;
        }
        match doc.content {
            Some(content) if !doc.deleted && is_note_path(&doc.path) => self.upsert(
                doc.path,
                doc.id,
                doc.rev,
                content,
                doc.mtime,
                doc.legacy_shape,
            ),
            _ => {
                self.remove_id(&doc.id, doc.rev);
            }
        }
        true
    }

    pub fn len(&self) -> usize {
        self.notes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(id: &str, rev: Option<&str>, path: &str, content: Option<&str>) -> NoteDocument {
        NoteDocument {
            id: id.into(),
            rev: rev.map(str::to_owned),
            path: path.into(),
            mtime: 1,
            legacy_shape: false,
            deleted: content.is_none(),
            content: content.map(str::to_owned),
        }
    }

    #[test]
    fn applying_is_idempotent_and_deletes_by_id() {
        let mut mirror = Mirror::default();
        assert!(mirror.apply(doc("f:1", Some("1-a"), "a.md", Some("x")), 0));
        assert!(mirror.apply(doc("f:1", Some("1-a"), "a.md", Some("x")), 0));
        assert_eq!(mirror.len(), 1);
        assert_eq!(mirror.notes["a.md"].version(), &content_hash("x")[..12]);
        mirror.apply(doc("f:1", Some("2-b"), "a.md", None), 0);
        assert_eq!(mirror.len(), 0);
        assert!(!mirror.remove_id("f:1", None));
        mirror.apply(doc("f:2", None, "image.png", Some("x")), 0);
        mirror.apply(doc("f:3", None, ".obsidian/x.md", Some("x")), 0);
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn an_id_moving_to_another_path_leaves_no_stale_entry() {
        let mut mirror = Mirror::default();
        mirror.upsert("A.md".into(), "f:1".into(), None, "x".into(), 1, false);
        mirror.upsert("a.md".into(), "f:1".into(), None, "y".into(), 2, false);
        assert_eq!(mirror.notes.keys().collect::<Vec<_>>(), ["a.md"]);
        assert!(mirror.remove_id("f:1", None));
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn a_fetch_older_than_a_local_write_applies_only_with_a_newer_revision() {
        let mut mirror = Mirror::default();
        let since = mirror.epoch();
        assert!(mirror.record_write(
            "a.md".into(),
            "f:1".into(),
            Some("3-c".into()),
            "new".into(),
            3,
            since,
        ));
        assert!(!mirror.apply(doc("f:1", Some("2-z"), "a.md", Some("old")), since));
        assert_eq!(mirror.notes["a.md"].content, "new");
        assert!(mirror.apply(doc("f:1", Some("10-a"), "a.md", Some("newer")), since));
        assert_eq!(mirror.notes["a.md"].content, "newer");
        assert_eq!(compare_revs("9-z", "10-a"), Ordering::Less);
        // A local write reported after the feed applied a later revision
        // leaves the later one in place.
        assert!(!mirror.record_write(
            "a.md".into(),
            "f:1".into(),
            Some("4-d".into()),
            "late".into(),
            4,
            since,
        ));
        assert_eq!(mirror.notes["a.md"].content, "newer");
    }

    #[test]
    fn a_fetch_after_the_last_local_change_applies_whatever_its_revision() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", Some("5-ffff"), "a.md", Some("losing branch")), 0);
        let since = mirror.epoch();
        // CouchDB settled a conflict on the other leaf of generation 5.
        assert!(mirror.apply(doc("f:1", Some("5-0000"), "a.md", Some("winner")), since));
        assert_eq!(mirror.notes["a.md"].content, "winner");
        assert!(mirror.apply(
            doc("f:1", Some("3-0"), "a.md", Some("reverted")),
            mirror.epoch()
        ));
        assert_eq!(mirror.notes["a.md"].content, "reverted");
    }

    #[test]
    fn notes_are_keyed_by_nfc_and_keep_their_stored_spelling() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", Some("1-a"), "Cafe\u{301}.md", Some("x")), 0);
        let note = &mirror.notes["Caf\u{e9}.md"];
        assert_eq!(note.path, "Cafe\u{301}.md");
    }

    #[test]
    fn without_revisions_a_fetch_older_than_a_local_write_is_ignored() {
        let mut mirror = Mirror::default();
        let before = mirror.epoch();
        mirror.upsert("a.md".into(), "f:1".into(), None, "local".into(), 1, false);
        assert!(!mirror.apply(doc("f:1", None, "a.md", Some("stale")), before));
        assert!(!mirror.remove_fetched("f:1", None, before));
        assert_eq!(mirror.notes["a.md"].content, "local");
        let after = mirror.epoch();
        assert!(mirror.apply(doc("f:1", None, "a.md", Some("fresh")), after));
        assert!(mirror.remove_fetched("f:1", None, mirror.epoch()));
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn a_report_obtained_before_a_deletion_cannot_bring_the_note_back() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", Some("2-b"), "a.md", Some("x")), 0);
        let fetch_began = mirror.epoch();
        // The feed removes the note (tombstone 3-c) while a fetch of 2-b is
        // still in flight.
        assert!(mirror.remove_fetched("f:1", Some("3-c".into()), mirror.epoch()));
        assert!(!mirror.apply(doc("f:1", Some("2-b"), "a.md", Some("x")), fetch_began));
        assert_eq!(mirror.len(), 0);
        // Without a revision a late report is refused as well.
        assert!(!mirror.apply(doc("f:1", None, "a.md", Some("x")), fetch_began));
        // A later revision (the note recreated) applies.
        assert!(mirror.apply(doc("f:1", Some("4-d"), "a.md", Some("again")), fetch_began));
        assert_eq!(mirror.notes["a.md"].content, "again");
    }

    #[test]
    fn a_deletion_after_a_local_write_applies_by_revision() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", Some("1-a"), "a.md", Some("x")), 0);
        let poll_began = mirror.epoch();
        assert!(mirror.record_write(
            "a.md".into(),
            "f:1".into(),
            Some("2-b".into()),
            "y".into(),
            2,
            poll_began
        ));
        // The feed's long poll began before the write; the hard deletion it
        // reports is of a later revision.
        assert!(mirror.remove_fetched("f:1", Some("3-c".into()), poll_began));
        assert_eq!(mirror.len(), 0);
        // A late acknowledgement of an older write does not resurrect it.
        assert!(!mirror.record_write(
            "a.md".into(),
            "f:1".into(),
            Some("2-b".into()),
            "y".into(),
            2,
            poll_began
        ));
        assert_eq!(mirror.len(), 0);
    }
}
