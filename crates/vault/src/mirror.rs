//! The in-memory copy of the vault's notes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use livesync_core::{content_hash, get_description, NoteDocument};

use crate::paths::is_note_path;

/// Characters of the content hash that make up a note's version.
pub const VERSION_LEN: usize = 12;

/// One note as the mirror holds it.
#[derive(Debug, Clone)]
pub struct Note {
    pub id: String,
    /// The document revision the content came from, when known.
    pub rev: Option<String>,
    /// The mirror epoch at which this entry was last set.
    pub touched: u64,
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

/// Notes by path, and each note's path by document ID (a deletion arrives
/// by ID, and with path obfuscation the ID does not reveal the path).
///
/// Every change bumps the mirror's epoch. Information fetched from the
/// database is applied with the epoch read before the fetch began, so it
/// never replaces an entry set since then (a local write) unless revisions
/// show it to be newer.
#[derive(Debug, Default)]
pub struct Mirror {
    pub notes: BTreeMap<String, Note>,
    ids: HashMap<String, String>,
    epoch: u64,
}

impl Mirror {
    /// The current epoch; read it before fetching anything to apply later.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn entry(&self, id: &str) -> Option<&Note> {
        self.ids.get(id).and_then(|path| self.notes.get(path))
    }

    /// Whether information about document `id` at `rev`, fetched when the
    /// epoch was `since`, is at least as new as what the mirror holds.
    fn is_current(&self, id: &str, rev: Option<&str>, since: u64) -> bool {
        let Some(held) = self.entry(id) else {
            return true;
        };
        match (held.rev.as_deref(), rev) {
            (Some(held), Some(rev)) => compare_revs(rev, held) != Ordering::Less,
            _ => held.touched <= since,
        }
    }

    /// Inserts or replaces the note at `path`, stored under document `id`
    /// at revision `rev`, unconditionally (for local writes).
    pub fn upsert(
        &mut self,
        path: String,
        id: String,
        rev: Option<String>,
        content: String,
        mtime: i64,
    ) {
        if let Some(old_path) = self.ids.get(&id) {
            if *old_path != path {
                let old_path = old_path.clone();
                self.notes.remove(&old_path);
            }
        }
        if let Some(previous) = self.notes.get(&path) {
            if previous.id != id {
                let previous = previous.id.clone();
                self.ids.remove(&previous);
            }
        }
        self.epoch += 1;
        self.ids.insert(id.clone(), path.clone());
        let note = Note {
            id,
            rev,
            touched: self.epoch,
            hash: content_hash(&content),
            description: get_description(&content),
            content,
            mtime,
        };
        self.notes.insert(path, note);
    }

    /// Removes whatever note is stored under document `id`.
    pub fn remove_id(&mut self, id: &str) -> bool {
        self.epoch += 1;
        match self.ids.remove(id) {
            Some(path) => self.notes.remove(&path).is_some(),
            None => false,
        }
    }

    /// Removes document `id`, which was found gone by a fetch that began at
    /// epoch `since`, unless the entry was set after that.
    pub fn remove_fetched(&mut self, id: &str, since: u64) -> bool {
        if !self.is_current(id, None, since) {
            return false;
        }
        self.remove_id(id)
    }

    /// Applies a document fetched when the epoch was `since`: a live note
    /// with a usable path is kept, anything else (soft-deleted, not
    /// markdown) leaves the mirror. Older than what the mirror holds, it is
    /// ignored. Returns whether it was applied.
    pub fn apply(&mut self, doc: NoteDocument, since: u64) -> bool {
        if !self.is_current(&doc.id, doc.rev.as_deref(), since) {
            return false;
        }
        match doc.content {
            Some(content) if !doc.deleted && is_note_path(&doc.path) => {
                self.upsert(doc.path, doc.id, doc.rev, content, doc.mtime)
            }
            _ => {
                self.remove_id(&doc.id);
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
        assert!(!mirror.remove_id("f:1"));
        mirror.apply(doc("f:2", None, "image.png", Some("x")), 0);
        mirror.apply(doc("f:3", None, ".obsidian/x.md", Some("x")), 0);
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn an_id_moving_to_another_path_leaves_no_stale_entry() {
        let mut mirror = Mirror::default();
        mirror.upsert("A.md".into(), "f:1".into(), None, "x".into(), 1);
        mirror.upsert("a.md".into(), "f:1".into(), None, "y".into(), 2);
        assert_eq!(mirror.notes.keys().collect::<Vec<_>>(), ["a.md"]);
        assert!(mirror.remove_id("f:1"));
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn an_older_revision_never_replaces_a_newer_one() {
        let mut mirror = Mirror::default();
        let since = mirror.epoch();
        mirror.upsert(
            "a.md".into(),
            "f:1".into(),
            Some("3-c".into()),
            "new".into(),
            3,
        );
        assert!(!mirror.apply(doc("f:1", Some("2-z"), "a.md", Some("old")), since));
        assert_eq!(mirror.notes["a.md"].content, "new");
        // A newer revision wins even when fetched before the local write.
        assert!(mirror.apply(doc("f:1", Some("10-a"), "a.md", Some("newer")), since));
        assert_eq!(mirror.notes["a.md"].content, "newer");
        // Same generation: the greater hash wins, as in CouchDB.
        assert!(!mirror.apply(doc("f:1", Some("10-0"), "a.md", Some("loser")), since));
        assert_eq!(compare_revs("9-z", "10-a"), Ordering::Less);
    }

    #[test]
    fn without_revisions_a_fetch_older_than_a_local_write_is_ignored() {
        let mut mirror = Mirror::default();
        let before = mirror.epoch();
        mirror.upsert("a.md".into(), "f:1".into(), None, "local".into(), 1);
        assert!(!mirror.apply(doc("f:1", None, "a.md", Some("stale")), before));
        assert!(!mirror.remove_fetched("f:1", before));
        assert_eq!(mirror.notes["a.md"].content, "local");
        let after = mirror.epoch();
        assert!(mirror.apply(doc("f:1", None, "a.md", Some("fresh")), after));
        assert!(mirror.remove_fetched("f:1", mirror.epoch()));
        assert_eq!(mirror.len(), 0);
    }
}
