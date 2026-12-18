//! The in-memory copy of the vault's notes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use livesync_core::{content_hash, get_description, LiveSyncNote, NoteDocument};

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

/// Whether a document ID could be a note's: not a chunk, design, local or
/// other internal document. The mirror keeps no bookkeeping for the rest.
pub(crate) fn is_note_id(id: &str) -> bool {
    !id.starts_with('_')
        && id != "syncinfo"
        && !LiveSyncNote::is_chunk(id)
        && !LiveSyncNote::is_internal(id)
}

/// Notes by path, and each note's path by document ID (a deletion arrives
/// by ID, and with path obfuscation the ID does not reveal the path).
///
/// Everything that puts a document's state into the mirror (a fetch by the
/// changes feed, a deletion from the feed, a re-read after a failed write,
/// the acknowledgement of a local write) is a report about that document,
/// made by an observation that began (see [`Mirror::begin`]) before its
/// information was obtained (before the fetch began, before the write was
/// sent). A report applies only when nothing was recorded about the
/// document since its observation began. Otherwise two observations
/// overlapped, and neither revision strings nor arrival order say which is
/// the database's winner (CouchDB can settle a conflict on a revision that
/// sorts below the other): the report is refused and the document is
/// queued to be read again ([`Mirror::take_stale`]), by an observation that
/// begins after both.
///
/// Removals are recorded too, so a report obtained before a deletion cannot
/// bring the note back. What is recorded is kept only while an observation
/// that began before it is still in flight.
///
/// With LiveSync's path normalisation version 0, two documents can name
/// the same note in different Unicode forms. One is shown under the shared
/// NFC key and the others wait behind it ([`Mirror::is_duplicate`]); when
/// the shown one goes, the next takes its place.
#[derive(Debug, Default)]
pub struct Mirror {
    pub notes: BTreeMap<String, Arc<Note>>,
    /// The key of every note held, shown or waiting.
    ids: HashMap<String, String>,
    /// Notes whose key is taken by another document's note.
    waiting: BTreeMap<String, Vec<Arc<Note>>>,
    /// The epoch at which each document was last recorded, while an
    /// observation that began earlier is in flight.
    seen: HashMap<String, u64>,
    epoch: u64,
    /// Observations in flight, by the epoch they began at.
    in_flight: BTreeMap<u64, usize>,
    /// Documents whose state is uncertain after a refused report.
    stale: HashSet<String>,
}

impl Mirror {
    /// Begins an observation: call before obtaining anything to apply
    /// later, and pass the epoch returned to the report. Every call must be
    /// matched by [`Mirror::end`].
    pub fn begin(&mut self) -> u64 {
        *self.in_flight.entry(self.epoch).or_default() += 1;
        self.epoch
    }

    /// Ends an observation begun at `since`, and forgets what only it could
    /// still need.
    pub fn end(&mut self, since: u64) {
        if let Some(count) = self.in_flight.get_mut(&since) {
            *count -= 1;
            if *count == 0 {
                self.in_flight.remove(&since);
            }
        }
        match self.in_flight.keys().next() {
            None => self.seen.clear(),
            Some(&oldest) => self.seen.retain(|_, touched| *touched > oldest),
        }
    }

    /// Documents to read again because a report about them was refused.
    pub fn take_stale(&mut self) -> HashSet<String> {
        std::mem::take(&mut self.stale)
    }

    pub fn has_stale(&self) -> bool {
        !self.stale.is_empty()
    }

    /// Whether a report about `id` from an observation begun at `since`
    /// applies (see [`Mirror`]); a refused one queues `id` to be read again.
    fn admit(&mut self, id: &str, since: u64) -> bool {
        if self.seen.get(id).is_none_or(|touched| *touched <= since) {
            return true;
        }
        self.stale.insert(id.to_string());
        false
    }

    fn record(&mut self, id: &str) {
        self.epoch += 1;
        if !self.in_flight.is_empty() {
            self.seen.insert(id.to_string(), self.epoch);
        }
    }

    /// Records the acknowledgement of a local write of document `id`, sent
    /// by an observation begun at `since`. Returns whether it applied; when
    /// it did not, the caller reads the note again.
    pub fn record_write(
        &mut self,
        path: String,
        id: String,
        content: String,
        mtime: i64,
        since: u64,
    ) -> bool {
        if !self.admit(&id, since) {
            return false;
        }
        self.upsert(path, id, content, mtime, false);
        true
    }

    /// Whether more than one document names the note at `key` (NFC).
    pub fn is_duplicate(&self, key: &str) -> bool {
        self.waiting.contains_key(key)
    }

    /// Every note held, shown or waiting behind another spelling of its
    /// path.
    pub fn all_notes(&self) -> impl Iterator<Item = &Arc<Note>> {
        self.notes.values().chain(self.waiting.values().flatten())
    }

    /// Takes document `id`'s note out of the mirror, shown or waiting; a
    /// note waiting behind a removed one is shown in its place.
    fn detach(&mut self, id: &str) -> bool {
        let Some(key) = self.ids.remove(id) else {
            return false;
        };
        if self.notes.get(&key).is_some_and(|note| note.id == id) {
            self.notes.remove(&key);
            if let Some(waiting) = self.waiting.get_mut(&key) {
                let next = waiting.remove(0);
                if waiting.is_empty() {
                    self.waiting.remove(&key);
                }
                self.notes.insert(key, next);
            }
        } else if let Some(waiting) = self.waiting.get_mut(&key) {
            waiting.retain(|note| note.id != id);
            if waiting.is_empty() {
                self.waiting.remove(&key);
            }
        }
        true
    }

    /// Inserts or replaces the note at `path` (as stored), kept under
    /// document `id`, unconditionally.
    pub fn upsert(
        &mut self,
        path: String,
        id: String,
        content: String,
        mtime: i64,
        legacy_shape: bool,
    ) {
        let key = nfc(&path);
        self.record(&id);
        let shown = self.notes.get(&key).is_some_and(|note| note.id == id);
        if !shown {
            self.detach(&id);
        }
        self.ids.insert(id.clone(), key.clone());
        let note = Arc::new(Note {
            id,
            path,
            legacy_shape,
            hash: content_hash(&content),
            description: get_description(&content),
            content,
            mtime,
        });
        match self.notes.get(&key) {
            Some(other) if other.id != note.id => {
                tracing::warn!(
                    "two documents name one note in different Unicode forms; writes to it are refused"
                );
                self.waiting.entry(key).or_default().push(note);
            }
            _ => {
                self.notes.insert(key, note);
            }
        }
    }

    /// Removes whatever note is stored under document `id`, unconditionally.
    pub fn remove_id(&mut self, id: &str) -> bool {
        if is_note_id(id) {
            self.record(id);
        }
        self.detach(id)
    }

    /// Removes document `id`, reported gone by an observation begun at
    /// `since`. Returns whether the report applied.
    pub fn remove_fetched(&mut self, id: &str, since: u64) -> bool {
        if !is_note_id(id) {
            return false;
        }
        if !self.admit(id, since) {
            return false;
        }
        self.remove_id(id);
        true
    }

    /// Applies a document fetched by an observation begun at `since`: a
    /// live note with a usable path is kept, anything else (soft-deleted,
    /// not markdown) leaves the mirror. Returns whether it applied.
    pub fn apply(&mut self, doc: NoteDocument, since: u64) -> bool {
        if !self.admit(&doc.id, since) {
            return false;
        }
        match doc.content {
            Some(content) if !doc.deleted && is_note_path(&doc.path) => {
                self.upsert(doc.path, doc.id, content, doc.mtime, doc.legacy_shape)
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

    /// Documents the mirror keeps bookkeeping for.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.seen.len()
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
            ctime: 1,
            mtime: 1,
            legacy_shape: false,
            shape: livesync_core::NoteShape::LiveSync,
            size: content.map_or(0, |c| c.len() as i64),
            conflicts: Vec::new(),
            deleted: content.is_none(),
            content: content.map(str::to_owned),
        }
    }

    #[test]
    fn bookkeeping_stays_bounded() {
        let mut mirror = Mirror::default();
        let since = mirror.begin();
        for i in 0..100 {
            mirror.remove_fetched(&format!("h:+{i}"), since);
        }
        mirror.remove_fetched("_local/x", since);
        mirror.apply(doc("f:1", Some("1-a"), "a.md", Some("x")), since);
        mirror.remove_fetched("f:1", since);
        assert_eq!(mirror.tracked(), 1, "only the note is tracked");
        mirror.end(since);
        // Nothing is in flight, so no report can be older than these.
        assert_eq!(mirror.tracked(), 0);
        mirror.apply(doc("f:2", Some("1-a"), "b.md", Some("x")), mirror.epoch);
        assert_eq!(mirror.tracked(), 0);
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
        mirror.upsert("A.md".into(), "f:1".into(), "x".into(), 1, false);
        mirror.upsert("a.md".into(), "f:1".into(), "y".into(), 2, false);
        assert_eq!(mirror.notes.keys().collect::<Vec<_>>(), ["a.md"]);
        assert!(mirror.remove_id("f:1"));
        assert_eq!(mirror.len(), 0);
    }

    /// Whichever arrives last, a report that overlaps a local write is
    /// refused and the document queued to be read again, whatever the
    /// revisions say.
    #[test]
    fn overlapping_reports_are_settled_by_reading_again() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", Some("1-a"), "a.md", Some("old")), 0);
        let sent = mirror.begin();
        let fetch = mirror.begin();
        assert!(mirror.record_write("a.md".into(), "f:1".into(), "new".into(), 3, sent));
        assert!(!mirror.apply(doc("f:1", Some("10-a"), "a.md", Some("other")), fetch));
        assert_eq!(mirror.notes["a.md"].content, "new");
        assert_eq!(mirror.take_stale(), HashSet::from(["f:1".to_string()]));
        // A fetch that began after the write applies whatever its revision.
        let reread = mirror.begin();
        assert!(mirror.apply(doc("f:1", Some("2-0"), "a.md", Some("winner")), reread));
        assert_eq!(mirror.notes["a.md"].content, "winner");
        // A late acknowledgement is refused the same way.
        assert!(!mirror.record_write("a.md".into(), "f:1".into(), "late".into(), 4, sent));
        assert_eq!(mirror.notes["a.md"].content, "winner");
        for since in [sent, fetch, reread] {
            mirror.end(since);
        }
    }

    #[test]
    fn notes_are_keyed_by_nfc_and_keep_their_stored_spelling() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", Some("1-a"), "Cafe\u{301}.md", Some("x")), 0);
        let note = &mirror.notes["Caf\u{e9}.md"];
        assert_eq!(note.path, "Cafe\u{301}.md");
    }

    #[test]
    fn two_spellings_of_one_name_both_stay() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", None, "Caf\u{e9}.md", Some("composed")), 0);
        mirror.apply(doc("f:2", None, "Cafe\u{301}.md", Some("decomposed")), 0);
        assert!(mirror.is_duplicate("Caf\u{e9}.md"));
        assert_eq!(mirror.notes["Caf\u{e9}.md"].content, "composed");
        // An update of the waiting one keeps it waiting.
        mirror.apply(doc("f:2", None, "Cafe\u{301}.md", Some("decomposed 2")), 0);
        assert_eq!(mirror.notes["Caf\u{e9}.md"].content, "composed");
        assert!(mirror.remove_id("f:1"));
        assert!(!mirror.is_duplicate("Caf\u{e9}.md"));
        assert_eq!(mirror.notes["Caf\u{e9}.md"].content, "decomposed 2");
        assert!(mirror.remove_id("f:2"));
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn a_report_obtained_before_a_deletion_cannot_bring_the_note_back() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", Some("2-b"), "a.md", Some("x")), 0);
        let fetch_began = mirror.begin();
        let poll = mirror.begin();
        // The feed removes the note while a fetch of 2-b is still in flight.
        assert!(mirror.remove_fetched("f:1", poll));
        assert!(!mirror.apply(doc("f:1", Some("2-b"), "a.md", Some("x")), fetch_began));
        assert_eq!(mirror.len(), 0);
        // Even a later revision from that fetch waits for a re-read.
        assert!(!mirror.apply(doc("f:1", Some("4-d"), "a.md", Some("again")), fetch_began));
        assert!(mirror.take_stale().contains("f:1"));
        mirror.end(fetch_began);
        mirror.end(poll);
    }
}
