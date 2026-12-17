//! The in-memory copy of the vault's notes.

use std::collections::{BTreeMap, HashMap};

use livesync_core::{content_hash, get_description, NoteDocument};

use crate::paths::is_note_path;

/// Characters of the content hash that make up a note's version.
pub const VERSION_LEN: usize = 12;

/// One note as the mirror holds it.
#[derive(Debug, Clone)]
pub struct Note {
    pub id: String,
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

/// Notes by path, and each note's path by document ID (a deletion arrives
/// by ID, and with path obfuscation the ID does not reveal the path).
#[derive(Debug, Default)]
pub struct Mirror {
    pub notes: BTreeMap<String, Note>,
    ids: HashMap<String, String>,
}

impl Mirror {
    /// Inserts or replaces the note at `path`, stored under document `id`.
    pub fn upsert(&mut self, path: String, id: String, content: String, mtime: i64) {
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
        self.ids.insert(id.clone(), path.clone());
        let note = Note {
            id,
            hash: content_hash(&content),
            description: get_description(&content),
            content,
            mtime,
        };
        self.notes.insert(path, note);
    }

    /// Removes whatever note is stored under document `id`.
    pub fn remove_id(&mut self, id: &str) -> bool {
        match self.ids.remove(id) {
            Some(path) => self.notes.remove(&path).is_some(),
            None => false,
        }
    }

    /// Applies a decoded document: a live note with a usable path is kept,
    /// anything else (soft-deleted, not markdown) leaves the mirror.
    pub fn apply(&mut self, doc: NoteDocument) {
        match doc.content {
            Some(content) if !doc.deleted && is_note_path(&doc.path) => {
                self.upsert(doc.path, doc.id, content, doc.mtime)
            }
            _ => {
                self.remove_id(&doc.id);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.notes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(id: &str, path: &str, content: Option<&str>, deleted: bool) -> NoteDocument {
        NoteDocument {
            id: id.into(),
            path: path.into(),
            mtime: 1,
            deleted,
            content: content.map(str::to_owned),
        }
    }

    #[test]
    fn applying_is_idempotent_and_deletes_by_id() {
        let mut mirror = Mirror::default();
        mirror.apply(doc("f:1", "a.md", Some("x"), false));
        mirror.apply(doc("f:1", "a.md", Some("x"), false));
        assert_eq!(mirror.len(), 1);
        assert_eq!(mirror.notes["a.md"].version(), &content_hash("x")[..12]);
        mirror.apply(doc("f:1", "a.md", None, true));
        assert_eq!(mirror.len(), 0);
        assert!(!mirror.remove_id("f:1"));
        mirror.apply(doc("f:2", "image.png", Some("x"), false));
        mirror.apply(doc("f:3", ".obsidian/x.md", Some("x"), false));
        assert_eq!(mirror.len(), 0);
    }

    #[test]
    fn an_id_moving_to_another_path_leaves_no_stale_entry() {
        let mut mirror = Mirror::default();
        mirror.upsert("A.md".into(), "f:1".into(), "x".into(), 1);
        mirror.upsert("a.md".into(), "f:1".into(), "y".into(), 2);
        assert_eq!(mirror.notes.keys().collect::<Vec<_>>(), ["a.md"]);
        assert!(mirror.remove_id("f:1"));
        assert_eq!(mirror.len(), 0);
    }
}
