//! Rewriting notes stored by this crate's earlier writer (see
//! [`Vault::legacy_shape_paths`]) in the shape LiveSync writes, without
//! changing their text or times. Not an MCP tool: the LAN-only `/tokens`
//! page offers it.

use std::fmt;

use futures_util::{stream, StreamExt};
use livesync_core::{
    content_hash, LiveSyncError, NoteDocument, NoteShape, NoteTimes, SyncBackend, WriteFailure,
};
use serde::Serialize;

use crate::ops::{guard_vault_writable, version_of};
use crate::paths::{is_note_path, nfc, note_path};
use crate::{Result, Vault, VaultError};

/// A mirrored note stored in a shape LiveSync does not write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LegacyNote {
    /// The path as stored.
    pub path: String,
    /// Modification time in milliseconds since the epoch.
    pub mtime: i64,
    /// Size of the text in UTF-8 bytes.
    pub bytes: usize,
    /// The 12-hex version the tools report for this text.
    pub version: String,
    /// How many other live leaf revisions the document has (conflicts
    /// LiveSync has not resolved). A note with any is not repaired.
    pub conflicts: usize,
    /// Why [`Vault::repair_legacy_shape`] is known to refuse this note, in
    /// plain words, or `None`. Conflicts are counted in `conflicts`
    /// instead.
    pub blocked: Option<String>,
}

/// How many notes [`Vault::legacy_shape_notes`] reads at once.
const LISTING_READS: usize = 8;

const BLOCKED_SPELLING: &str = "another note has the same name spelled with different Unicode      characters; rename or remove one of them in Obsidian first";
const BLOCKED_SHAPE: &str = "its stored form is not exactly what this server's earlier writer      stored, so its text is a best guess and it is not repaired automatically";

/// Why [`Vault::repair_legacy_shape`] wrote nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// No live note at that path: never there, deleted, renamed, or the
    /// document is no longer a note.
    NotFound,
    /// The note is already stored in LiveSync's shape.
    NotLegacyShape,
    /// The note changed after the mirror last saw it, or while it was
    /// being rewritten; it is left as the other writer left it.
    Changed,
    /// The document has other live revisions besides the winning one;
    /// rewriting the winner would leave the conflict in place.
    Conflicted { revisions: usize },
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SkipReason::NotFound => f.write_str("the note no longer exists"),
            SkipReason::NotLegacyShape => {
                f.write_str("the note is already stored in LiveSync's format")
            }
            SkipReason::Changed => {
                f.write_str("the note changed since it was loaded; it was left as it is")
            }
            SkipReason::Conflicted { revisions } => write!(
                f,
                "the note has {revisions} conflicting revision{}; resolve the conflict in Obsidian first",
                if *revisions == 1 { "" } else { "s" }
            ),
        }
    }
}

/// What [`Vault::repair_legacy_shape`] did with one note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcome {
    /// Written, and read back at the revision the write created, with no
    /// conflicts, in LiveSync's shape key for key, with the same text,
    /// times and path. `version` is the text's 12-hex version.
    Repaired {
        id: String,
        rev: String,
        version: String,
    },
    /// Nothing was written.
    Skipped { reason: SkipReason },
    /// Nothing was written: refused before the note document was written
    /// (rebuilt, read-only, locked, refused login, invalid path, vault not
    /// loaded, a stored shape or size that leaves the text in doubt), or
    /// the database refused the write.
    Failed(VaultError),
    /// The repair could not be confirmed. `reason` says whether the write
    /// is known to have landed or may not have, and what was found. `rev`
    /// is the revision read back, or the one the write was answered with
    /// when nothing could be read. Needs a look by hand.
    Unverified {
        id: String,
        rev: Option<String>,
        reason: String,
    },
}

impl<B: SyncBackend + 'static> Vault<B> {
    /// Every mirrored note stored in a shape LiveSync does not write,
    /// including one hidden behind another spelling of its path, sorted by
    /// path, with how many conflicting revisions each has. Waits for the
    /// first load like the read operations, then reads each such note from
    /// the database and leaves out one that is no longer a live note in
    /// such a shape.
    pub async fn legacy_shape_notes(&self) -> Result<Vec<LegacyNote>> {
        self.loaded().await?;
        let found: Vec<(String, LegacyNote)> = {
            let mirror = self.shared.read();
            mirror
                .all_notes()
                .filter(|note| note.legacy_shape)
                .map(|note| {
                    (
                        note.id.clone(),
                        LegacyNote {
                            path: note.path.clone(),
                            mtime: note.mtime,
                            bytes: note.content.len(),
                            version: note.version().to_owned(),
                            conflicts: 0,
                            blocked: mirror
                                .is_duplicate(&nfc(&note.path))
                                .then(|| BLOCKED_SPELLING.to_owned()),
                        },
                    )
                })
                .collect()
        };
        // One read per note, a few at a time: the page that lists them
        // waits for all of them.
        let client = &self.shared.client;
        let fetched: Vec<_> = stream::iter(found)
            .map(|(id, note)| async move {
                (
                    note,
                    client.backend().get_document_with_conflicts(&id).await,
                )
            })
            .buffered(LISTING_READS)
            .collect()
            .await;
        let mut notes = Vec::with_capacity(fetched.len());
        for (mut note, read) in fetched {
            match read {
                // The mirror can lag the database; list what the database
                // holds now.
                Ok(doc) => {
                    let shape = client.note_shape(&doc);
                    if !still_old(shape, &doc) {
                        continue;
                    }
                    if note.blocked.is_none() && shape == NoteShape::Unknown {
                        note.blocked = Some(BLOCKED_SHAPE.to_owned());
                    }
                    note.conflicts = doc["_conflicts"].as_array().map_or(0, Vec::len);
                }
                Err(error) if B::is_not_found(&error) => continue,
                Err(error) => return Err(self.shared.refusal(&error, false).await),
            }
            notes.push(note);
        }
        notes.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(notes)
    }

    /// Rewrites the note at `path`, stored by this crate's earlier writer,
    /// in LiveSync's shape: the same document ID and path, the same text
    /// byte for byte, and the old document's creation and modification
    /// times. A creation time of 0, stored as 0 or missing, is written as
    /// the modification time; the earlier writer always stored both, so a 0
    /// only comes from a document made by hand. A device that already
    /// holds this text has nothing to update.
    ///
    /// Only a document that is exactly what the earlier writer stored is
    /// rewritten; one with other marks LiveSync never writes is listed but
    /// refused, since its text would be a guess. So is one whose declared
    /// size differs from its text, and one with conflicting revisions.
    ///
    /// The document is fetched once and written once, through the same
    /// write path as the tools (chunks first, settings re-read for a
    /// rebuild, lock or encryption change right before the note document),
    /// on top of the revision fetched. A note whose text differs from the
    /// mirror's, or that changes before the write lands, is skipped and
    /// never retried. Afterwards the note is read back and checked; the
    /// mirror takes what was read, so [`Vault::legacy_shape_notes`] and
    /// [`Vault::legacy_shape_paths`] drop the note at once (the health
    /// endpoint's count is cached and follows within a minute).
    ///
    /// Refused like a tool write in a rebuilt, read-only or locked vault.
    /// The guide (`AGENTS.md`) is repaired like any other note: its
    /// protection keeps agents from changing it, and a repair doesn't.
    ///
    /// Safe to call while tools run: like their writes it is conditional
    /// on the database's revision and registers with the mirror, so a
    /// concurrent write or feed update makes it skip rather than overwrite.
    /// A conflicting revision that replication brings in while the repair
    /// writes is detected afterwards (the outcome is `Unverified`), not
    /// prevented: CouchDB may then pick either leaf as the winner until
    /// LiveSync resolves the conflict.
    pub async fn repair_legacy_shape(&self, path: &str) -> RepairOutcome {
        match self.repair(path).await {
            Ok(outcome) => outcome,
            Err(error) => RepairOutcome::Failed(error),
        }
    }

    async fn repair(&self, path: &str) -> Result<RepairOutcome> {
        let path = &note_path(path)?;
        guard_vault_writable(self).await?;
        self.loaded().await?;
        let (id, stored_path, hash) = {
            let mirror = self.shared.read();
            let Some(note) = mirror.notes.get(path) else {
                return Ok(skipped(SkipReason::NotFound));
            };
            if mirror.is_duplicate(&nfc(&note.path)) {
                return Err(VaultError::DuplicatePath);
            }
            if !note.legacy_shape {
                return Ok(skipped(SkipReason::NotLegacyShape));
            }
            (note.id.clone(), note.path.clone(), note.hash.clone())
        };

        let old = match self.fetch(&id).await? {
            Some((note, _)) if !note.deleted => note,
            _ => return Ok(skipped(SkipReason::NotFound)),
        };
        if !old.conflicts.is_empty() {
            return Ok(skipped(SkipReason::Conflicted {
                revisions: old.conflicts.len(),
            }));
        }
        match old.shape {
            NoteShape::LiveSync => return Ok(skipped(SkipReason::NotLegacyShape)),
            NoteShape::Unknown => {
                return Err(VaultError::InvalidArgument(
                    "the note's stored shape is not exactly what this server's earlier writer \
                     stored, so its text cannot be rewritten without guessing; it was left as it is"
                        .into(),
                ))
            }
            NoteShape::OldWriter => {}
        }
        let (Some(content), Some(old_rev)) = (
            old.content.as_deref(),
            old.rev.as_deref().filter(|rev| !rev.is_empty()),
        ) else {
            return Ok(skipped(SkipReason::Changed));
        };
        if content_hash(content) != hash || old.path != stored_path {
            return Ok(skipped(SkipReason::Changed));
        }
        if old.size != content.len() as i64 {
            return Err(VaultError::InvalidArgument(format!(
                "the note declares a size of {} bytes but its text has {}, so its text is in \
                 doubt; it was left as it is",
                old.size,
                content.len()
            )));
        }
        let times = NoteTimes {
            ctime: if old.ctime == 0 { old.mtime } else { old.ctime },
            mtime: old.mtime,
        };

        let written = self
            .shared
            .client
            .rewrite_note_at(&id, &stored_path, content, old_rev, times)
            .await;
        // `Ok(rev)`: the write was answered. `Err(error)`: the note document
        // was sent and got no answer that says it was refused, so it may
        // have landed.
        let written: std::result::Result<Option<String>, VaultError> = match written {
            Ok(rev) => Ok(rev),
            Err(WriteFailure { error, note_sent }) => match error {
                LiveSyncError::PreconditionFailed(_) => return Ok(self.changed(&id).await),
                LiveSyncError::Backend(inner)
                    if inner.downcast_ref::<B::Error>().is_some_and(B::is_conflict) =>
                {
                    return Ok(self.changed(&id).await);
                }
                LiveSyncError::WritesBlocked(reason) => {
                    return Err(VaultError::ReadOnly { reason });
                }
                // Nothing was written: the note document is stored only
                // after all its chunks.
                LiveSyncError::ChunkCollision(chunk) => {
                    tracing::warn!(chunk_id = %chunk, "a chunk ID is taken by other content; the repair was refused");
                    return Err(VaultError::Unavailable);
                }
                error => {
                    let may_have_landed = note_sent
                        && match &error {
                            LiveSyncError::Backend(inner) => inner
                                .downcast_ref::<B::Error>()
                                .is_none_or(B::may_have_landed),
                            _ => false,
                        };
                    let error = self.shared.client_refusal(&error, true).await;
                    // Failed before the note document was sent, or refused
                    // by the database: the note is as it was.
                    if !may_have_landed {
                        return Err(error);
                    }
                    Err(error)
                }
            },
        };
        let unverified = |rev: Option<String>, reason: String| {
            Ok(RepairOutcome::Unverified {
                id: id.clone(),
                rev,
                reason,
            })
        };
        let acknowledged = match &written {
            Ok(Some(rev)) => Some(rev.clone()),
            Ok(None) => {
                return unverified(
                    None,
                    "the write was answered without a revision, so what the database holds \
                     cannot be matched to it"
                        .into(),
                )
            }
            Err(_) => None,
        };

        // Without an answer the write may still have landed, so the note is
        // read back either way. Everything below is checked on this one
        // read.
        let read = match self.fetch(&id).await {
            Ok(read) => read,
            Err(error) => {
                let reason = match &written {
                    Ok(_) => format!(
                        "the write landed, but the note could not be read back to check it: {error}"
                    ),
                    Err(_) => format!(
                        "the write got no answer and the note could not be read back, so it may \
                         or may not have landed: {error}"
                    ),
                };
                return unverified(acknowledged, reason);
            }
        };
        let Some((now, raw)) = read.filter(|(note, _)| !note.deleted) else {
            let reason = match &written {
                Ok(_) => "the write landed, but the note is gone when read back",
                Err(_) => {
                    "the write got no answer and the note is gone when read back, so \
                     whether the write landed is unknown"
                }
            };
            return unverified(acknowledged, reason.into());
        };
        let landed = match &acknowledged {
            Some(rev) => {
                if now.rev.as_deref() != Some(rev.as_str()) {
                    return unverified(
                        now.rev,
                        format!(
                            "the write landed as revision {rev}, but the note now reads as \
                             another revision: another writer changed it or won a conflict"
                        ),
                    );
                }
                "the write landed"
            }
            None => {
                if now.rev.as_deref() == Some(old_rev) {
                    return unverified(
                        now.rev,
                        "the write got no answer and the note still reads as before: it may not \
                         have landed, or may land later; check again before repairing it again"
                            .into(),
                    );
                }
                "the write got no answer, the note changed since,"
            }
        };
        if !now.conflicts.is_empty() {
            return unverified(
                now.rev,
                format!(
                    "{landed} but the note now has {} conflicting revision(s), which LiveSync will \
                     ask to resolve",
                    now.conflicts.len()
                ),
            );
        }
        let problem = if let Err(shape) = self.shared.client.check_livesync_shape(&raw).await {
            Some(format!("it is not in LiveSync's shape: {shape}"))
        } else if now.content.as_deref().map(content_hash).as_deref() != Some(hash.as_str()) {
            Some("its text differs from the text before the repair".into())
        } else if (now.ctime, now.mtime) != (times.ctime, times.mtime) {
            Some("its creation or modification time differs from before the repair".into())
        } else if now.path != stored_path {
            Some("its path differs from before the repair".into())
        } else {
            None
        };
        Ok(match (problem, now.rev) {
            (None, Some(rev)) => RepairOutcome::Repaired {
                id,
                rev,
                version: version_of(content),
            },
            (problem, rev) => RepairOutcome::Unverified {
                id,
                rev,
                reason: format!(
                    "{landed} but reading it back, {}",
                    problem.as_deref().unwrap_or("it has no revision")
                ),
            },
        })
    }

    /// The outcome for a note another writer changed under the repair,
    /// after bringing the mirror up to date with it so the listing does not
    /// wait for the changes feed.
    async fn changed(&self, id: &str) -> RepairOutcome {
        if let Err(error) = self.fetch(id).await {
            tracing::debug!(%error, "re-reading a note changed under a repair failed");
        }
        skipped(SkipReason::Changed)
    }

    /// Fetches and decodes document `id` as the database has it now, with
    /// its conflicting revisions, and brings the mirror in line with it.
    /// Returns the decoded note with the document as read. `None` when
    /// there is no such document or it is not a note; the mirror then
    /// drops it. When the mirror refuses the report because another
    /// observation overlapped, the document is read once more; if that is
    /// refused too, the mirror has queued it to be read again.
    async fn fetch(&self, id: &str) -> Result<Option<(NoteDocument, serde_json::Value)>> {
        let mut note = None;
        for _ in 0..2 {
            let (fetched, applied) = self.fetch_once(id).await?;
            note = fetched;
            if applied {
                break;
            }
        }
        Ok(note)
    }

    async fn fetch_once(
        &self,
        id: &str,
    ) -> Result<(Option<(NoteDocument, serde_json::Value)>, bool)> {
        let client = &self.shared.client;
        let observation = self.shared.observe();
        let doc = match client.backend().get_document_with_conflicts(id).await {
            Ok(doc) => doc,
            Err(error) if B::is_not_found(&error) => {
                let applied = self.shared.write().remove_fetched(id, observation.since);
                return Ok((None, applied));
            }
            Err(error) => return Err(self.shared.refusal(&error, false).await),
        };
        let decoded = match client
            .decode_note_documents(std::slice::from_ref(&doc), &is_note_path)
            .await
        {
            Ok(decoded) => decoded,
            Err(error) => return Err(self.shared.client_refusal(&error, false).await),
        };
        match decoded.into_iter().next() {
            Some(Ok(Some(note))) => {
                let applied = self.shared.write().apply(note.clone(), observation.since);
                Ok((Some((note, doc)), applied))
            }
            Some(Ok(None)) | None => {
                let applied = self.shared.write().remove_fetched(id, observation.since);
                Ok((None, applied))
            }
            Some(Err(error)) => Err(self.shared.client_refusal(&error, false).await),
        }
    }
}

/// Whether `doc` is still a live note document in a shape LiveSync does
/// not write.
fn still_old(shape: NoteShape, doc: &serde_json::Value) -> bool {
    shape != NoteShape::LiveSync
        && matches!(doc["type"].as_str(), Some("plain" | "newnote"))
        && doc["deleted"] != true
        && doc["_deleted"] != true
}

fn skipped(reason: SkipReason) -> RepairOutcome {
    RepairOutcome::Skipped { reason }
}
