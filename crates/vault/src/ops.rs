//! The operations the tool layer calls.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::Arc;

use livesync_core::{content_hash, LiveSyncError, SyncBackend, WriteCondition};
use serde::Serialize;

use crate::edit::{self, ChangeContext, Edit};
use crate::error::{Result, VaultError};
use crate::mirror::{Note, VERSION_LEN};
use crate::paths::{folder_prefix, is_guide_path, is_note_path, nfc, note_path};
use crate::search::{parse_query, score, terms_present, Snippet};
use crate::text::{front_matter_keys, headings, lines};
use crate::{rfc3339_ms, Vault, VaultState, MAX_NOTE_BYTES};

/// The note at the vault root holding the user's standing instructions.
const GUIDE_PATH: &str = "AGENTS.md";
const LIST_DEFAULT: usize = 100;
const LIST_MAX: usize = 200;
const SEARCH_DEFAULT: usize = 10;
const SEARCH_MAX: usize = 50;
/// The most distinct terms one search may have.
const SEARCH_MAX_TERMS: usize = 20;
/// The longest query, in bytes.
const SEARCH_MAX_QUERY_BYTES: usize = 1000;
/// The most lines one read returns.
const READ_MAX_LINES: usize = 2000;
/// The most content bytes one read returns (always at least one whole line).
const READ_MAX_BYTES: usize = 20_000;
/// How many times an append re-reads the note and tries again after a
/// concurrent change.
const APPEND_RETRIES: usize = 3;
/// The most partial results a search that matched nothing returns.
const PARTIAL_MAX: usize = 3;

/// The order of a listing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ListSort {
    /// By path (the default).
    #[default]
    Path,
    /// Most recently modified first; a folder counts as modified when the
    /// newest note below it was.
    Modified,
}

/// One entry of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ListEntry {
    /// A folder, with the number of notes anywhere below it and when the
    /// newest of them was modified (RFC 3339); its path ends in `/`.
    Folder {
        path: String,
        notes: usize,
        modified: String,
    },
    Note {
        path: String,
        /// When the note was last modified (RFC 3339).
        mtime: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<String>,
    },
}

impl ListEntry {
    fn path(&self) -> &str {
        match self {
            ListEntry::Folder { path, .. } | ListEntry::Note { path, .. } => path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListPage {
    pub entries: Vec<ListEntry>,
    /// Pass as `after`, with the same other arguments, for the next page.
    pub next_after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SearchHit {
    pub path: String,
    pub version: String,
    /// When the note was last modified (RFC 3339).
    pub mtime: String,
    pub snippets: Vec<Snippet>,
    /// The note lacks one term of the query (`missing_term`); only given
    /// when no note has them all.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_term: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SearchResults {
    /// Notes with every term; when there are none, up to 3 notes lacking
    /// exactly one term, flagged `partial`.
    pub results: Vec<SearchHit>,
    /// Notes that matched every term, including those past the limit.
    pub total: usize,
    /// When nothing matched: the terms that occur in no note at all (in the
    /// folder searched).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unmatched_terms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadResult {
    pub path: String,
    /// Version of the whole note, whatever part of it was read.
    pub version: String,
    pub content: String,
    pub total_lines: usize,
    pub first_line: usize,
    /// The read stopped at the line or byte cap before the lines asked for.
    pub truncated: bool,
    /// The line to read from next, when lines remain after this window.
    pub next_offset: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeadingEntry {
    pub level: u8,
    pub text: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outline {
    pub path: String,
    pub version: String,
    pub total_lines: usize,
    pub headings: Vec<HeadingEntry>,
    pub frontmatter_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditResult {
    pub path: String,
    pub version: String,
    pub replacements: usize,
    pub changes: Vec<ChangeContext>,
    /// The note the successful write replaced.
    pub before: NoteStamp,
    /// The note as written.
    pub after: NoteStamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriteResult {
    pub path: String,
    pub version: String,
    /// The note as written. A create replaces no note (at most a deleted
    /// one), so it has no `before`.
    pub after: NoteStamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppendResult {
    pub path: String,
    pub version: String,
    /// 1-based line where the appended text starts.
    pub first_line: usize,
    /// The note the successful write replaced: after a retry, the text the
    /// addition was finally made to.
    pub before: NoteStamp,
    /// The note as written.
    pub after: NoteStamp,
}

/// A note's version and size in bytes, as one write found or left it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NoteStamp {
    pub version: String,
    pub bytes: usize,
}

impl NoteStamp {
    fn of(content: &str) -> Self {
        Self {
            version: version_of(content),
            bytes: content.len(),
        }
    }
}

pub(crate) fn version_of(content: &str) -> String {
    content_hash(content)[..VERSION_LEN].to_string()
}

fn check_limit(limit: Option<usize>, default: usize, max: usize) -> Result<usize> {
    match limit {
        None => Ok(default),
        Some(n) if (1..=max).contains(&n) => Ok(n),
        Some(_) => Err(VaultError::InvalidArgument(format!(
            "limit must be between 1 and {max}"
        ))),
    }
}

fn check_version(version: &str) -> Result<()> {
    let hex = version
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if hex && (version.len() == VERSION_LEN || version.len() == 64) {
        Ok(())
    } else {
        Err(VaultError::InvalidArgument(
            "expected_version must be the version returned by read, search or a write".into(),
        ))
    }
}

/// Refuses a write to the guide, to a read-only vault, to a rebuilt one,
/// or while the remote settings forbid writing (see
/// [`crate::remote_write_block`]); those are read again when the last
/// check is older than
/// [`VaultOptions::settings_recheck`](crate::VaultOptions::settings_recheck).
/// The write itself reads them once more right before the note document.
async fn guard_writable<B: SyncBackend + 'static>(vault: &Vault<B>, path: &str) -> Result<()> {
    if is_guide_path(path) {
        return Err(VaultError::ProtectedNote);
    }
    guard_vault_writable(vault).await
}

/// [`guard_writable`] without the guide's protection.
pub(crate) async fn guard_vault_writable<B: SyncBackend + 'static>(vault: &Vault<B>) -> Result<()> {
    let shared = &vault.shared;
    if shared.health().state == VaultState::Rebuilt {
        return Err(VaultError::Rebuilt);
    }
    if let Some(reason) = &shared.read_only {
        return Err(VaultError::ReadOnly {
            reason: reason.clone(),
        });
    }
    let fresh = shared
        .settings_check
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .filter(|(at, _)| at.elapsed() < shared.options.settings_recheck)
        .map(|(_, reason)| reason.clone());
    let reason = match fresh {
        Some(reason) => reason,
        None => shared.check_settings_now().await?,
    };
    match reason {
        Some(reason) => Err(VaultError::ReadOnly { reason }),
        None => Ok(()),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// What a conditional write failed on.
enum WriteFailure {
    /// The note was not in the state the write required.
    Precondition,
    Other(VaultError),
}

/// A note's state in the database, fetched after a write failed.
enum Current {
    /// No document, or a soft-deleted one.
    Missing,
    Live {
        version: String,
        /// Full content hash.
        hash: String,
    },
}

/// Where a note is stored: its document ID and its path as stored. An
/// existing note keeps both, whatever spelling the caller used.
struct Target {
    id: String,
    path: String,
}

impl<B: SyncBackend + 'static> Vault<B> {
    /// Waits for the first load. Once CouchDB has refused the credentials
    /// the mirror serves nothing more: every operation fails with
    /// [`VaultError::CredentialsRejected`].
    pub(crate) async fn loaded(&self) -> Result<()> {
        if let Some(error) = self.shared.stopped() {
            return Err(error);
        }
        self.wait_ready(self.ready_timeout).await
    }

    /// The content of `AGENTS.md` at the vault root, if there is one.
    pub async fn guide(&self) -> Result<Option<String>> {
        self.loaded().await?;
        let mirror = self.shared.read();
        Ok(mirror
            .notes
            .get(GUIDE_PATH)
            .or_else(|| {
                mirror
                    .notes
                    .iter()
                    .find(|(path, _)| is_guide_path(path))
                    .map(|(_, note)| note)
            })
            .map(|n| n.content.clone()))
    }

    /// Notes and folders in `folder` (the root when `None`), sorted by path.
    /// Without `recursive`, notes in subfolders are summarised as one folder
    /// entry each; with it, every note below `folder` is listed. Paging
    /// continues after the entry `after`.
    pub async fn list(
        &self,
        folder: Option<&str>,
        recursive: bool,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> Result<ListPage> {
        self.list_sorted(folder, recursive, limit, after, ListSort::Path)
            .await
    }

    /// [`Vault::list`] in the order `sort`. With [`ListSort::Modified`],
    /// `after` is the path of the last entry of the previous page.
    pub async fn list_sorted(
        &self,
        folder: Option<&str>,
        recursive: bool,
        limit: Option<usize>,
        after: Option<&str>,
        sort: ListSort,
    ) -> Result<ListPage> {
        let prefix = folder_prefix(folder)?;
        let after = after.map(nfc);
        let after = after.as_deref();
        let limit = check_limit(limit, LIST_DEFAULT, LIST_MAX)?;
        let by_path = sort == ListSort::Path;
        let path_after = if by_path { after.unwrap_or("") } else { "" };
        self.loaded().await?;
        let mirror = self.shared.read();
        // Each entry with its modification time in milliseconds.
        let mut entries: BTreeMap<String, (i64, ListEntry)> = BTreeMap::new();
        let below = mirror
            .notes
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .take_while(|(path, _)| path.starts_with(&prefix));
        for (path, note) in below {
            let rest = &path[prefix.len()..];
            match rest.split_once('/') {
                Some((dir, _)) if !recursive => {
                    let folder = format!("{prefix}{dir}/");
                    if folder.as_str() > path_after {
                        let (modified, entry) = entries.entry(folder.clone()).or_insert((
                            i64::MIN,
                            ListEntry::Folder {
                                path: folder,
                                notes: 0,
                                modified: String::new(),
                            },
                        ));
                        *modified = (*modified).max(note.mtime);
                        if let ListEntry::Folder { notes, .. } = entry {
                            *notes += 1;
                        }
                    }
                }
                _ if path.as_str() > path_after => {
                    entries.insert(
                        path.clone(),
                        (
                            note.mtime,
                            ListEntry::Note {
                                path: path.clone(),
                                mtime: rfc3339_ms(note.mtime),
                                description: note.description.clone(),
                            },
                        ),
                    );
                }
                _ => {}
            }
        }
        drop(mirror);
        let mut entries: Vec<(i64, ListEntry)> = entries.into_values().collect();
        for (ms, entry) in &mut entries {
            if let ListEntry::Folder { modified, .. } = entry {
                *modified = rfc3339_ms(*ms);
            }
        }
        if !by_path {
            entries.sort_by(|(a_ms, a), (b_ms, b)| {
                b_ms.cmp(a_ms).then_with(|| a.path().cmp(b.path()))
            });
            if let Some(after) = after {
                match entries.iter().position(|(_, e)| e.path() == after) {
                    Some(at) => {
                        entries.drain(..=at);
                    }
                    None => {
                        return Err(VaultError::InvalidArgument(
                            "after must be the path of an entry from the previous page; that entry is gone, so list again from the start".into(),
                        ))
                    }
                }
            }
        }
        let has_more = entries.len() > limit;
        let entries: Vec<ListEntry> = entries.into_iter().take(limit).map(|(_, e)| e).collect();
        let next_after = has_more
            .then(|| entries.last().map(|e| e.path().to_string()))
            .flatten();
        Ok(ListPage {
            entries,
            next_after,
        })
    }

    /// Notes where every term of `query` occurs in the path or content,
    /// case-insensitively; a quoted phrase matches as written. Notes with
    /// hits in the path or a heading rank first, then by number of hits,
    /// then most recently modified.
    pub async fn search(
        &self,
        query: &str,
        folder: Option<&str>,
        limit: Option<usize>,
    ) -> Result<SearchResults> {
        let prefix = folder_prefix(folder)?;
        let limit = check_limit(limit, SEARCH_DEFAULT, SEARCH_MAX)?;
        if query.len() > SEARCH_MAX_QUERY_BYTES {
            return Err(VaultError::InvalidArgument(format!(
                "a query may be at most {SEARCH_MAX_QUERY_BYTES} bytes long"
            )));
        }
        let terms = parse_query(&nfc(query), SEARCH_MAX_TERMS + 1);
        if terms.is_empty() {
            return Err(VaultError::InvalidArgument(
                "query must contain at least one word".into(),
            ));
        }
        if terms.len() > SEARCH_MAX_TERMS {
            return Err(VaultError::InvalidArgument(format!(
                "a query may have at most {SEARCH_MAX_TERMS} terms"
            )));
        }
        self.loaded().await?;
        // A scan takes a permit before its snapshot, so waiting searches
        // hold no copy of the notes.
        let _permit = self
            .shared
            .scans
            .acquire()
            .await
            .map_err(|_| VaultError::Unavailable)?;
        // The scan runs on the blocking pool over a snapshot of the notes, so
        // it holds neither the mirror lock nor an async worker.
        let notes: Vec<(String, Arc<Note>)> = self
            .shared
            .read()
            .notes
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .take_while(|(path, _)| path.starts_with(&prefix))
            .map(|(path, note)| (path.clone(), note.clone()))
            .collect();
        tokio::task::spawn_blocking(move || search_notes(&notes, &terms, limit))
            .await
            .map_err(|error| {
                tracing::warn!(%error, "search did not finish");
                VaultError::Unavailable
            })
    }

    /// Lines of a note from `offset` (1-based, default 1), at most `limit`
    /// (default and maximum 2000) and at most 20,000 bytes, but always at
    /// least one whole line.
    pub async fn read(
        &self,
        path: &str,
        offset: Option<usize>,
        limit: Option<usize>,
    ) -> Result<ReadResult> {
        let path = &note_path(path)?;
        if offset == Some(0) {
            return Err(VaultError::InvalidArgument(
                "offset is a 1-based line number".into(),
            ));
        }
        let wanted = check_limit(limit, READ_MAX_LINES, READ_MAX_LINES)?;
        self.loaded().await?;
        let mirror = self.shared.read();
        let note = mirror.notes.get(path).ok_or(VaultError::NotFound)?;
        let all = lines(&note.content);
        let total = all.len();
        let first = offset.unwrap_or(1);
        if first > total.max(1) {
            return Err(VaultError::InvalidArgument(format!(
                "offset {first} is past the end of the note, which has {total} lines"
            )));
        }
        let start = first - 1;
        let end = total.min(start + wanted);
        let mut taken = start;
        let mut bytes = 0;
        while taken < end {
            let next = bytes + all[taken].len() + usize::from(taken > start);
            if taken > start && next > READ_MAX_BYTES {
                break;
            }
            bytes = next;
            taken += 1;
        }
        let asked_end = if limit.is_some() { end } else { total };
        Ok(ReadResult {
            path: path.to_string(),
            version: note.version().to_string(),
            content: all[start..taken].join("\n"),
            total_lines: total,
            first_line: first,
            truncated: taken < asked_end,
            next_offset: (taken < total).then_some(taken + 1),
        })
    }

    /// A note's headings and front matter keys.
    pub async fn outline(&self, path: &str) -> Result<Outline> {
        let path = &note_path(path)?;
        self.loaded().await?;
        let mirror = self.shared.read();
        let note = mirror.notes.get(path).ok_or(VaultError::NotFound)?;
        Ok(Outline {
            path: path.to_string(),
            version: note.version().to_string(),
            total_lines: lines(&note.content).len(),
            headings: headings(&note.content)
                .into_iter()
                .map(|h| HeadingEntry {
                    level: h.level,
                    text: h.text,
                    line: h.line,
                })
                .collect(),
            frontmatter_keys: front_matter_keys(&note.content),
        })
    }

    /// Applies `edits` in order, all or nothing, to the note last read at
    /// `expected_version`. Each `old_string` must match exactly once
    /// (overlapping occurrences count) unless `replace_all` is set.
    pub async fn edit(
        &self,
        path: &str,
        expected_version: &str,
        edits: &[Edit],
    ) -> Result<EditResult> {
        let path = &note_path(path)?;
        guard_writable(self, path).await?;
        check_version(expected_version)?;
        self.loaded().await?;
        let (content, hash, target) = {
            let mirror = self.shared.read();
            let note = mirror.notes.get(path).ok_or(VaultError::NotFound)?;
            if !note.hash.starts_with(expected_version) {
                return Err(VaultError::VersionMismatch {
                    current_version: note.version().to_string(),
                });
            }
            let target = Target {
                id: note.id.clone(),
                path: note.path.clone(),
            };
            (note.content.clone(), note.hash.clone(), target)
        };
        let (edited, replacements, ranges) = edit::apply_edits(&content, edits)?;
        match self
            .put(&target, &edited, WriteCondition::ContentHash(&hash))
            .await
        {
            Ok(()) => Ok(EditResult {
                path: path.to_string(),
                version: version_of(&edited),
                replacements,
                changes: edit::change_contexts(&edited, &ranges),
                before: NoteStamp::of(&content),
                after: NoteStamp::of(&edited),
            }),
            Err(WriteFailure::Other(error)) => Err(error),
            Err(WriteFailure::Precondition) => Err(match self.current(&target).await? {
                Current::Live { version, .. } => VaultError::VersionMismatch {
                    current_version: version,
                },
                Current::Missing => VaultError::NotFound,
            }),
        }
    }

    /// Creates a note that does not exist yet. A note deleted in Obsidian
    /// leaves a soft-deleted document behind; creating at its path writes
    /// over it, as Obsidian does.
    pub async fn create(&self, path: &str, content: &str) -> Result<WriteResult> {
        let path = &note_path(path)?;
        guard_writable(self, path).await?;
        if content.len() > MAX_NOTE_BYTES {
            return Err(VaultError::TooLarge);
        }
        self.loaded().await?;
        if self.shared.read().notes.contains_key(path) {
            return Err(VaultError::AlreadyExists);
        }
        let target = Target {
            id: self.shared.client.doc_id(path),
            path: path.clone(),
        };
        // A second attempt covers a soft-deleted document changing between
        // the read of its revision and the write.
        for _ in 0..2 {
            match self
                .put(&target, content, WriteCondition::MissingOrDeleted)
                .await
            {
                Ok(()) => {
                    return Ok(WriteResult {
                        path: path.to_string(),
                        version: version_of(content),
                        after: NoteStamp::of(content),
                    })
                }
                Err(WriteFailure::Other(error)) => return Err(error),
                Err(WriteFailure::Precondition) => match self.current(&target).await? {
                    Current::Live { .. } => return Err(VaultError::AlreadyExists),
                    Current::Missing => continue,
                },
            }
        }
        tracing::warn!("create kept conflicting with a deleted note's document");
        Err(VaultError::Unavailable)
    }

    /// Adds `content` at the end of the note, or at the end of the section
    /// under the first heading whose text is exactly `under_heading`. A
    /// concurrent change is retried against the new text.
    pub async fn append(
        &self,
        path: &str,
        content: &str,
        under_heading: Option<&str>,
    ) -> Result<AppendResult> {
        let path = &note_path(path)?;
        guard_writable(self, path).await?;
        self.loaded().await?;
        for _ in 0..=APPEND_RETRIES {
            let (current, hash, target) = {
                let mirror = self.shared.read();
                let note = mirror.notes.get(path).ok_or(VaultError::NotFound)?;
                let target = Target {
                    id: note.id.clone(),
                    path: note.path.clone(),
                };
                (note.content.clone(), note.hash.clone(), target)
            };
            let (text, first_line) = edit::append(&current, content, under_heading)?;
            // A write is only retried after the database refused it for a
            // concurrent change, never after an unconfirmed one, so the
            // addition cannot land twice.
            match self
                .put(&target, &text, WriteCondition::ContentHash(&hash))
                .await
            {
                Ok(()) => {
                    return Ok(AppendResult {
                        path: path.to_string(),
                        version: version_of(&text),
                        first_line,
                        before: NoteStamp::of(&current),
                        after: NoteStamp::of(&text),
                    })
                }
                Err(WriteFailure::Other(error)) => return Err(error),
                Err(WriteFailure::Precondition) => match self.current(&target).await? {
                    Current::Live { .. } => continue,
                    Current::Missing => return Err(VaultError::NotFound),
                },
            }
        }
        let mirror = self.shared.read();
        Err(match mirror.notes.get(path) {
            Some(note) => VaultError::VersionMismatch {
                current_version: note.version().to_string(),
            },
            None => VaultError::NotFound,
        })
    }

    /// Writes `content` to `target` under `condition` and, on success, puts
    /// it in the mirror without waiting for the changes feed.
    ///
    /// A write that failed for any reason other than its condition may
    /// still have reached the database (a lost response, a timeout). The
    /// note is then fetched again: holding exactly `content`, the write
    /// counts as done; otherwise it fails with
    /// [`VaultError::WriteUnconfirmed`], since it may yet land.
    async fn put(
        &self,
        target: &Target,
        content: &str,
        condition: WriteCondition<'_>,
    ) -> std::result::Result<(), WriteFailure> {
        if self.shared.read().is_duplicate(&nfc(&target.path)) {
            return Err(WriteFailure::Other(VaultError::DuplicatePath));
        }
        let client = &self.shared.client;
        let observation = self.shared.observe();
        match client
            .put_note_at(&target.id, &target.path, content, condition)
            .await
        {
            Ok(_) => {
                let applied = self.shared.write().record_write(
                    target.path.clone(),
                    target.id.clone(),
                    content.into(),
                    now_ms(),
                    observation.since,
                );
                drop(observation);
                // Another report about the note overlapped this write, so
                // which one the database holds is read rather than guessed.
                if !applied {
                    if let Err(error) = self.current(target).await {
                        tracing::debug!(%error, "re-reading a note after a write failed; the feed will");
                    }
                }
                Ok(())
            }
            Err(LiveSyncError::PreconditionFailed(_)) => Err(WriteFailure::Precondition),
            // Nothing was written: the note document is stored only after
            // all its chunks.
            Err(LiveSyncError::ChunkCollision(chunk)) => {
                tracing::warn!(chunk_id = %chunk, "a chunk ID is taken by other content; the write was refused");
                Err(WriteFailure::Other(VaultError::Unavailable))
            }
            Err(LiveSyncError::WritesBlocked(reason)) => {
                Err(WriteFailure::Other(VaultError::ReadOnly { reason }))
            }
            Err(LiveSyncError::UnsupportedDocument(_)) => {
                Err(WriteFailure::Other(VaultError::ReadOnly {
                    reason: "this note is stored in LiveSync's old inline format, which LiveSync itself does not write over".into(),
                }))
            }
            Err(LiveSyncError::Backend(inner))
                if inner.downcast_ref::<B::Error>().is_some_and(B::is_conflict) =>
            {
                Err(WriteFailure::Precondition)
            }
            Err(error) => {
                drop(observation);
                let error = self.shared.client_refusal(&error, true).await;
                if matches!(
                    error,
                    VaultError::CredentialsRejected
                        | VaultError::WriteForbidden
                        | VaultError::Rebuilt
                ) {
                    return Err(WriteFailure::Other(error));
                }
                // The write may have landed, so whatever stops the read-back,
                // the outcome is unconfirmed: a refusal here would tell the
                // caller nothing changed. Refused credentials are recorded so
                // that the next request reports them; a rebuild seen here was
                // recorded by `client_refusal`.
                match self.current(target).await {
                    Ok(Current::Live { hash, .. }) if hash == content_hash(content) => Ok(()),
                    Err(VaultError::CredentialsRejected) => {
                        tracing::warn!("CouchDB refused the credentials while checking a write; sync stopped");
                        self.shared.stop(crate::VaultState::CredentialsRejected);
                        Err(WriteFailure::Other(VaultError::WriteUnconfirmed))
                    }
                    _ => Err(WriteFailure::Other(VaultError::WriteUnconfirmed)),
                }
            }
        }
    }

    /// Fetches the note's document as the database has it now and brings
    /// the mirror in line with it.
    async fn current(&self, target: &Target) -> Result<Current> {
        let client = &self.shared.client;
        let id = &target.id;
        let observation = self.shared.observe();
        let doc = match client.backend().get_document(id).await {
            Ok(doc) => doc,
            Err(error) if B::is_not_found(&error) => {
                self.shared.write().remove_fetched(id, observation.since);
                return Ok(Current::Missing);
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
                let state = match &note.content {
                    Some(content) if !note.deleted => Current::Live {
                        version: version_of(content),
                        hash: content_hash(content),
                    },
                    _ => Current::Missing,
                };
                self.shared.write().apply(note, observation.since);
                Ok(state)
            }
            Some(Ok(None)) | None => Ok(Current::Missing),
            Some(Err(error)) => Err(self.shared.client_refusal(&error, false).await),
        }
    }
}

/// Scores `notes` against `terms` (see [`Vault::search`]).
fn search_notes(notes: &[(String, Arc<Note>)], terms: &[String], limit: usize) -> SearchResults {
    let terms = terms.to_vec();
    let mut found: Vec<(bool, usize, i64, SearchHit)> = notes
        .iter()
        .filter_map(|(path, note)| {
            let scored = score(path, &note.content, &terms)?;
            Some((
                scored.title_hits > 0,
                scored.hits,
                note.mtime,
                SearchHit {
                    path: path.clone(),
                    version: note.version().to_string(),
                    mtime: rfc3339_ms(note.mtime),
                    snippets: scored.snippets,
                    partial: false,
                    missing_term: None,
                },
            ))
        })
        .collect();
    let mut unmatched_terms = Vec::new();
    if found.is_empty() {
        // Which terms occur anywhere, and which notes lack just one.
        let mut seen = vec![false; terms.len()];
        for (path, note) in notes {
            let present = terms_present(path, &note.content, &terms);
            for (seen, here) in seen.iter_mut().zip(&present) {
                *seen |= here;
            }
            let missing: Vec<usize> = (0..terms.len()).filter(|&i| !present[i]).collect();
            if terms.len() > 1 && missing.len() == 1 {
                let rest: Vec<String> = terms
                    .iter()
                    .enumerate()
                    .filter(|&(i, _)| i != missing[0])
                    .map(|(_, t)| t.clone())
                    .collect();
                if let Some(scored) = score(path, &note.content, &rest) {
                    found.push((
                        scored.title_hits > 0,
                        scored.hits,
                        note.mtime,
                        SearchHit {
                            path: path.clone(),
                            version: note.version().to_string(),
                            mtime: rfc3339_ms(note.mtime),
                            snippets: scored.snippets,
                            partial: true,
                            missing_term: Some(terms[missing[0]].clone()),
                        },
                    ));
                }
            }
        }
        unmatched_terms = terms
            .iter()
            .zip(&seen)
            .filter(|(_, seen)| !**seen)
            .map(|(t, _)| t.clone())
            .collect();
    }
    found.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.cmp(&a.1))
            .then(b.2.cmp(&a.2))
            .then(a.3.path.cmp(&b.3.path))
    });
    let partial = found.first().is_some_and(|f| f.3.partial);
    let total = if partial { 0 } else { found.len() };
    let take = if partial {
        PARTIAL_MAX.min(limit)
    } else {
        limit
    };
    SearchResults {
        results: found.into_iter().take(take).map(|f| f.3).collect(),
        total,
        unmatched_terms,
    }
}

#[cfg(all(test, feature = "test-util"))]
mod scan_tests {
    use std::time::Duration;

    use crate::memory::MemoryBackend;
    use crate::{Vault, VaultOptions, CONCURRENT_SCANS};

    #[tokio::test]
    async fn searches_wait_for_a_scan_permit() {
        let backend = MemoryBackend::encrypted_for("pw");
        let vault = Vault::start(backend, Some("pw"), VaultOptions::default())
            .await
            .unwrap();
        vault.wait_ready(Duration::from_secs(5)).await.unwrap();
        let held = vault
            .shared
            .scans
            .acquire_many(CONCURRENT_SCANS as u32)
            .await
            .unwrap();
        let search = tokio::spawn({
            let vault = vault.clone();
            async move { vault.search("x", None, None).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!search.is_finished());
        drop(held);
        assert!(search.await.unwrap().is_ok());
    }
}
