//! The operations the tool layer calls.

use std::collections::BTreeMap;
use std::ops::Bound;

use livesync_core::{content_hash, LiveSyncError, SyncBackend, WriteCondition};
use serde::Serialize;

use crate::edit::{self, ChangeContext, Edit};
use crate::error::{Result, VaultError};
use crate::mirror::VERSION_LEN;
use crate::paths::{folder_prefix, is_note_path, note_path};
use crate::search::{parse_query, score, Snippet};
use crate::text::{front_matter_keys, headings, lines};
use crate::{backend_error, client_error, Vault, MAX_NOTE_BYTES};

/// The note at the vault root holding the user's standing instructions.
const GUIDE_PATH: &str = "AGENTS.md";
const LIST_DEFAULT: usize = 100;
const LIST_MAX: usize = 200;
const SEARCH_DEFAULT: usize = 10;
const SEARCH_MAX: usize = 50;
/// The most lines one read returns.
const READ_MAX_LINES: usize = 2000;
/// The most content bytes one read returns (always at least one whole line).
const READ_MAX_BYTES: usize = 20_000;
/// How many times an append re-reads the note and tries again after a
/// concurrent change.
const APPEND_RETRIES: usize = 3;

/// One entry of a listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ListEntry {
    /// A folder, with the number of notes anywhere below it; its path ends in `/`.
    Folder { path: String, notes: usize },
    Note {
        path: String,
        mtime: i64,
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
    pub mtime: i64,
    pub snippets: Vec<Snippet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SearchResults {
    pub results: Vec<SearchHit>,
    /// Notes that matched, including those past the limit.
    pub total: usize,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WriteResult {
    pub path: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AppendResult {
    pub path: String,
    pub version: String,
    /// 1-based line where the appended text starts.
    pub first_line: usize,
}

fn version_of(content: &str) -> String {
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

/// A note's state in the database, fetched after a conditional write failed.
enum Current {
    Missing,
    SoftDeleted,
    Live { version: String },
}

impl<B: SyncBackend + 'static> Vault<B> {
    async fn loaded(&self) -> Result<()> {
        self.wait_ready(self.ready_timeout).await
    }

    /// The content of `AGENTS.md` at the vault root, if there is one.
    pub async fn guide(&self) -> Result<Option<String>> {
        self.loaded().await?;
        Ok(self
            .shared
            .read()
            .notes
            .get(GUIDE_PATH)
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
        let prefix = folder_prefix(folder)?;
        let limit = check_limit(limit, LIST_DEFAULT, LIST_MAX)?;
        let after = after.unwrap_or("");
        self.loaded().await?;
        let mirror = self.shared.read();
        let mut entries: BTreeMap<String, ListEntry> = BTreeMap::new();
        let below = mirror
            .notes
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .take_while(|(path, _)| path.starts_with(&prefix));
        for (path, note) in below {
            let rest = &path[prefix.len()..];
            match rest.split_once('/') {
                Some((dir, _)) if !recursive => {
                    let folder = format!("{prefix}{dir}/");
                    if folder.as_str() > after {
                        match entries.entry(folder.clone()).or_insert(ListEntry::Folder {
                            path: folder,
                            notes: 0,
                        }) {
                            ListEntry::Folder { notes, .. } => *notes += 1,
                            ListEntry::Note { .. } => {}
                        }
                    }
                }
                _ if path.as_str() > after => {
                    entries.insert(
                        path.clone(),
                        ListEntry::Note {
                            path: path.clone(),
                            mtime: note.mtime,
                            description: note.description.clone(),
                        },
                    );
                }
                _ => {}
            }
        }
        let has_more = entries.len() > limit;
        let entries: Vec<ListEntry> = entries.into_values().take(limit).collect();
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
        let terms = parse_query(query);
        if terms.is_empty() {
            return Err(VaultError::InvalidArgument(
                "query must contain at least one word".into(),
            ));
        }
        self.loaded().await?;
        let mirror = self.shared.read();
        let mut found: Vec<(bool, usize, i64, SearchHit)> = mirror
            .notes
            .iter()
            .filter(|(path, _)| path.starts_with(&prefix))
            .filter_map(|(path, note)| {
                let scored = score(path, &note.content, &terms)?;
                Some((
                    scored.title_hits > 0,
                    scored.hits,
                    note.mtime,
                    SearchHit {
                        path: path.clone(),
                        version: note.version().to_string(),
                        mtime: note.mtime,
                        snippets: scored.snippets,
                    },
                ))
            })
            .collect();
        drop(mirror);
        found.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then(b.1.cmp(&a.1))
                .then(b.2.cmp(&a.2))
                .then(a.3.path.cmp(&b.3.path))
        });
        let total = found.len();
        Ok(SearchResults {
            results: found.into_iter().take(limit).map(|f| f.3).collect(),
            total,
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
        note_path(path)?;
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
        note_path(path)?;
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
        note_path(path)?;
        check_version(expected_version)?;
        self.loaded().await?;
        let (content, hash) = {
            let mirror = self.shared.read();
            let note = mirror.notes.get(path).ok_or(VaultError::NotFound)?;
            if !note.hash.starts_with(expected_version) {
                return Err(VaultError::VersionMismatch {
                    current_version: note.version().to_string(),
                });
            }
            (note.content.clone(), note.hash.clone())
        };
        let (edited, replacements, ranges) = edit::apply_edits(&content, edits)?;
        match self
            .put(path, &edited, WriteCondition::ContentHash(&hash))
            .await
        {
            Ok(()) => Ok(EditResult {
                path: path.to_string(),
                version: version_of(&edited),
                replacements,
                changes: edit::change_contexts(&edited, &ranges),
            }),
            Err(WriteFailure::Other(error)) => Err(error),
            Err(WriteFailure::Precondition) => Err(match self.current(path).await? {
                Current::Live { version } => VaultError::VersionMismatch {
                    current_version: version,
                },
                Current::Missing | Current::SoftDeleted => VaultError::NotFound,
            }),
        }
    }

    /// Creates a note that does not exist yet.
    pub async fn create(&self, path: &str, content: &str) -> Result<WriteResult> {
        note_path(path)?;
        if content.len() > MAX_NOTE_BYTES {
            return Err(VaultError::TooLarge);
        }
        self.loaded().await?;
        if self.shared.read().notes.contains_key(path) {
            return Err(VaultError::AlreadyExists);
        }
        match self.put(path, content, WriteCondition::MustNotExist).await {
            Ok(()) => Ok(WriteResult {
                path: path.to_string(),
                version: version_of(content),
            }),
            Err(WriteFailure::Other(error)) => Err(error),
            Err(WriteFailure::Precondition) => Err(match self.current(path).await? {
                Current::SoftDeleted => VaultError::SoftDeleted,
                Current::Live { .. } => VaultError::AlreadyExists,
                Current::Missing => {
                    tracing::warn!("create was refused for a note the database does not have");
                    VaultError::Unavailable
                }
            }),
        }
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
        note_path(path)?;
        self.loaded().await?;
        for _ in 0..=APPEND_RETRIES {
            let (current, hash) = {
                let mirror = self.shared.read();
                let note = mirror.notes.get(path).ok_or(VaultError::NotFound)?;
                (note.content.clone(), note.hash.clone())
            };
            let (text, first_line) = edit::append(&current, content, under_heading)?;
            match self
                .put(path, &text, WriteCondition::ContentHash(&hash))
                .await
            {
                Ok(()) => {
                    return Ok(AppendResult {
                        path: path.to_string(),
                        version: version_of(&text),
                        first_line,
                    })
                }
                Err(WriteFailure::Other(error)) => return Err(error),
                Err(WriteFailure::Precondition) => match self.current(path).await? {
                    Current::Live { .. } => continue,
                    Current::Missing | Current::SoftDeleted => return Err(VaultError::NotFound),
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

    /// Writes `content` under `condition` and, on success, puts it in the
    /// mirror without waiting for the changes feed.
    async fn put(
        &self,
        path: &str,
        content: &str,
        condition: WriteCondition<'_>,
    ) -> std::result::Result<(), WriteFailure> {
        let client = &self.shared.client;
        match client
            .put_note_conditional_rev(path, content, condition)
            .await
        {
            Ok(rev) => {
                self.shared.write().upsert(
                    path.into(),
                    client.doc_id(path),
                    rev,
                    content.into(),
                    now_ms(),
                );
                Ok(())
            }
            Err(LiveSyncError::PreconditionFailed(_)) => Err(WriteFailure::Precondition),
            Err(LiveSyncError::Backend(inner))
                if inner.downcast_ref::<B::Error>().is_some_and(B::is_conflict) =>
            {
                Err(WriteFailure::Precondition)
            }
            Err(error) => Err(WriteFailure::Other(client_error::<B>(&error))),
        }
    }

    /// Fetches the note's document as the database has it now and brings
    /// the mirror in line with it.
    async fn current(&self, path: &str) -> Result<Current> {
        let client = &self.shared.client;
        let id = client.doc_id(path);
        let fetched_at = self.shared.read().epoch();
        let doc = match client.backend().get_document(&id).await {
            Ok(doc) => doc,
            Err(error) if B::is_not_found(&error) => {
                self.shared.write().remove_fetched(&id, fetched_at);
                return Ok(Current::Missing);
            }
            Err(error) => return Err(backend_error::<B>(&error)),
        };
        if doc.get("deleted").and_then(|v| v.as_bool()) == Some(true) {
            self.shared.write().remove_fetched(&id, fetched_at);
            return Ok(Current::SoftDeleted);
        }
        let decoded = client
            .decode_note_documents(std::slice::from_ref(&doc), &is_note_path)
            .await
            .map_err(|e| client_error::<B>(&e))?;
        match decoded.into_iter().next() {
            Some(Ok(Some(note))) => {
                let state = match &note.content {
                    Some(content) if !note.deleted => Current::Live {
                        version: version_of(content),
                    },
                    _ => Current::SoftDeleted,
                };
                self.shared.write().apply(note, fetched_at);
                Ok(state)
            }
            Some(Ok(None)) => Ok(Current::Missing),
            Some(Err(error)) => Err(client_error::<B>(&error)),
            None => Ok(Current::Missing),
        }
    }
}
