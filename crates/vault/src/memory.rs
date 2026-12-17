//! An in-memory [`SyncBackend`] for tests, with CouchDB's revision checks
//! and a changes feed that can be long-polled.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use livesync_core::{Change, ChangesPage, RemoteSettings, SyncBackend, TweakValues};
use serde_json::Value;
use tokio::sync::Notify;

/// The PBKDF2 salt of an encrypted [`MemoryBackend`], base64.
pub const SALT: &str = "c2FsdHNhbHRzYWx0c2FsdA==";

#[derive(Debug, thiserror::Error)]
pub enum MemoryError {
    #[error("document not found")]
    NotFound,
    #[error("document update conflict")]
    Conflict,
    #[error("backend unavailable")]
    Unavailable,
    #[error("unauthorized")]
    Unauthorized,
}

#[derive(Default)]
struct State {
    docs: HashMap<String, Value>,
    /// Latest change sequence per document, and whether it was a deletion.
    changes: HashMap<String, (u64, bool)>,
    seq: u64,
    revs: u64,
    settings: Option<RemoteSettings>,
    unavailable: bool,
    unauthorized: bool,
    feed_paused: bool,
    writes: usize,
}

/// A shared in-memory database; clones see the same documents.
#[derive(Clone)]
pub struct MemoryBackend {
    state: Arc<Mutex<State>>,
    notify: Arc<Notify>,
}

impl MemoryBackend {
    fn with_tweaks(encrypt: bool) -> Self {
        let backend = Self {
            state: Default::default(),
            notify: Default::default(),
        };
        backend.state().settings = Some(RemoteSettings {
            pbkdf2salt: SALT.into(),
            protocol_version: Some(2),
            tweak_values: TweakValues {
                encrypt: Some(encrypt),
                use_path_obfuscation: Some(encrypt),
                hash_alg: "xxhash64".into(),
                chunk_splitter_version: "v3-rabin-karp".into(),
                ..Default::default()
            },
        });
        backend
    }

    /// A vault without encryption or path obfuscation.
    pub fn plaintext() -> Self {
        Self::with_tweaks(false)
    }

    /// A vault with end-to-end encryption and path obfuscation.
    pub fn encrypted() -> Self {
        Self::with_tweaks(true)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes every request fail as if the server were down.
    pub fn set_unavailable(&self, down: bool) {
        self.state().unavailable = down;
    }

    /// Makes every request fail as if the credentials were wrong.
    pub fn set_unauthorized(&self, refused: bool) {
        self.state().unauthorized = refused;
    }

    /// Holds back the changes feed: while paused, it reports nothing new.
    pub fn pause_feed(&self, paused: bool) {
        self.state().feed_paused = paused;
        self.notify.notify_waiters();
    }

    /// Successful document writes so far.
    pub fn writes(&self) -> usize {
        self.state().writes
    }

    pub fn document(&self, id: &str) -> Option<Value> {
        self.state().docs.get(id).cloned()
    }

    /// Sets LiveSync's soft-delete flag on a note document, as Obsidian does
    /// when a note is deleted.
    pub fn soft_delete(&self, id: &str) {
        let mut state = self.state();
        let Some(mut doc) = state.docs.get(id).cloned() else {
            return;
        };
        doc["deleted"] = true.into();
        doc["data"] = "".into();
        Self::store(&mut state, id, doc);
        drop(state);
        self.notify.notify_waiters();
    }

    /// Records the same document again in the feed, unchanged, as CouchDB
    /// may after a restart or failover.
    pub fn redeliver(&self, id: &str) {
        let mut state = self.state();
        state.seq += 1;
        let seq = state.seq;
        let deleted = !state.docs.contains_key(id);
        state.changes.insert(id.into(), (seq, deleted));
        drop(state);
        self.notify.notify_waiters();
    }

    fn store(state: &mut State, id: &str, mut doc: Value) {
        state.revs += 1;
        state.seq += 1;
        doc["_id"] = id.into();
        doc["_rev"] = format!("{}-mem", state.revs).into();
        let seq = state.seq;
        state.changes.insert(id.into(), (seq, false));
        state.docs.insert(id.into(), doc);
        state.writes += 1;
    }

    fn check(state: &State) -> Result<(), MemoryError> {
        if state.unauthorized {
            Err(MemoryError::Unauthorized)
        } else if state.unavailable {
            Err(MemoryError::Unavailable)
        } else {
            Ok(())
        }
    }

    fn page(state: &State, since: u64, limit: Option<usize>) -> ChangesPage {
        let mut rows: Vec<(u64, &String, bool)> = state
            .changes
            .iter()
            .filter(|(_, (seq, _))| *seq > since)
            .map(|(id, (seq, deleted))| (*seq, id, *deleted))
            .collect();
        rows.sort();
        if let Some(limit) = limit {
            rows.truncate(limit);
        }
        let last_seq = rows.last().map_or(since, |r| r.0);
        ChangesPage {
            results: rows
                .into_iter()
                .map(|(_, id, deleted)| Change {
                    id: id.clone(),
                    deleted,
                })
                .collect(),
            last_seq: last_seq.to_string(),
        }
    }
}

#[async_trait]
impl SyncBackend for MemoryBackend {
    type Error = MemoryError;

    fn is_not_found(error: &MemoryError) -> bool {
        matches!(error, MemoryError::NotFound)
    }

    fn is_conflict(error: &MemoryError) -> bool {
        matches!(error, MemoryError::Conflict)
    }

    fn is_unauthorized(error: &MemoryError) -> bool {
        matches!(error, MemoryError::Unauthorized)
    }

    async fn get_remote_settings(&self) -> Result<RemoteSettings, MemoryError> {
        let state = self.state();
        Self::check(&state)?;
        state.settings.clone().ok_or(MemoryError::NotFound)
    }

    async fn list_note_documents(&self) -> Result<Vec<Value>, MemoryError> {
        let state = self.state();
        Self::check(&state)?;
        Ok(state
            .docs
            .values()
            .filter(|doc| {
                matches!(doc["type"].as_str(), Some("newnote" | "plain"))
                    && doc["deleted"].as_bool() != Some(true)
            })
            .cloned()
            .collect())
    }

    async fn get_document(&self, id: &str) -> Result<Value, MemoryError> {
        let state = self.state();
        Self::check(&state)?;
        state.docs.get(id).cloned().ok_or(MemoryError::NotFound)
    }

    async fn bulk_get_documents(
        &self,
        ids: &[String],
    ) -> Result<HashMap<String, Value>, MemoryError> {
        let state = self.state();
        Self::check(&state)?;
        Ok(ids
            .iter()
            .filter_map(|id| state.docs.get(id).map(|doc| (id.clone(), doc.clone())))
            .collect())
    }

    async fn put_document(
        &self,
        id: &str,
        rev: Option<&str>,
        doc: Value,
    ) -> Result<(), MemoryError> {
        let mut state = self.state();
        Self::check(&state)?;
        let current = state.docs.get(id).and_then(|d| d["_rev"].as_str());
        if current != rev {
            return Err(MemoryError::Conflict);
        }
        Self::store(&mut state, id, doc);
        drop(state);
        self.notify.notify_waiters();
        Ok(())
    }

    async fn get_document_rev(&self, id: &str) -> Result<Option<String>, MemoryError> {
        let state = self.state();
        Self::check(&state)?;
        Ok(state
            .docs
            .get(id)
            .and_then(|d| d["_rev"].as_str().map(str::to_owned)))
    }

    async fn delete_document(&self, id: &str) -> Result<Option<String>, MemoryError> {
        let mut state = self.state();
        Self::check(&state)?;
        let Some(doc) = state.docs.remove(id) else {
            return Ok(None);
        };
        state.seq += 1;
        let seq = state.seq;
        state.changes.insert(id.into(), (seq, true));
        drop(state);
        self.notify.notify_waiters();
        Ok(doc["_rev"].as_str().map(str::to_owned))
    }

    async fn changes(
        &self,
        since: &str,
        longpoll: Option<Duration>,
        limit: Option<usize>,
    ) -> Result<ChangesPage, MemoryError> {
        let notified = self.notify.notified();
        let since = {
            let state = self.state();
            Self::check(&state)?;
            let since = if since == "now" {
                state.seq
            } else {
                since.parse().unwrap_or(0)
            };
            let page = Self::page(&state, since, limit);
            if !state.feed_paused && (!page.results.is_empty() || longpoll.is_none()) {
                return Ok(page);
            }
            since
        };
        if let Some(wait) = longpoll {
            let _ = tokio::time::timeout(wait, notified).await;
        }
        let state = self.state();
        Self::check(&state)?;
        if state.feed_paused {
            return Ok(Self::page(&State::default(), since, None));
        }
        Ok(Self::page(&state, since, limit))
    }
}
