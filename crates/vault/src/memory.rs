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
    #[error("forbidden")]
    Forbidden,
    /// The write was sent and no answer came: it may or may not be stored.
    #[error("no response")]
    ResponseLost,
}

/// A change made to a document before it is stored.
type Tamper = Box<dyn FnOnce(&mut Value) + Send>;

#[derive(Default)]
struct State {
    docs: HashMap<String, Value>,
    /// Latest change sequence per document, and whether it was a deletion.
    changes: HashMap<String, (u64, bool, Option<String>)>,
    seq: u64,
    revs: u64,
    settings: Option<RemoteSettings>,
    unavailable: bool,
    unauthorized: bool,
    feed_paused: bool,
    writes: usize,
    id_listings: usize,
    bodies_listed: usize,
    /// Note-document writes still to be stored and then answered with
    /// `Unavailable`, as when a response is lost.
    lose_responses: usize,
    /// Once a note-document write's response is lost, every later request
    /// is refused as unauthorized.
    refuse_after_lost: bool,
    /// The next bulk fetch reads the documents, then waits for
    /// [`MemoryBackend::release_bulk_get`] before answering.
    hold_bulk_get: bool,
    bulk_get_held: bool,
    /// Documents the next bulk fetch leaves out, as if deleted meanwhile.
    hide_in_bulk_get: Vec<String>,
    /// Every request is refused with `Forbidden`.
    forbidden: bool,
    /// Document writes are refused with `Forbidden`.
    writes_forbidden: bool,
    /// The next settings read waits for [`MemoryBackend::release_settings_read`].
    hold_settings: bool,
    settings_held: bool,
    /// The next note-document write is stored, then waits for
    /// [`MemoryBackend::release_put`] before answering.
    hold_put: bool,
    put_held: bool,
    /// Reads of each document (single and bulk).
    fetches: HashMap<String, usize>,
    /// Changes the next note document before it is stored, as a server
    /// that stores something other than what it was sent would.
    tamper_put: Option<Tamper>,
    /// Other live leaf revisions per document, reported as `_conflicts`.
    conflicts: HashMap<String, Vec<String>>,
    /// The next note-document write is answered with `ResponseLost` and
    /// stored only on [`MemoryBackend::apply_deferred_put`].
    defer_put: bool,
    /// The next chunk write is stored and answered with `ResponseLost`.
    lose_chunk_response: bool,
    /// The next note-document write is stored and answered without a
    /// revision.
    answer_without_rev: bool,
    deferred: Option<(String, Value)>,
}

/// A shared in-memory database; clones see the same documents.
#[derive(Clone)]
pub struct MemoryBackend {
    state: Arc<Mutex<State>>,
    notify: Arc<Notify>,
    release: Arc<Notify>,
    release_settings: Arc<Notify>,
    release_put: Arc<Notify>,
}

impl MemoryBackend {
    fn with_tweaks(encrypt: bool) -> Self {
        let backend = Self {
            state: Default::default(),
            notify: Default::default(),
            release: Default::default(),
            release_settings: Default::default(),
            release_put: Default::default(),
        };
        backend.state().settings = Some(RemoteSettings {
            pbkdf2salt: SALT.into(),
            protocol_version: Some(2),
            locked: false,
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

    /// [`Self::encrypted`] holding LiveSync's `syncinfo` document for
    /// `passphrase`, which proves a passphrase in a vault without notes.
    pub fn encrypted_for(passphrase: &str) -> Self {
        let backend = Self::encrypted();
        backend.add_syncinfo(passphrase);
        backend
    }

    /// Stores a `syncinfo` document encrypted with `passphrase`, as
    /// LiveSync's negotiation does.
    pub fn add_syncinfo(&self, passphrase: &str) {
        use base64::Engine;
        let salt = base64::engine::general_purpose::STANDARD
            .decode(SALT)
            .expect("salt");
        let crypto = livesync_core::LiveSyncCrypto::new(passphrase, &salt).expect("crypto");
        let doc = serde_json::json!({
            "type": "syncinfo",
            "data": crypto.encrypt("abcdefghijklmnopqrstuvwxyzABCD").expect("encrypt"),
            "e_": true,
        });
        Self::store(&mut self.state(), "syncinfo", doc);
    }

    /// Makes every request fail as CouchDB's 403 does.
    pub fn set_forbidden(&self, refused: bool) {
        self.state().forbidden = refused;
    }

    /// Makes document writes fail as CouchDB's 403 does when a validation
    /// function refuses them.
    pub fn forbid_writes(&self, refused: bool) {
        self.state().writes_forbidden = refused;
    }

    /// Makes the next settings read wait for [`Self::release_settings_read`].
    pub fn hold_next_settings_read(&self) {
        self.state().hold_settings = true;
    }

    pub fn settings_read_held(&self) -> bool {
        self.state().settings_held
    }

    pub fn release_settings_read(&self) {
        self.state().settings_held = false;
        self.release_settings.notify_waiters();
    }

    /// Makes the next bulk fetch leave `id` out, as if it were deleted
    /// between the request and the read.
    pub fn hide_in_next_bulk_get(&self, id: &str) {
        self.state().hide_in_bulk_get.push(id.into());
    }

    /// Makes the next note-document write store the note and then wait for
    /// [`Self::release_put`] before answering.
    pub fn hold_next_put(&self) {
        self.state().hold_put = true;
    }

    pub fn put_held(&self) -> bool {
        self.state().put_held
    }

    pub fn release_put(&self) {
        self.state().put_held = false;
        self.release_put.notify_waiters();
    }

    /// How often document `id` has been read, singly or in bulk.
    pub fn fetches(&self, id: &str) -> usize {
        self.state().fetches.get(id).copied().unwrap_or(0)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sets the `encrypt` flag of the remote settings; `None` leaves it out,
    /// as older LiveSync versions do.
    pub fn set_encrypt_setting(&self, encrypt: Option<bool>) {
        if let Some(settings) = self.state().settings.as_mut() {
            settings.tweak_values.encrypt = encrypt;
            settings.tweak_values.use_path_obfuscation = encrypt;
        }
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
    /// Changes everything the backend reports as remote settings.
    pub fn edit_settings(&self, change: impl FnOnce(&mut RemoteSettings)) {
        if let Some(settings) = self.state().settings.as_mut() {
            change(settings);
        }
    }

    /// Changes the vault settings the backend reports.
    pub fn edit_tweaks(&self, change: impl FnOnce(&mut TweakValues)) {
        if let Some(settings) = self.state().settings.as_mut() {
            change(&mut settings.tweak_values);
        }
    }

    /// Changes the next note document written (not a chunk) with `change`
    /// before storing it.
    /// Gives document `id` another live leaf revision `rev`, as when two
    /// devices changed it before either saw the other's change. The current
    /// document stays the winner.
    pub fn add_conflict(&self, id: &str, rev: &str) {
        self.state()
            .conflicts
            .entry(id.into())
            .or_default()
            .push(rev.into());
    }

    /// Stores the next chunk write and answers it with `ResponseLost`, as
    /// when the connection drops after the request was sent.
    pub fn lose_next_chunk_response(&self) {
        self.state().lose_chunk_response = true;
    }

    /// Stores the next note-document write and answers it without a
    /// revision.
    pub fn answer_next_put_without_revision(&self) {
        self.state().answer_without_rev = true;
    }

    /// Answers the next note-document write with `ResponseLost` without
    /// storing it, as when it is still on its way; see
    /// [`Self::apply_deferred_put`].
    pub fn defer_next_put(&self) {
        self.state().defer_put = true;
    }

    /// Stores the write held back by [`Self::defer_next_put`], if its base
    /// revision is still current. Returns whether it was stored.
    pub fn apply_deferred_put(&self) -> bool {
        let stored = {
            let mut state = self.state();
            match state.deferred.take() {
                Some((id, doc)) => {
                    let base = doc["_rev"].as_str().map(str::to_owned);
                    let current = state
                        .docs
                        .get(&id)
                        .and_then(|d| d["_rev"].as_str())
                        .map(str::to_owned);
                    if base == current {
                        Self::store(&mut state, &id, doc);
                        true
                    } else {
                        false
                    }
                }
                None => false,
            }
        };
        self.notify.notify_waiters();
        stored
    }

    pub fn tamper_next_put(&self, change: impl FnOnce(&mut Value) + Send + 'static) {
        self.state().tamper_put = Some(Box::new(change));
    }

    /// Stores the next `n` note-document writes but answers each with
    /// `Unavailable`, as if the response were lost.
    pub fn lose_write_responses(&self, n: usize) {
        self.state().lose_responses = n;
    }

    /// After the next note-document write whose response is lost (see
    /// [`Self::lose_write_responses`]), refuses every request as
    /// unauthorized, as when the password changes right after a write.
    pub fn refuse_credentials_after_lost_write(&self) {
        self.state().refuse_after_lost = true;
    }

    /// Makes the next bulk fetch read its documents and then wait, until
    /// [`Self::release_bulk_get`], before answering with what it read.
    pub fn hold_next_bulk_get(&self) {
        self.state().hold_bulk_get = true;
    }

    /// Whether a bulk fetch is waiting (see [`Self::hold_next_bulk_get`]).
    pub fn bulk_get_held(&self) -> bool {
        self.state().bulk_get_held
    }

    pub fn release_bulk_get(&self) {
        self.state().bulk_get_held = false;
        self.release.notify_waiters();
    }

    pub fn writes(&self) -> usize {
        self.state().writes
    }

    /// Calls to `list_document_ids` and to `list_note_documents` (which
    /// returns every note with its body) so far.
    pub fn listings(&self) -> (usize, usize) {
        let state = self.state();
        (state.id_listings, state.bodies_listed)
    }

    /// Replaces a stored document as it is, keeping the revision it carries.
    pub fn replace_document(&self, id: &str, doc: Value) {
        self.state().docs.insert(id.into(), doc);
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
        let rev = state
            .docs
            .get(id)
            .and_then(|d| d["_rev"].as_str())
            .map(str::to_owned);
        state.changes.insert(id.into(), (seq, deleted, rev));
        drop(state);
        self.notify.notify_waiters();
    }

    /// Stores `doc` under a new revision, one generation past the current
    /// one as in CouchDB, and returns that revision.
    fn store(state: &mut State, id: &str, mut doc: Value) -> String {
        let generation = state
            .docs
            .get(id)
            .and_then(|d| d["_rev"].as_str())
            .and_then(|r| r.split_once('-'))
            .and_then(|(n, _)| n.parse::<u64>().ok())
            .unwrap_or(0);
        state.revs += 1;
        state.seq += 1;
        let rev = format!("{}-{:08}", generation + 1, state.revs);
        doc["_id"] = id.into();
        doc["_rev"] = rev.clone().into();
        let seq = state.seq;
        state
            .changes
            .insert(id.into(), (seq, false, Some(rev.clone())));
        state.docs.insert(id.into(), doc);
        state.writes += 1;
        rev
    }

    fn check(state: &State) -> Result<(), MemoryError> {
        if state.unauthorized {
            Err(MemoryError::Unauthorized)
        } else if state.forbidden {
            Err(MemoryError::Forbidden)
        } else if state.unavailable {
            Err(MemoryError::Unavailable)
        } else {
            Ok(())
        }
    }

    fn page(state: &State, since: u64, limit: Option<usize>) -> ChangesPage {
        let mut rows: Vec<(u64, &String, bool, &Option<String>)> = state
            .changes
            .iter()
            .filter(|(_, (seq, _, _))| *seq > since)
            .map(|(id, (seq, deleted, rev))| (*seq, id, *deleted, rev))
            .collect();
        rows.sort();
        if let Some(limit) = limit {
            rows.truncate(limit);
        }
        let last_seq = rows.last().map_or(since, |r| r.0);
        ChangesPage {
            results: rows
                .into_iter()
                .map(|(_, id, deleted, rev)| Change {
                    id: id.clone(),
                    deleted,
                    rev: rev.clone(),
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

    fn is_forbidden(error: &MemoryError) -> bool {
        matches!(error, MemoryError::Forbidden)
    }

    fn may_have_landed(error: &MemoryError) -> bool {
        matches!(error, MemoryError::ResponseLost)
    }

    async fn get_remote_settings(&self) -> Result<RemoteSettings, MemoryError> {
        let released = {
            let mut state = self.state();
            Self::check(&state)?;
            state.hold_settings.then(|| {
                state.hold_settings = false;
                state.settings_held = true;
                self.release_settings.notified()
            })
        };
        if let Some(released) = released {
            released.await;
        }
        let state = self.state();
        Self::check(&state)?;
        state.settings.clone().ok_or(MemoryError::NotFound)
    }

    async fn list_note_documents(&self) -> Result<Vec<Value>, MemoryError> {
        let mut state = self.state();
        Self::check(&state)?;
        state.bodies_listed += 1;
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
        let mut state = self.state();
        Self::check(&state)?;
        *state.fetches.entry(id.into()).or_default() += 1;
        state.docs.get(id).cloned().ok_or(MemoryError::NotFound)
    }

    async fn get_document_with_conflicts(&self, id: &str) -> Result<Value, MemoryError> {
        let mut doc = self.get_document(id).await?;
        if let Some(revs) = self.state().conflicts.get(id).filter(|r| !r.is_empty()) {
            doc["_conflicts"] = serde_json::json!(revs);
        }
        Ok(doc)
    }

    async fn bulk_get_documents(
        &self,
        ids: &[String],
    ) -> Result<HashMap<String, Value>, MemoryError> {
        let (found, released) = {
            let mut state = self.state();
            Self::check(&state)?;
            for id in ids {
                *state.fetches.entry(id.clone()).or_default() += 1;
            }
            let hidden = std::mem::take(&mut state.hide_in_bulk_get);
            let found: HashMap<String, Value> = ids
                .iter()
                .filter(|id| !hidden.contains(id))
                .filter_map(|id| state.docs.get(id).map(|doc| (id.clone(), doc.clone())))
                .collect();
            let released = state.hold_bulk_get.then(|| {
                state.hold_bulk_get = false;
                state.bulk_get_held = true;
                self.release.notified()
            });
            (found, released)
        };
        if let Some(released) = released {
            released.await;
        }
        Ok(found)
    }

    async fn put_document(
        &self,
        id: &str,
        rev: Option<&str>,
        doc: Value,
    ) -> Result<(), MemoryError> {
        self.put_document_rev(id, rev, doc).await.map(drop)
    }

    async fn put_document_rev(
        &self,
        id: &str,
        rev: Option<&str>,
        mut doc: Value,
    ) -> Result<Option<String>, MemoryError> {
        let (written, lost, released) = {
            let mut state = self.state();
            Self::check(&state)?;
            if state.writes_forbidden {
                return Err(MemoryError::Forbidden);
            }
            let current = state.docs.get(id).and_then(|d| d["_rev"].as_str());
            if current != rev {
                return Err(MemoryError::Conflict);
            }
            let leaf = doc["type"] == "leaf";
            if !leaf && state.defer_put {
                state.defer_put = false;
                if let Some(rev) = rev {
                    doc["_rev"] = rev.into();
                }
                state.deferred = Some((id.to_owned(), doc));
                return Err(MemoryError::ResponseLost);
            }
            if !leaf {
                if let Some(change) = state.tamper_put.take() {
                    change(&mut doc);
                }
            }
            let written = Self::store(&mut state, id, doc);
            let mut lost = !leaf && state.lose_responses > 0;
            if lost {
                state.lose_responses -= 1;
                if state.refuse_after_lost {
                    state.refuse_after_lost = false;
                    state.unauthorized = true;
                }
            }
            if leaf && state.lose_chunk_response {
                state.lose_chunk_response = false;
                lost = true;
            }
            let written = if !leaf && state.answer_without_rev {
                state.answer_without_rev = false;
                None
            } else {
                Some(written)
            };
            let released = (!leaf && state.hold_put).then(|| {
                state.hold_put = false;
                state.put_held = true;
                self.release_put.notified()
            });
            (written, lost, released)
        };
        self.notify.notify_waiters();
        if let Some(released) = released {
            released.await;
        }
        if lost {
            return Err(MemoryError::ResponseLost);
        }
        Ok(written)
    }

    async fn list_document_ids(
        &self,
        start: Option<&str>,
        end: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, MemoryError> {
        let mut state = self.state();
        Self::check(&state)?;
        state.id_listings += 1;
        let mut ids: Vec<String> = state
            .docs
            .keys()
            .filter(|id| start.is_none_or(|k| id.as_str() >= k))
            .filter(|id| end.is_none_or(|k| id.as_str() <= k))
            .cloned()
            .collect();
        ids.sort();
        ids.truncate(limit);
        Ok(ids)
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
        state.revs += 1;
        let seq = state.seq;
        let generation = doc["_rev"]
            .as_str()
            .and_then(|r| r.split_once('-'))
            .and_then(|(n, _)| n.parse::<u64>().ok())
            .unwrap_or(0);
        let tombstone = format!("{}-{:08}", generation + 1, state.revs);
        state
            .changes
            .insert(id.into(), (seq, true, Some(tombstone)));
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
