//! The background task: the first load of every note, then the changes feed.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use futures_util::stream::{self, StreamExt};
use livesync_core::{LiveSyncError, LiveSyncNote, NoteDocument, SyncBackend};
use tracing::{debug, info, warn};

use crate::mirror::{is_note_id, Mirror};
use crate::paths::is_note_path;
use crate::{Shared, VaultState};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const BACKOFF_START: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Attempts at one batch of the first load before the whole load starts over.
const BATCH_ATTEMPTS: u32 = 3;
/// Changes taken per feed request.
const FEED_LIMIT: usize = 500;
/// How often a document that failed to decode is fetched again (a chunk
/// may arrive after the note that lists it) before it is given up on.
const DECODE_RETRIES: u32 = 5;
/// The feed's wait while documents are queued for another attempt.
const RETRY_POLL: Duration = Duration::from_secs(2);
/// Consecutive failed feed rounds after which the vault reports itself
/// stalled (sync keeps retrying).
const STALL_AFTER: u32 = 3;

/// The backend error inside a failure, if there is one.
fn backend_error<B: SyncBackend>(error: &BoxError) -> Option<&B::Error> {
    if let Some(inner) = error.downcast_ref::<B::Error>() {
        return Some(inner);
    }
    match error.downcast_ref::<LiveSyncError>() {
        Some(LiveSyncError::Backend(inner)) => inner.downcast_ref::<B::Error>(),
        _ => None,
    }
}

/// Whether a failure is CouchDB refusing the credentials (a 401).
fn is_unauthorized<B: SyncBackend>(error: &BoxError) -> bool {
    backend_error::<B>(error).is_some_and(B::is_unauthorized)
}

/// Whether a failure is CouchDB refusing one request (a 403).
fn is_forbidden<B: SyncBackend>(error: &BoxError) -> bool {
    backend_error::<B>(error).is_some_and(B::is_forbidden)
}

/// The chunk a note failed to decode for want of, if that was the reason.
fn missing_chunk(error: &LiveSyncError) -> Option<String> {
    match error {
        LiveSyncError::MissingChunk(id) => Some(id.clone()),
        _ => None,
    }
}

/// Note documents that failed to decode. Each is retried on the next few
/// feed rounds (a chunk may arrive just after the note listing it); one
/// that lacked a chunk is fetched again when that chunk changes, and any
/// of them when its own document changes.
#[derive(Default)]
struct Undecoded {
    /// Quick retries left, by document ID.
    quick: HashMap<String, u32>,
    /// Every document that failed its last decode, with the chunk it
    /// lacked, if that was the reason.
    all: HashMap<String, Option<String>>,
}

impl Undecoded {
    fn failed(&mut self, id: &str, missing: Option<String>) {
        let first = !self.all.contains_key(id);
        self.all.insert(id.to_string(), missing);
        if first {
            self.quick.insert(id.to_string(), DECODE_RETRIES);
        } else if let Some(left) = self.quick.get_mut(id) {
            *left -= 1;
            if *left == 0 {
                self.quick.remove(id);
            }
        }
    }

    fn resolved(&mut self, id: &str) {
        self.quick.remove(id);
        self.all.remove(id);
    }

    /// The notes that lacked one of `chunks`.
    fn waiting_for<'a>(&'a self, chunks: &'a HashSet<String>) -> impl Iterator<Item = &'a String> {
        self.all
            .iter()
            .filter(|(_, missing)| missing.as_ref().is_some_and(|c| chunks.contains(c)))
            .map(|(id, _)| id)
    }
}

struct Backoff(Duration);

impl Backoff {
    fn new() -> Self {
        Self(BACKOFF_START)
    }

    async fn wait(&mut self) {
        tokio::time::sleep(self.0).await;
        self.0 = (self.0 * 2).min(BACKOFF_MAX);
    }

    fn reset(&mut self) {
        self.0 = BACKOFF_START;
    }
}

/// Whether a 403 means the login no longer opens the database: an
/// authenticated read of the remote settings is refused too.
async fn refusal_confirmed<B: SyncBackend>(shared: &Shared<B>) -> bool {
    match shared.client.backend().get_remote_settings().await {
        Err(e) => B::is_unauthorized(&e) || B::is_forbidden(&e),
        Ok(_) => false,
    }
}

pub(crate) async fn run<B: SyncBackend + 'static>(shared: Arc<Shared<B>>) {
    let mut backoff = Backoff::new();
    let mut undecoded = Undecoded::default();
    let mut since = loop {
        match initial_load(&shared, &mut undecoded).await {
            Ok(since) => break since,
            Err(error)
                if is_unauthorized::<B>(&error)
                    || (is_forbidden::<B>(&error) && refusal_confirmed(&shared).await) =>
            {
                warn!("CouchDB refused the credentials while loading the vault; sync stopped");
                shared.stop(VaultState::CredentialsRejected);
                return;
            }
            Err(error) => {
                warn!(%error, "loading the vault failed; retrying");
                backoff.wait().await;
            }
        }
    };
    {
        let mut health = shared.health();
        health.state = VaultState::Ready;
        health.last_sync = Some(SystemTime::now());
        health.undecodable = undecoded.all.len();
    }
    shared.ready.send_replace(true);
    backoff.reset();
    let mut failures = 0;
    let mut settings_checked = Instant::now();
    loop {
        if shared.health().state == VaultState::Rebuilt {
            return;
        }
        let wait = if undecoded.quick.is_empty() && !shared.read().has_stale() {
            shared.options.longpoll_timeout
        } else {
            RETRY_POLL
        };
        let feed = shared.observe();
        let round = async {
            let page = shared
                .client
                .backend()
                .changes(&since, Some(wait), Some(FEED_LIMIT))
                .await?;
            let mut removed = Vec::new();
            let mut fetch: HashSet<String> = undecoded.quick.keys().cloned().collect();
            fetch.extend(shared.write().take_stale());
            let mut chunks = HashSet::new();
            for change in page.results {
                if change.deleted {
                    if is_note_id(&change.id) {
                        removed.push(change.id);
                    }
                } else if is_note_id(&change.id) {
                    fetch.insert(change.id);
                } else if LiveSyncNote::is_chunk(&change.id) {
                    chunks.insert(change.id);
                }
            }
            fetch.extend(undecoded.waiting_for(&chunks).cloned());
            for id in &removed {
                fetch.remove(id);
            }
            let fetch: Vec<String> = fetch.into_iter().collect();
            let undecryptable = refresh(&shared, &fetch, &mut undecoded).await?;
            let mut mirror = shared.write();
            for id in removed {
                undecoded.resolved(&id);
                mirror.remove_fetched(&id, feed.since);
            }
            Ok::<_, BoxError>((page.last_seq, undecryptable))
        };
        let result = round.await;
        drop(feed);
        // A write may have stopped sync while this round ran (refused
        // credentials, a rebuild); that stop is final.
        if shared.stopped().is_some() {
            return;
        }
        match result {
            Ok((next, undecryptable)) => {
                since = next;
                failures = 0;
                backoff.reset();
                {
                    let mut health = shared.health();
                    health.state = VaultState::Ready;
                    health.last_sync = Some(SystemTime::now());
                    health.undecodable = undecoded.all.len();
                }
                // A rebuild gives the database a new salt, and notes
                // uploaded after it stop decrypting with this key.
                if undecryptable || settings_checked.elapsed() >= shared.options.settings_recheck {
                    settings_checked = Instant::now();
                    match shared.check_settings_now().await {
                        Err(crate::VaultError::Rebuilt) => return,
                        Err(error) => debug!(%error, "checking the vault's settings failed"),
                        Ok(_) => {}
                    }
                }
            }
            Err(error)
                if is_unauthorized::<B>(&error)
                    || (is_forbidden::<B>(&error) && refusal_confirmed(&shared).await) =>
            {
                warn!("CouchDB refused the credentials while following the vault; sync stopped");
                shared.stop(VaultState::CredentialsRejected);
                return;
            }
            Err(error) => {
                failures += 1;
                warn!(%error, failures, "following vault changes failed; retrying");
                if failures >= STALL_AFTER {
                    shared.health().state = VaultState::Stalled;
                }
                backoff.wait().await;
            }
        }
    }
}

/// Fetches the documents `ids` and applies them to the mirror. A document
/// that is gone leaves the mirror; one that fails to decode is recorded in
/// `undecoded`, and cleared from it once it decodes. Returns whether any
/// failed to decrypt.
async fn refresh<B: SyncBackend>(
    shared: &Shared<B>,
    ids: &[String],
    undecoded: &mut Undecoded,
) -> Result<bool, BoxError> {
    let mut undecryptable = false;
    for batch in ids.chunks(shared.options.load_batch.max(1)) {
        let fetch = shared.observe();
        let mut docs = shared.client.backend().bulk_get_documents(batch).await?;
        let mut present = Vec::new();
        let mut gone = Vec::new();
        for id in batch {
            match docs.remove(id) {
                Some(doc) => present.push((id.clone(), doc)),
                None => gone.push(id.clone()),
            }
        }
        let bodies: Vec<_> = present.iter().map(|(_, doc)| doc.clone()).collect();
        let decoded = shared
            .client
            .decode_note_documents(&bodies, &is_note_path)
            .await?;
        let mut mirror = shared.write();
        for id in gone {
            undecoded.resolved(&id);
            mirror.remove_fetched(&id, fetch.since);
        }
        for ((id, _), result) in present.into_iter().zip(decoded) {
            match result {
                Ok(Some(doc)) => {
                    undecoded.resolved(&id);
                    mirror.apply(doc, fetch.since);
                }
                Ok(None) => {
                    undecoded.resolved(&id);
                    mirror.remove_fetched(&id, fetch.since);
                }
                Err(error) => {
                    debug!(doc_id = %id, %error, "vault document did not decode; will retry");
                    // A winner this key cannot decrypt replaces what the
                    // mirror held, which is then out of date. A note
                    // missing a chunk keeps its previous content readable
                    // until the chunk arrives.
                    if matches!(error, LiveSyncError::Decryption(_)) {
                        undecryptable = true;
                        mirror.remove_fetched(&id, fetch.since);
                    }
                    undecoded.failed(&id, missing_chunk(&error));
                }
            }
        }
        drop(mirror);
        drop(fetch);
    }
    Ok(undecryptable)
}

/// IDs listed per request while enumerating the database.
const ID_PAGE: usize = 1000;

/// The IDs of every document that could be a note, without their bodies.
/// Chunk IDs (`h:…`) are skipped by range, internal ones by prefix.
pub(crate) async fn note_ids<B: SyncBackend>(backend: &B) -> Result<Vec<String>, B::Error> {
    let mut ids = Vec::new();
    for (start, end) in [(None, Some("h:")), (Some("h:\u{fff0}"), None)] {
        let mut from: Option<String> = start.map(str::to_owned);
        loop {
            let page = backend
                .list_document_ids(from.as_deref(), end, ID_PAGE)
                .await?;
            let full = page.len() == ID_PAGE;
            // The next page starts at the first ID after the last one.
            from = page.last().map(|last| format!("{last}\0"));
            ids.extend(page.into_iter().filter(|id| is_note_id(id)));
            if !full {
                break;
            }
        }
    }
    Ok(ids)
}

/// Loads every note into a fresh mirror and returns the feed sequence to
/// follow from. The sequence is taken first, so a change made during the
/// load is applied again by the feed rather than missed. Bodies are fetched
/// in batches of `load_batch` documents, `load_concurrency` at a time.
async fn initial_load<B: SyncBackend>(
    shared: &Shared<B>,
    undecoded: &mut Undecoded,
) -> Result<String, BoxError> {
    let started = Instant::now();
    let backend = shared.client.backend();
    let since = backend.changes("now", None, None).await?.last_seq;
    let ids = note_ids(backend).await?;
    let total = ids.len();
    info!(documents = total, "loading vault notes");
    let size = shared.options.load_batch.max(1);
    let mut results = stream::iter(ids.chunks(size).map(<[String]>::to_vec))
        .map(|batch| async move { load_batch(shared, &batch).await })
        .buffer_unordered(shared.options.load_concurrency.max(1));
    let mut mirror = Mirror::default();
    let mut done = 0;
    let mut failed = Vec::new();
    let mut last_report = Instant::now();
    while let Some(batch) = results.next().await {
        let (ids, batch) = batch?;
        done += batch.len();
        for (id, result) in ids.into_iter().zip(batch) {
            match result {
                Ok(Some(doc)) => {
                    mirror.apply(doc, 0);
                }
                Ok(None) => {}
                Err(error) => {
                    debug!(doc_id = %id, %error, "vault document did not decode");
                    failed.push((id, missing_chunk(&error)));
                }
            }
        }
        if last_report.elapsed() >= Duration::from_secs(2) {
            info!(done, total, "loading vault notes");
            last_report = Instant::now();
        }
    }
    drop(results);
    if !failed.is_empty() {
        warn!(
            failed = failed.len(),
            "vault documents that did not decode were left out; they load when their chunks arrive"
        );
    }
    *undecoded = Undecoded::default();
    for (id, missing) in failed {
        undecoded.failed(&id, missing);
    }
    info!(
        notes = mirror.len(),
        elapsed = ?started.elapsed(),
        "vault notes loaded"
    );
    *shared.write() = mirror;
    Ok(since)
}

/// What one batch of the first load decoded, with the ID of each result.
type Loaded = (
    Vec<String>,
    Vec<livesync_core::Result<Option<NoteDocument>>>,
);

/// Fetches and decodes one batch of documents by ID, retrying a failed
/// request a few times.
async fn load_batch<B: SyncBackend>(
    shared: &Shared<B>,
    ids: &[String],
) -> Result<Loaded, BoxError> {
    let mut attempt = 1;
    loop {
        let fetched = async {
            let docs = shared.client.backend().bulk_get_documents(ids).await?;
            let present: Vec<String> = ids
                .iter()
                .filter(|id| docs.contains_key(*id))
                .cloned()
                .collect();
            let bodies: Vec<_> = present.iter().map(|id| docs[id].clone()).collect();
            let decoded = shared
                .client
                .decode_note_documents(&bodies, &is_note_path)
                .await?;
            Ok::<_, BoxError>((present, decoded))
        };
        match fetched.await {
            Ok(loaded) => return Ok(loaded),
            Err(error) if is_unauthorized::<B>(&error) => return Err(error),
            Err(error) if attempt < BATCH_ATTEMPTS => {
                debug!(%error, attempt, "vault batch failed; retrying");
                tokio::time::sleep(BACKOFF_START * attempt).await;
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}
