//! The background task: the first load of every note, then the changes feed.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use livesync_core::{LiveSyncNote, NoteDocument, SyncBackend};
use tracing::{debug, info, warn};

use crate::mirror::Mirror;
use crate::paths::is_note_path;
use crate::Shared;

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
/// The feed's wait while documents are queued for another decode attempt.
const RETRY_POLL: Duration = Duration::from_secs(2);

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

pub(crate) async fn run<B: SyncBackend + 'static>(shared: Arc<Shared<B>>) {
    let mut backoff = Backoff::new();
    let mut since = loop {
        match initial_load(&shared).await {
            Ok(since) => break since,
            Err(error) => {
                warn!(%error, "loading the vault failed; retrying");
                backoff.wait().await;
            }
        }
    };
    shared.ready.send_replace(true);
    backoff.reset();
    let mut retries: HashMap<String, u32> = HashMap::new();
    loop {
        let wait = if retries.is_empty() {
            shared.options.longpoll_timeout
        } else {
            RETRY_POLL
        };
        let page = match shared
            .client
            .backend()
            .changes(&since, Some(wait), Some(FEED_LIMIT))
            .await
        {
            Ok(page) => page,
            Err(error) => {
                warn!(%error, "the vault changes feed failed; retrying");
                backoff.wait().await;
                continue;
            }
        };
        let mut removed = Vec::new();
        let mut fetch: Vec<String> = retries.keys().cloned().collect();
        for change in page.results {
            if change.deleted {
                retries.remove(&change.id);
                removed.push(change.id);
            } else if is_note_id(&change.id) && !fetch.contains(&change.id) {
                fetch.push(change.id);
            }
        }
        match refresh(&shared, &fetch, &mut retries).await {
            Ok(()) => {
                let mut mirror = shared.write();
                for id in &removed {
                    mirror.remove_id(id);
                }
                drop(mirror);
                since = page.last_seq;
                backoff.reset();
            }
            Err(error) => {
                warn!(%error, "applying vault changes failed; retrying");
                backoff.wait().await;
            }
        }
    }
}

/// Whether a changed document could be a note: not a chunk, design,
/// local or other internal document.
fn is_note_id(id: &str) -> bool {
    !id.starts_with('_') && !LiveSyncNote::is_chunk(id) && !LiveSyncNote::is_internal(id)
}

/// Fetches the documents `ids` and applies them to the mirror. A document
/// that is gone leaves the mirror; one that fails to decode is queued in
/// `retries`, which also clears for each that succeeds.
async fn refresh<B: SyncBackend>(
    shared: &Shared<B>,
    ids: &[String],
    retries: &mut HashMap<String, u32>,
) -> Result<(), BoxError> {
    for batch in ids.chunks(shared.options.load_batch.max(1)) {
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
            retries.remove(&id);
            mirror.remove_id(&id);
        }
        for ((id, _), result) in present.into_iter().zip(decoded) {
            match result {
                Ok(Some(doc)) => {
                    retries.remove(&id);
                    mirror.apply(doc);
                }
                Ok(None) => {
                    retries.remove(&id);
                    mirror.remove_id(&id);
                }
                Err(error) => {
                    let attempts = retries.entry(id.clone()).or_insert(0);
                    *attempts += 1;
                    if *attempts > DECODE_RETRIES {
                        warn!(doc_id = %id, %error, "giving up on a vault document that does not decode");
                        retries.remove(&id);
                    } else {
                        debug!(doc_id = %id, %error, "vault document did not decode; will retry");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Loads every note into a fresh mirror and returns the feed sequence to
/// follow from. The sequence is taken first, so a change made during the
/// load is applied again by the feed rather than missed.
async fn initial_load<B: SyncBackend>(shared: &Shared<B>) -> Result<String, BoxError> {
    let started = Instant::now();
    let backend = shared.client.backend();
    let since = backend.changes("now", None, None).await?.last_seq;
    let docs = backend.list_note_documents().await?;
    let total = docs.len();
    info!(documents = total, "loading vault notes");
    let size = shared.options.load_batch.max(1);
    let mut rest = docs.into_iter();
    let batches = std::iter::from_fn(move || {
        let batch: Vec<_> = rest.by_ref().take(size).collect();
        (!batch.is_empty()).then_some(batch)
    });
    let mut results = stream::iter(batches)
        .map(|batch| async move { decode_batch(shared, &batch).await })
        .buffer_unordered(shared.options.load_concurrency.max(1));
    let mut mirror = Mirror::default();
    let (mut done, mut failed) = (0, 0);
    let mut last_report = Instant::now();
    while let Some(batch) = results.next().await {
        let batch = batch?;
        done += batch.len();
        for result in batch {
            match result {
                Ok(Some(doc)) => mirror.apply(doc),
                Ok(None) => {}
                Err(error) => {
                    failed += 1;
                    debug!(%error, "vault document did not decode");
                }
            }
        }
        if last_report.elapsed() >= Duration::from_secs(2) {
            info!(done, total, "loading vault notes");
            last_report = Instant::now();
        }
    }
    drop(results);
    if failed > 0 {
        warn!(failed, "vault documents that did not decode were left out");
    }
    info!(
        notes = mirror.len(),
        elapsed = ?started.elapsed(),
        "vault notes loaded"
    );
    *shared.write() = mirror;
    Ok(since)
}

async fn decode_batch<B: SyncBackend>(
    shared: &Shared<B>,
    batch: &[serde_json::Value],
) -> Result<Vec<livesync_core::Result<Option<NoteDocument>>>, BoxError> {
    let mut attempt = 1;
    loop {
        match shared
            .client
            .decode_note_documents(batch, &is_note_path)
            .await
        {
            Ok(decoded) => return Ok(decoded),
            Err(error) if attempt < BATCH_ATTEMPTS => {
                debug!(%error, attempt, "vault batch failed; retrying");
                tokio::time::sleep(BACKOFF_START * attempt).await;
                attempt += 1;
            }
            Err(error) => return Err(error.into()),
        }
    }
}
