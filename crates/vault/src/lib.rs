//! An in-memory, decrypted mirror of an Obsidian vault kept in CouchDB by
//! Self-hosted LiveSync, with search and guarded read and write operations.
//!
//! [`Vault::connect`] checks the credentials, then loads every markdown
//! note in the background and follows CouchDB's changes feed to keep the
//! copy current. Reads are served from memory. Writes go to CouchDB with a
//! condition on the content they were based on, so a change made elsewhere
//! in between fails as a [`VaultError::VersionMismatch`] instead of being
//! overwritten.

mod edit;
mod error;
#[cfg(feature = "test-util")]
pub mod memory;
mod mirror;
mod ops;
mod paths;
mod repair;
mod search;
mod sync;
mod text;

use std::fmt;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use livesync_core::{LiveSyncClient, LiveSyncError, RemoteSettings, SyncBackend};
use livesync_couchdb::CouchDbBackend;
use serde::Serialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub use edit::{ChangeContext, Edit};
pub use error::{Result, VaultError};
pub use ops::{
    AppendResult, EditResult, HeadingEntry, ListEntry, ListPage, ListSort, NoteStamp, Outline,
    ReadResult, SearchHit, SearchResults, WriteResult,
};
pub use repair::{LegacyNote, RepairOutcome, SkipReason};
pub use search::Snippet;

/// The largest note a write may produce.
pub const MAX_NOTE_BYTES: usize = 256 * 1024;

/// How long a check of the vault's remote settings (rebuild lock,
/// encryption salt) is trusted before a write checks again.
pub const SETTINGS_RECHECK: Duration = Duration::from_secs(30);

/// How the mirror loads and follows the vault.
#[derive(Debug, Clone)]
pub struct VaultOptions {
    /// How long an operation called before the first load finished waits
    /// for it before failing with [`VaultError::NotReady`]. Override per
    /// handle with [`Vault::with_ready_timeout`].
    pub ready_timeout: Duration,
    /// Batches of the initial load decoded at the same time.
    pub load_concurrency: usize,
    /// Note documents per batch; each batch fetches its chunks in one request.
    pub load_batch: usize,
    /// How long one changes request waits for a change.
    pub longpoll_timeout: Duration,
    /// How long a check of the remote settings is trusted before a write
    /// checks again, and how often sync checks them for a rebuild (default
    /// [`SETTINGS_RECHECK`]). Every write also checks them right before
    /// its note document, whatever this says.
    pub settings_recheck: Duration,
}

impl Default for VaultOptions {
    fn default() -> Self {
        Self {
            ready_timeout: Duration::from_secs(20),
            load_concurrency: 4,
            load_batch: 100,
            longpoll_timeout: Duration::from_secs(60),
            settings_recheck: SETTINGS_RECHECK,
        }
    }
}

/// Where the vault lives; fixed in the server's configuration.
#[derive(Debug, Clone)]
pub struct VaultConfig {
    pub couchdb_url: String,
    pub database: String,
    pub options: VaultOptions,
}

impl VaultConfig {
    pub fn new(couchdb_url: impl Into<String>, database: impl Into<String>) -> Self {
        Self {
            couchdb_url: couchdb_url.into(),
            database: database.into(),
            options: VaultOptions::default(),
        }
    }
}

/// What the user signs in with. `Debug` shows only the username.
#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    /// The LiveSync end-to-end encryption passphrase, for an encrypted vault.
    pub passphrase: Option<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// What the background sync is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultState {
    /// The first load has not finished.
    Loading,
    /// Loaded and following changes.
    Ready,
    /// CouchDB refused the credentials while following changes. Sync has
    /// stopped and every operation fails with
    /// [`VaultError::CredentialsRejected`]; signing in again starts a new
    /// mirror.
    CredentialsRejected,
    /// The last several attempts to follow changes failed; the mirror may
    /// be out of date. Sync keeps retrying.
    Stalled,
    /// The vault's database was rebuilt by a LiveSync device since this
    /// mirror opened it (its encryption salt changed). Sync has stopped,
    /// nothing is served from the old mirror, and every operation fails
    /// with [`VaultError::Rebuilt`]; signing in again starts a new mirror.
    Rebuilt,
}

/// The mirror's health, for the server to report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultStatus {
    pub state: VaultState,
    pub notes: usize,
    /// When a changes request last succeeded (RFC 3339), if one has.
    pub last_sync: Option<String>,
    /// Note documents that could not be decoded (a missing chunk, a
    /// corrupt document, another key). Each is fetched again when its own
    /// document changes, or the chunk it lacked arrives.
    pub undecodable_notes: usize,
    /// Why writes are refused, when they are (see [`VaultError::ReadOnly`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<String>,
}

/// Health as the sync task records it.
#[derive(Debug)]
pub(crate) struct Health {
    pub state: VaultState,
    pub last_sync: Option<SystemTime>,
    pub undecodable: usize,
}

/// State shared by every handle and the background sync task.
pub(crate) struct Shared<B: SyncBackend> {
    pub client: LiveSyncClient<B>,
    pub mirror: RwLock<Mirror>,
    pub ready: watch::Sender<bool>,
    pub options: VaultOptions,
    pub health: Mutex<Health>,
    /// Set when the vault's settings are not ones this crate writes
    /// correctly; writes then fail with this reason.
    pub read_only: Option<String>,
    /// Whether the connection was opened with a passphrase.
    pub encrypted: bool,
    /// The encryption salt the connection's key was derived from.
    pub salt: String,
    /// The last check of the remote settings: when, and why writes are
    /// refused (`None` when they are allowed).
    pub settings_check: Mutex<Option<(Instant, Option<String>)>>,
    /// Searches allowed to scan the mirror at once.
    pub scans: tokio::sync::Semaphore,
}

/// Searches that may scan the mirror at the same time; more wait.
pub(crate) const CONCURRENT_SCANS: usize = 2;

/// An observation of the database (see [`Mirror`]), from before its
/// information is obtained until it is applied; ended when dropped.
pub(crate) struct Observation<'a> {
    mirror: &'a RwLock<Mirror>,
    pub since: u64,
}

impl Drop for Observation<'_> {
    fn drop(&mut self) {
        self.mirror
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .end(self.since);
    }
}

use mirror::Mirror;

impl<B: SyncBackend> Shared<B> {
    pub fn read(&self) -> std::sync::RwLockReadGuard<'_, Mirror> {
        self.mirror
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn write(&self) -> std::sync::RwLockWriteGuard<'_, Mirror> {
        self.mirror
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Why the remote settings, as last checked, rule out writing.
    pub fn remote_read_only(&self) -> Option<String> {
        self.settings_check
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .and_then(|(_, reason)| reason.clone())
    }

    pub fn health(&self) -> std::sync::MutexGuard<'_, Health> {
        self.health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Why sync has stopped for good, if it has.
    pub fn stopped(&self) -> Option<VaultError> {
        match self.health().state {
            VaultState::CredentialsRejected => Some(VaultError::CredentialsRejected),
            VaultState::Rebuilt => Some(VaultError::Rebuilt),
            _ => None,
        }
    }

    /// Records that sync has stopped in `state` and wakes everyone waiting
    /// for the first load.
    pub fn stop(&self, state: VaultState) {
        self.health().state = state;
        self.ready.send_modify(|_| {});
    }

    /// Begins an observation of the database (see [`Mirror`]).
    pub fn observe(&self) -> Observation<'_> {
        let since = self.write().begin();
        Observation {
            mirror: &self.mirror,
            since,
        }
    }

    /// Records that the database was rebuilt since this connection opened
    /// it: sync stops and every operation fails with [`VaultError::Rebuilt`].
    pub fn mark_rebuilt(&self) {
        if self.health().state != VaultState::Rebuilt {
            tracing::warn!("the vault's database was rebuilt; this connection stops");
            self.stop(VaultState::Rebuilt);
        }
    }

    /// Whether `settings` show the database rebuilt since this connection
    /// opened it: its encryption salt changed.
    pub fn is_rebuilt(&self, settings: &RemoteSettings) -> bool {
        self.encrypted && settings.pbkdf2salt != self.salt
    }

    /// Reads the remote settings now and records the outcome: the rebuilt
    /// state, or why writes are refused.
    pub async fn check_settings_now(&self) -> Result<Option<String>> {
        let settings = self
            .client
            .backend()
            .get_remote_settings()
            .await
            .map_err(|e| backend_error::<B>(&e))?;
        if self.is_rebuilt(&settings) {
            self.mark_rebuilt();
            return Err(VaultError::Rebuilt);
        }
        let reason = remote_write_block(&settings, self.encrypted);
        if let Some(reason) = &reason {
            tracing::warn!(reason, "writes to the vault are refused");
        }
        *self
            .settings_check
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((Instant::now(), reason.clone()));
        Ok(reason)
    }

    /// What a refused or failed request means for the caller. A 401 refuses
    /// the login. A 403 refuses one request, unless an authenticated read
    /// of the remote settings is refused as well: then the login no longer
    /// opens the database. A write refused that way is
    /// [`VaultError::WriteForbidden`].
    pub async fn refusal(&self, error: &B::Error, write: bool) -> VaultError {
        if B::is_unauthorized(error) {
            return VaultError::CredentialsRejected;
        }
        if B::is_forbidden(error) {
            return match self.client.backend().get_remote_settings().await {
                Err(e) if B::is_unauthorized(&e) || B::is_forbidden(&e) => {
                    VaultError::CredentialsRejected
                }
                _ if write => VaultError::WriteForbidden,
                _ => VaultError::Unavailable,
            };
        }
        tracing::warn!(%error, "vault backend request failed");
        VaultError::Unavailable
    }

    /// [`Shared::refusal`] for a client failure.
    pub async fn client_refusal(&self, error: &LiveSyncError, write: bool) -> VaultError {
        match error {
            LiveSyncError::DatabaseRebuilt => {
                self.mark_rebuilt();
                VaultError::Rebuilt
            }
            LiveSyncError::Backend(inner) => match inner.downcast_ref::<B::Error>() {
                Some(inner) => self.refusal(inner, write).await,
                None => client_error::<B>(error),
            },
            _ => client_error::<B>(error),
        }
    }
}

pub(crate) fn rfc3339_ms(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// Stops the background sync task when the last handle goes.
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A handle on the vault mirror. Cheap to clone; every clone shares the
/// same mirror and background sync, which stops when the last one drops.
pub struct Vault<B: SyncBackend + 'static = CouchDbBackend> {
    shared: Arc<Shared<B>>,
    _task: Arc<Task>,
    ready_timeout: Duration,
}

impl<B: SyncBackend + 'static> Clone for Vault<B> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
            _task: self._task.clone(),
            ready_timeout: self.ready_timeout,
        }
    }
}

impl Vault<CouchDbBackend> {
    /// Checks the credentials against CouchDB and starts mirroring the vault.
    /// Returns once the credentials are accepted; the notes load in the
    /// background (see [`Vault::ready`]).
    pub async fn connect(config: &VaultConfig, credentials: &Credentials) -> Result<Self> {
        Self::start(
            couchdb(config, credentials).await?,
            credentials.passphrase.as_deref(),
            config.options.clone(),
        )
        .await
    }
}

/// Checks the credentials against CouchDB without loading anything: the
/// username and password must open the database, and the passphrase must
/// match the vault's encryption.
pub async fn verify_credentials(config: &VaultConfig, credentials: &Credentials) -> Result<()> {
    open_client(
        couchdb(config, credentials).await?,
        credentials.passphrase.as_deref(),
    )
    .await
    .map(drop)
}

async fn couchdb(config: &VaultConfig, credentials: &Credentials) -> Result<CouchDbBackend> {
    CouchDbBackend::new(
        &config.couchdb_url,
        &config.database,
        &credentials.username,
        &credentials.password,
    )
    .await
    .map_err(|error| {
        tracing::warn!(%error, "could not set up the CouchDB client");
        VaultError::Unavailable
    })
}

/// A failed read of the remote settings (or of anything at sign-in) as
/// the caller sees it: a 403 there means the login does not open the
/// database.
pub(crate) fn backend_error<B: SyncBackend>(error: &B::Error) -> VaultError {
    if B::is_unauthorized(error) || B::is_forbidden(error) {
        VaultError::CredentialsRejected
    } else {
        tracing::warn!(%error, "vault backend request failed");
        VaultError::Unavailable
    }
}

/// A client failure that is not about a particular note's state.
pub(crate) fn client_error<B: SyncBackend>(error: &LiveSyncError) -> VaultError {
    if let LiveSyncError::Unrepresentable(reason) = error {
        return VaultError::InvalidArgument(reason.clone());
    }
    if let LiveSyncError::Backend(inner) = error {
        if let Some(inner) = inner.downcast_ref::<B::Error>() {
            return backend_error::<B>(inner);
        }
    }
    tracing::warn!(%error, "vault operation failed");
    VaultError::Unavailable
}

/// LiveSync's document for testing a passphrase: random letters encrypted
/// like a chunk, created by the first device that syncs.
const SYNCINFO_ID: &str = "syncinfo";
/// How many encrypted note documents the passphrase is tried on.
const PASSPHRASE_PROBE: usize = 5;
/// The ID range of notes stored with path obfuscation: `f:` and a hash.
const OBFUSCATED_START: &str = "f:";
const OBFUSCATED_END: &str = "f:\u{fff0}";

/// Why the vault's settings rule out writing, or opening it at all.
///
/// This crate writes notes the way LiveSync does with end-to-end
/// encryption, path obfuscation, case-insensitive IDs derived from the
/// passphrase (`idDerivationVersion` 0) and the V2 (HKDF) encryption
/// format. Any other setting that changes a note's ID or stored form makes
/// the vault read-only. A vault encrypted with the V1 format, or encrypted
/// without path obfuscation, cannot be read either and is refused.
fn check_settings(settings: &RemoteSettings, passphrase: Option<&str>) -> Result<Option<String>> {
    let tweaks = &settings.tweak_values;
    if let Some(algorithm) = tweaks.e2ee_algorithm.as_deref() {
        if passphrase.is_some() && algorithm != "v2" {
            return Err(VaultError::Unsupported {
                reason: "it uses the older (V1) end-to-end encryption format".into(),
            });
        }
    }
    if passphrase.is_some() && tweaks.use_path_obfuscation == Some(false) {
        return Err(VaultError::Unsupported {
            reason: "it is encrypted without path obfuscation".into(),
        });
    }
    let read_only = if passphrase.is_none() {
        Some("the vault is not end-to-end encrypted, and writing to an unencrypted vault is not supported")
    } else if tweaks.encrypt.is_none() {
        Some("the vault publishes no LiveSync settings (an older LiveSync version), so how it names and stores notes is unknown")
    } else if tweaks.encrypt == Some(false) {
        Some("the vault's settings say it is not end-to-end encrypted, though it was opened as encrypted")
    } else if tweaks.handle_filename_case_sensitive == Some(true) {
        Some("the vault treats file names as case-sensitive, which is not supported for writing")
    } else if tweaks.id_derivation_version.is_some_and(|v| v != 0) {
        Some("the vault derives document IDs with a separate key, which is not supported for writing")
    } else if tweaks.path_normalization_version.is_some_and(|v| v > 1) {
        Some("the vault uses a path normalisation this version does not know")
    } else {
        None
    };
    Ok(read_only.map(str::to_owned))
}

/// Why writes must be refused right now, judged from freshly read remote
/// settings: a LiveSync device is rebuilding the database (the milestone
/// is locked; LiveSync stops every device it has not accepted, and this one
/// never registers), or the settings changed to ones this crate does not
/// write. A changed salt is not a reason here but the rebuilt state (see
/// [`Shared::is_rebuilt`]).
pub(crate) fn remote_write_block(settings: &RemoteSettings, encrypted: bool) -> Option<String> {
    if settings.locked {
        return Some("a LiveSync device is rebuilding the vault's database (it is locked); try again once the rebuild is done".into());
    }
    let passphrase = encrypted.then_some("x");
    match check_settings(settings, passphrase) {
        Ok(reason) => reason,
        Err(VaultError::Unsupported { reason }) => Some(reason),
        Err(_) => Some("the vault's settings changed".into()),
    }
}

/// A client for `backend` once the credentials are proven to fit the vault:
///
/// - the username and password open the database (else
///   [`VaultError::CredentialsRejected`] for a refusal, and
///   [`VaultError::Unavailable`] for anything else);
/// - a passphrase is given exactly when the vault's settings say it is
///   encrypted, and when the settings don't say, exactly when the database
///   holds obfuscated notes;
/// - with a passphrase, it decrypts at least one of the first obfuscated
///   note documents or LiveSync's `syncinfo` document. A vault with
///   neither has nothing to prove the passphrase against and is refused
///   ([`VaultError::Unsupported`]): notes written with a wrong passphrase
///   would be unreadable on every device.
///
/// Also returns why writes must be refused, if they must (see
/// [`check_settings`]).
async fn open_client<B: SyncBackend + 'static>(
    backend: B,
    passphrase: Option<&str>,
) -> Result<(LiveSyncClient<B>, Option<String>, RemoteSettings)> {
    let settings = backend
        .get_remote_settings()
        .await
        .map_err(|e| backend_error::<B>(&e))?;
    if passphrase == Some("") {
        return Err(VaultError::CredentialsRejected);
    }
    if let Some(encrypted) = settings.tweak_values.encrypt {
        if encrypted != passphrase.is_some() {
            return Err(VaultError::CredentialsRejected);
        }
    }
    let probe = backend
        .list_document_ids(
            Some(OBFUSCATED_START),
            Some(OBFUSCATED_END),
            PASSPHRASE_PROBE,
        )
        .await
        .map_err(|e| backend_error::<B>(&e))?;
    if passphrase.is_none() && !probe.is_empty() {
        tracing::warn!("the vault holds encrypted notes but no passphrase was given");
        return Err(VaultError::CredentialsRejected);
    }
    let read_only = check_settings(&settings, passphrase)?;
    // Key derivation (PBKDF2, 310,000 rounds) runs on the blocking pool so
    // it never holds up the async workers.
    let owned_passphrase = passphrase.map(str::to_owned);
    let owned_settings = settings.clone();
    let client = tokio::task::spawn_blocking(move || {
        LiveSyncClient::from_remote_settings(backend, owned_passphrase.as_deref(), &owned_settings)
    })
    .await
    .map_err(|error| {
        tracing::warn!(%error, "key derivation did not finish");
        VaultError::Unavailable
    })?
    .map_err(|error| {
        tracing::warn!(%error, "the vault's remote settings are not supported");
        VaultError::Unsupported {
            reason: "its chunking or hashing settings are not supported".into(),
        }
    })?;
    if passphrase.is_some() {
        let mut evidence = probe;
        evidence.push(SYNCINFO_ID.to_owned());
        let docs = client
            .backend()
            .bulk_get_documents(&evidence)
            .await
            .map_err(|e| backend_error::<B>(&e))?;
        let verdicts: Vec<bool> = evidence
            .iter()
            .filter_map(|id| docs.get(id))
            .filter_map(|doc| client.check_passphrase(doc))
            .collect();
        if verdicts.is_empty() {
            return Err(VaultError::Unsupported {
                reason: "nothing in it proves the passphrase yet (it has no encrypted notes and no LiveSync sync information); set it up from Obsidian first".into(),
            });
        }
        if !verdicts.contains(&true) {
            return Err(VaultError::CredentialsRejected);
        }
    }
    if let Some(reason) = &read_only {
        tracing::warn!(reason, "the vault is read-only");
    }
    Ok((client, read_only, settings))
}

impl<B: SyncBackend + 'static> Vault<B> {
    /// Starts a mirror over any backend; [`Vault::connect`] is this over
    /// CouchDB. Fails without starting anything when the credentials are
    /// refused or the backend cannot be reached.
    pub async fn start(
        backend: B,
        passphrase: Option<&str>,
        options: VaultOptions,
    ) -> Result<Self> {
        let (client, read_only, settings) = open_client(backend, passphrase).await?;
        let encrypted = passphrase.is_some();
        let remote_block = remote_write_block(&settings, encrypted);
        let (ready, _) = watch::channel(false);
        let ready_timeout = options.ready_timeout;
        let shared = Arc::new(Shared {
            client,
            mirror: RwLock::new(Mirror::default()),
            ready,
            options,
            health: Mutex::new(Health {
                state: VaultState::Loading,
                last_sync: None,
                undecodable: 0,
            }),
            read_only,
            encrypted,
            salt: settings.pbkdf2salt.clone(),
            settings_check: Mutex::new(Some((Instant::now(), remote_block))),
            scans: tokio::sync::Semaphore::new(CONCURRENT_SCANS),
        });
        let task = tokio::spawn(sync::run(shared.clone()));
        Ok(Self {
            shared,
            _task: Arc::new(Task(task)),
            ready_timeout,
        })
    }

    /// Whether the first load of every note has finished.
    pub fn ready(&self) -> bool {
        *self.shared.ready.borrow()
    }

    /// Waits up to `timeout` for the first load to finish. Fails at once
    /// when sync has stopped for good (refused credentials, a rebuild).
    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let mut ready = self.shared.ready.subscribe();
        let waited = tokio::time::timeout(timeout, async {
            ready
                .wait_for(|r| *r || self.shared.stopped().is_some())
                .await
                .is_ok()
        });
        let _ = waited.await;
        if let Some(error) = self.shared.stopped() {
            return Err(error);
        }
        if *self.shared.ready.borrow() {
            Ok(())
        } else {
            Err(VaultError::NotReady)
        }
    }

    /// A handle whose operations wait up to `timeout` for the first load.
    pub fn with_ready_timeout(&self, timeout: Duration) -> Self {
        Self {
            ready_timeout: timeout,
            ..self.clone()
        }
    }

    /// The number of notes in the mirror.
    pub fn note_count(&self) -> usize {
        self.shared.read().len()
    }

    /// The mirror's health.
    pub fn status(&self) -> VaultStatus {
        let notes = self.note_count();
        let health = self.shared.health();
        VaultStatus {
            state: health.state,
            notes,
            last_sync: health.last_sync.map(|t| {
                chrono::DateTime::<chrono::Utc>::from(t)
                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            }),
            undecodable_notes: health.undecodable,
            read_only: self
                .shared
                .read_only
                .clone()
                .or_else(|| self.shared.remote_read_only()),
        }
    }

    /// Why writes are refused, if they are, as last checked.
    pub fn read_only(&self) -> Option<String> {
        self.shared
            .read_only
            .clone()
            .or_else(|| self.shared.remote_read_only())
    }

    /// Paths of mirrored notes stored in a shape LiveSync itself does not
    /// write (by an earlier version of this crate), including one hidden
    /// behind another spelling of its path. Editing one through these tools
    /// rewrites it in LiveSync's shape.
    pub fn legacy_shape_paths(&self) -> Vec<String> {
        let mut paths: Vec<String> = self
            .shared
            .read()
            .all_notes()
            .filter(|note| note.legacy_shape)
            .map(|note| note.path.clone())
            .collect();
        paths.sort();
        paths
    }
}
