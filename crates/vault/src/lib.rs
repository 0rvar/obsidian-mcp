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
mod search;
mod sync;
mod text;

use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use livesync_core::{LiveSyncClient, LiveSyncError, SyncBackend};
use livesync_couchdb::CouchDbBackend;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub use edit::{ChangeContext, Edit};
pub use error::{Result, VaultError};
pub use ops::{
    AppendResult, EditResult, HeadingEntry, ListEntry, ListPage, Outline, ReadResult, SearchHit,
    SearchResults, WriteResult,
};
pub use search::Snippet;

/// The largest note a write may produce.
pub const MAX_NOTE_BYTES: usize = 256 * 1024;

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
}

impl Default for VaultOptions {
    fn default() -> Self {
        Self {
            ready_timeout: Duration::from_secs(20),
            load_concurrency: 4,
            load_batch: 100,
            longpoll_timeout: Duration::from_secs(60),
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

/// State shared by every handle and the background sync task.
pub(crate) struct Shared<B: SyncBackend> {
    pub client: LiveSyncClient<B>,
    pub mirror: RwLock<Mirror>,
    pub ready: watch::Sender<bool>,
    pub options: VaultOptions,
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

/// A backend failure as the caller sees it.
pub(crate) fn backend_error<B: SyncBackend>(error: &B::Error) -> VaultError {
    if B::is_unauthorized(error) {
        VaultError::CredentialsRejected
    } else {
        tracing::warn!(%error, "vault backend request failed");
        VaultError::Unavailable
    }
}

/// A client failure that is not about a particular note's state.
pub(crate) fn client_error<B: SyncBackend>(error: &LiveSyncError) -> VaultError {
    if let LiveSyncError::Backend(inner) = error {
        if let Some(inner) = inner.downcast_ref::<B::Error>() {
            return backend_error::<B>(inner);
        }
    }
    tracing::warn!(%error, "vault operation failed");
    VaultError::Unavailable
}

/// How many encrypted note documents the passphrase is tried on.
const PASSPHRASE_PROBE: usize = 5;
/// The ID range of notes stored with path obfuscation: `f:` and a hash.
const OBFUSCATED_START: &str = "f:";
const OBFUSCATED_END: &str = "f:\u{fff0}";

/// A client for `backend` once the credentials are proven to fit the vault:
///
/// - the username and password open the database (else
///   [`VaultError::CredentialsRejected`] for a refusal, and
///   [`VaultError::Unavailable`] for anything else);
/// - a passphrase is given exactly when the vault's settings say it is
///   encrypted, and when the settings don't say, exactly when the database
///   holds obfuscated notes;
/// - with a passphrase, it decrypts at least one of the first obfuscated
///   note documents. A vault with no obfuscated notes at all has nothing to
///   prove the passphrase against and is accepted, with a warning: notes
///   written through it are encrypted with that passphrase, and Obsidian
///   reports them as undecryptable if it was wrong.
async fn open_client<B: SyncBackend>(
    backend: B,
    passphrase: Option<&str>,
) -> Result<LiveSyncClient<B>> {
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
    let client =
        LiveSyncClient::from_remote_settings(backend, passphrase, &settings).map_err(|error| {
            tracing::warn!(%error, "the vault's remote settings are not supported");
            VaultError::Unavailable
        })?;
    if passphrase.is_some() {
        let docs = client
            .backend()
            .bulk_get_documents(&probe)
            .await
            .map_err(|e| backend_error::<B>(&e))?;
        let verdicts: Vec<bool> = probe
            .iter()
            .filter_map(|id| docs.get(id))
            .filter_map(|doc| client.check_passphrase(doc))
            .collect();
        if verdicts.is_empty() {
            tracing::warn!(
                "the vault has no encrypted notes to check the passphrase against; accepting it"
            );
        } else if !verdicts.contains(&true) {
            return Err(VaultError::CredentialsRejected);
        }
    }
    Ok(client)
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
        let client = open_client(backend, passphrase).await?;
        let (ready, _) = watch::channel(false);
        let ready_timeout = options.ready_timeout;
        let shared = Arc::new(Shared {
            client,
            mirror: RwLock::new(Mirror::default()),
            ready,
            options,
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

    /// Waits up to `timeout` for the first load to finish.
    pub async fn wait_ready(&self, timeout: Duration) -> Result<()> {
        let mut ready = self.shared.ready.subscribe();
        if *ready.borrow() {
            return Ok(());
        }
        let waited = tokio::time::timeout(timeout, async { ready.wait_for(|r| *r).await.is_ok() });
        match waited.await {
            Ok(true) => Ok(()),
            _ => Err(VaultError::NotReady),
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
}
