//! The process's one vault connection, opened by the first authenticated
//! request with that request's credentials.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use livesync_core::SyncBackend;
use livesync_couchdb::CouchDbBackend;
use obsidian_auth::{CredentialVerifier, VaultCredentials, VerifyError};
use obsidian_vault::{Credentials, Vault, VaultConfig, VaultError, VaultState};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// How long opening a connection (the credential check, not the load) may
/// take before the request gives up with [`VaultError::Unavailable`].
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Opens a vault for a set of credentials.
// async_trait marks the boxed future `#[must_use]`, which clippy counts twice.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait Connector<B: SyncBackend + 'static>: Send + Sync + 'static {
    async fn connect(&self, credentials: &Credentials) -> Result<Vault<B>, VaultError>;
}

/// Connects to the configured CouchDB.
pub struct CouchDbConnector(pub VaultConfig);

#[async_trait]
impl Connector<CouchDbBackend> for CouchDbConnector {
    async fn connect(&self, credentials: &Credentials) -> Result<Vault, VaultError> {
        Vault::connect(&self.0, credentials).await
    }
}

/// Checks sign-in credentials against CouchDB for the auth crate.
pub struct CouchDbVerifier {
    config: Arc<VaultConfig>,
    /// Held by a check until it has ended, key derivation included.
    slot: Arc<tokio::sync::Mutex<()>>,
}

impl CouchDbVerifier {
    pub fn new(config: VaultConfig) -> Self {
        Self { config: Arc::new(config), slot: Arc::default() }
    }
}

/// Runs `check` in a task that holds `slot` until `check` has ended, and
/// waits at most `wait` for it (the time spent waiting for the slot
/// included). Giving up leaves the task running with the slot: a key
/// derivation on the blocking pool can't be stopped, and the next check
/// must not start beside it. `None` when the wait ran out.
async fn run_exclusive<T: Send + 'static>(
    slot: &Arc<tokio::sync::Mutex<()>>,
    wait: Duration,
    check: impl std::future::Future<Output = T> + Send + 'static,
) -> Option<T> {
    let slot = slot.clone();
    let task = tokio::spawn(async move {
        let _held = slot.lock_owned().await;
        check.await
    });
    tokio::time::timeout(wait, task).await.ok()?.ok()
}

#[async_trait]
impl CredentialVerifier for CouchDbVerifier {
    async fn verify(&self, creds: &VaultCredentials) -> Result<(), VerifyError> {
        let creds = to_vault_credentials(creds);
        let config = self.config.clone();
        // The CouchDB client's own request timeouts end the task.
        let check = async move { obsidian_vault::verify_credentials(&config, &creds).await };
        match run_exclusive(&self.slot, CONNECT_TIMEOUT, check).await {
            Some(Ok(())) => Ok(()),
            Some(Err(VaultError::CredentialsRejected)) => Err(VerifyError::Rejected),
            Some(Err(error)) => {
                tracing::warn!(%error, "sign-in check could not complete");
                Err(VerifyError::Unavailable)
            }
            None => Err(VerifyError::Unavailable),
        }
    }
}

pub fn to_vault_credentials(c: &VaultCredentials) -> Credentials {
    Credentials {
        username: c.username.clone(),
        password: c.password.clone(),
        passphrase: c.passphrase.clone(),
    }
}

/// A keyed hash of one set of credentials; equal sets give equal values.
#[derive(Clone, Copy)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub(crate) fn matches(&self, other: &Fingerprint) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

/// What [`VaultHolder::peek`] found.
pub enum Peek<B: SyncBackend + 'static> {
    /// Open with these credentials and usable.
    Open(Vault<B>),
    /// Open with these credentials, but CouchDB refused them since; the
    /// connection is dropped.
    Rejected,
    /// Open with other credentials.
    Other,
    /// Nothing usable is open.
    Closed,
}

struct Current<B: SyncBackend + 'static> {
    fingerprint: Fingerprint,
    vault: Vault<B>,
}

pub struct VaultHolder<B: SyncBackend + 'static> {
    connector: Box<dyn Connector<B>>,
    /// Random per process; keys the credential fingerprints so they mean
    /// nothing outside it.
    key: [u8; 32],
    /// The open vault. Only ever locked briefly, never across an await.
    current: Mutex<Option<Current<B>>>,
    /// Held across a connect, so concurrent requests with new credentials
    /// open one connection; requests matching the open vault never take it.
    connecting: tokio::sync::Mutex<()>,
}

impl<B: SyncBackend + 'static> VaultHolder<B> {
    pub fn new(connector: impl Connector<B>) -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("the OS random source works");
        Self {
            connector: Box::new(connector),
            key,
            current: Mutex::new(None),
            connecting: tokio::sync::Mutex::new(()),
        }
    }

    pub fn fingerprint(&self, c: &VaultCredentials) -> Fingerprint {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("any key length works");
        for field in [Some(&c.username), Some(&c.password), c.passphrase.as_ref()] {
            match field {
                Some(v) => {
                    mac.update(&[1]);
                    mac.update(&(v.len() as u64).to_le_bytes());
                    mac.update(v.as_bytes());
                }
                None => mac.update(&[0]),
            }
        }
        Fingerprint(mac.finalize().into_bytes().into())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Current<B>>> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The open vault when it was opened with these credentials and its sync
    /// is still usable. One whose sync stopped because CouchDB refused the
    /// login, or because the database was rebuilt, is dropped here, so the
    /// caller connects again and finds out which it is now.
    fn matching(&self, fingerprint: &Fingerprint) -> Option<Vault<B>> {
        let mut current = self.lock();
        let c = current.as_ref()?;
        if !c.fingerprint.matches(fingerprint) {
            return None;
        }
        match c.vault.status().state {
            VaultState::CredentialsRejected => {
                tracing::info!("dropped the vault connection: CouchDB refused its credentials");
                *current = None;
                None
            }
            VaultState::Rebuilt => {
                tracing::info!("dropped the vault connection: the database was rebuilt");
                *current = None;
                None
            }
            _ => Some(c.vault.clone()),
        }
    }

    /// The open vault if these credentials opened it, without connecting or
    /// replacing anything.
    pub fn peek(&self, creds: &VaultCredentials) -> Peek<B> {
        let fingerprint = self.fingerprint(creds);
        let rejected = {
            let current = self.lock();
            match current.as_ref() {
                None => return Peek::Closed,
                Some(c) if !c.fingerprint.matches(&fingerprint) => return Peek::Other,
                Some(c) => c.vault.status().state == VaultState::CredentialsRejected,
            }
        };
        match self.matching(&fingerprint) {
            Some(v) => Peek::Open(v),
            None if rejected => Peek::Rejected,
            None => Peek::Closed,
        }
    }

    /// The vault for these credentials: the open one when they match it,
    /// otherwise a new connection that replaces it once CouchDB accepts the
    /// credentials. Refused credentials leave the open vault in place.
    pub async fn vault(&self, creds: &VaultCredentials) -> Result<Vault<B>, VaultError> {
        let fingerprint = self.fingerprint(creds);
        if let Some(v) = self.matching(&fingerprint) {
            return Ok(v);
        }
        let _connecting = self.connecting.lock().await;
        if let Some(v) = self.matching(&fingerprint) {
            return Ok(v);
        }
        let creds = to_vault_credentials(creds);
        let vault = tokio::time::timeout(CONNECT_TIMEOUT, self.connector.connect(&creds))
            .await
            .map_err(|_| VaultError::Unavailable)??;
        let replaced = self
            .lock()
            .replace(Current { fingerprint, vault: vault.clone() })
            .is_some();
        if replaced {
            tracing::info!("credentials differ from the open vault's; replaced the vault connection");
        } else {
            tracing::info!("opened the vault connection");
        }
        Ok(vault)
    }

    /// Drops the open vault if it was opened with these credentials, after
    /// CouchDB refused them or the database was rebuilt.
    pub fn discard(&self, fingerprint: &Fingerprint) {
        let mut current = self.lock();
        if current.as_ref().is_some_and(|c| c.fingerprint.matches(fingerprint)) {
            *current = None;
            tracing::info!("dropped the vault connection after its sync stopped");
        }
    }

    /// The open vault, whoever opened it; for health reporting.
    pub fn current(&self) -> Option<Vault<B>> {
        self.lock().as_ref().map(|c| c.vault.clone())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use obsidian_vault::memory::MemoryBackend;
    use obsidian_vault::VaultOptions;

    use super::*;

    struct Counting {
        backend: MemoryBackend,
        connects: Arc<AtomicUsize>,
        gate: Arc<tokio::sync::Semaphore>,
    }

    #[async_trait]
    impl Connector<MemoryBackend> for Counting {
        async fn connect(&self, c: &Credentials) -> Result<Vault<MemoryBackend>, VaultError> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            drop(self.gate.acquire().await.unwrap());
            if c.password == "wrong" {
                return Err(VaultError::CredentialsRejected);
            }
            Vault::start(self.backend.clone(), None, VaultOptions::default()).await
        }
    }

    fn creds(password: &str) -> VaultCredentials {
        VaultCredentials {
            username: "alice".into(),
            password: password.into(),
            passphrase: None,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_connection_per_credentials_and_the_open_vault_keeps_serving() {
        let connects = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let holder = Arc::new(VaultHolder::new(Counting {
            backend: MemoryBackend::plaintext(),
            connects: connects.clone(),
            gate: gate.clone(),
        }));

        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let h = holder.clone();
                tokio::spawn(async move { h.vault(&creds("one")).await.map(drop) })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate.add_permits(100);
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(connects.load(Ordering::SeqCst), 1);

        // While other credentials are being checked, the open vault serves.
        let held = Arc::new(tokio::sync::Semaphore::new(0));
        let slow = Arc::new(VaultHolder::new(Counting {
            backend: MemoryBackend::plaintext(),
            connects: Arc::new(AtomicUsize::new(0)),
            gate: held.clone(),
        }));
        held.add_permits(1);
        slow.vault(&creds("one")).await.unwrap();
        let pending = {
            let s = slow.clone();
            tokio::spawn(async move { s.vault(&creds("two")).await.map(drop) })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::time::timeout(Duration::from_secs(1), slow.vault(&creds("one")))
            .await
            .expect("the open vault is served during another connect")
            .unwrap();
        held.add_permits(1);
        pending.await.unwrap().unwrap();

        // Refused credentials leave the open vault in place.
        assert_eq!(holder.vault(&creds("wrong")).await.err(), Some(VaultError::CredentialsRejected));
        holder.vault(&creds("one")).await.unwrap();
        assert_eq!(connects.load(Ordering::SeqCst), 2);

        holder.vault(&creds("two")).await.unwrap();
        holder.vault(&creds("two")).await.unwrap();
        assert_eq!(connects.load(Ordering::SeqCst), 3);

        holder.discard(&holder.fingerprint(&creds("one")));
        assert!(holder.current().is_some(), "discard leaves another user's vault");
        holder.discard(&holder.fingerprint(&creds("two")));
        assert!(holder.current().is_none());

        let mut with_passphrase = creds("two");
        with_passphrase.passphrase = Some(String::new());
        assert!(!holder.fingerprint(&with_passphrase).matches(&holder.fingerprint(&creds("two"))));
    }

    #[tokio::test]
    async fn a_check_the_caller_gave_up_on_keeps_the_next_one_waiting() {
        let slot = Arc::default();
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let check = |secs: u64| {
            let (running, most) = (running.clone(), most.clone());
            async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                most.fetch_max(now, Ordering::SeqCst);
                // Stands in for a key derivation that outlives the wait.
                tokio::time::sleep(Duration::from_millis(secs)).await;
                running.fetch_sub(1, Ordering::SeqCst);
                secs
            }
        };
        assert_eq!(run_exclusive(&slot, Duration::from_millis(50), check(300)).await, None);
        assert_eq!(running.load(Ordering::SeqCst), 1, "the first check goes on");
        assert_eq!(run_exclusive(&slot, Duration::from_secs(10), check(10)).await, Some(10));
        assert_eq!(most.load(Ordering::SeqCst), 1, "two checks ran at once");
    }
}
