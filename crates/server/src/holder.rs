//! The process's one vault connection, opened by the first authenticated
//! request with that request's credentials.

use std::sync::RwLock;
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use livesync_core::SyncBackend;
use livesync_couchdb::CouchDbBackend;
use obsidian_auth::{CredentialVerifier, VaultCredentials, VerifyError};
use obsidian_vault::{Credentials, Vault, VaultConfig, VaultError};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;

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
pub struct CouchDbVerifier(pub VaultConfig);

#[async_trait]
impl CredentialVerifier for CouchDbVerifier {
    async fn verify(&self, creds: &VaultCredentials) -> Result<(), VerifyError> {
        let creds = to_vault_credentials(creds);
        match tokio::time::timeout(CONNECT_TIMEOUT, obsidian_vault::verify_credentials(&self.0, &creds)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(VaultError::CredentialsRejected)) => Err(VerifyError::Rejected),
            Ok(Err(_)) | Err(_) => Err(VerifyError::Unavailable),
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

struct Current<B: SyncBackend + 'static> {
    fingerprint: [u8; 32],
    vault: Vault<B>,
}

pub struct VaultHolder<B: SyncBackend + 'static> {
    connector: Box<dyn Connector<B>>,
    /// Random per process; keys the credential fingerprints so they mean
    /// nothing outside it.
    key: [u8; 32],
    /// Held across a connect, so concurrent first requests open one
    /// connection and the rest wait for it.
    current: Mutex<Option<Current<B>>>,
    /// The start of the vault's guide, for the server instructions; filled
    /// once the mirror has loaded.
    guide: RwLock<Option<String>>,
}

impl<B: SyncBackend + 'static> VaultHolder<B> {
    pub fn new(connector: impl Connector<B>) -> Self {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("the OS random source works");
        Self {
            connector: Box::new(connector),
            key,
            current: Mutex::new(None),
            guide: RwLock::new(None),
        }
    }

    fn fingerprint(&self, c: &VaultCredentials) -> [u8; 32] {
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
        mac.finalize().into_bytes().into()
    }

    /// The vault for these credentials: the open one when they match it,
    /// otherwise a new connection that replaces it once the credentials are
    /// accepted. Refused credentials leave the open vault in place.
    pub async fn vault(&self, creds: &VaultCredentials) -> Result<Vault<B>, VaultError> {
        let fingerprint = self.fingerprint(creds);
        let mut current = self.current.lock().await;
        if let Some(c) = current.as_ref() {
            if bool::from(c.fingerprint.ct_eq(&fingerprint)) {
                return Ok(c.vault.clone());
            }
        }
        let creds = to_vault_credentials(creds);
        let vault = tokio::time::timeout(CONNECT_TIMEOUT, self.connector.connect(&creds))
            .await
            .map_err(|_| VaultError::Unavailable)??;
        if current.is_some() {
            tracing::info!("credentials differ from the open vault's; replaced the vault connection");
        } else {
            tracing::info!("opened the vault connection");
        }
        *current = Some(Current { fingerprint, vault: vault.clone() });
        *self.guide.write().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(vault)
    }

    pub fn cached_guide(&self) -> Option<String> {
        self.guide.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Refreshes the cached guide from a loaded vault.
    pub async fn refresh_guide(&self, vault: &Vault<B>) {
        if !vault.ready() {
            return;
        }
        if let Ok(guide) = vault.guide().await {
            *self.guide.write().unwrap_or_else(|e| e.into_inner()) = guide;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use obsidian_vault::memory::MemoryBackend;
    use obsidian_vault::VaultOptions;

    use super::*;

    struct Counting {
        backend: MemoryBackend,
        connects: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Connector<MemoryBackend> for Counting {
        async fn connect(&self, c: &Credentials) -> Result<Vault<MemoryBackend>, VaultError> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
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
    async fn concurrent_first_requests_open_one_connection_and_changes_replace_it() {
        let connects = Arc::new(AtomicUsize::new(0));
        let holder = Arc::new(VaultHolder::new(Counting {
            backend: MemoryBackend::plaintext(),
            connects: connects.clone(),
        }));
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let h = holder.clone();
                tokio::spawn(async move { h.vault(&creds("one")).await.map(drop) })
            })
            .collect();
        for t in tasks {
            t.await.unwrap().unwrap();
        }
        assert_eq!(connects.load(Ordering::SeqCst), 1);

        holder.vault(&creds("one")).await.unwrap();
        assert_eq!(connects.load(Ordering::SeqCst), 1);

        // Refused credentials leave the open vault in place.
        assert_eq!(holder.vault(&creds("wrong")).await.err(), Some(VaultError::CredentialsRejected));
        holder.vault(&creds("one")).await.unwrap();
        assert_eq!(connects.load(Ordering::SeqCst), 2);

        holder.vault(&creds("two")).await.unwrap();
        holder.vault(&creds("two")).await.unwrap();
        assert_eq!(connects.load(Ordering::SeqCst), 3);

        let mut with_passphrase = creds("two");
        with_passphrase.passphrase = Some(String::new());
        assert_ne!(holder.fingerprint(&with_passphrase), holder.fingerprint(&creds("two")));
    }
}
