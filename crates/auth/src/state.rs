//! The grant list in `<state_dir>/tokens.json`. It holds no secrets: tokens
//! carry their own credentials, and a token is honoured only while its grant
//! is listed here.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GrantKind {
    Oauth,
    Static,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RefreshState {
    /// Token id of the refresh token that is valid now.
    pub current: String,
    /// When `current` was issued.
    pub issued: u64,
    /// Token id of the refresh token `current` replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    /// When `previous` was replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_at: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Grant {
    pub id: String,
    pub kind: GrantKind,
    pub label: String,
    pub created: u64,
    pub last_used: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<RefreshState>,
}

#[derive(Default, Serialize, Deserialize)]
struct FileFormat {
    version: u32,
    grants: Vec<Grant>,
}

pub(crate) struct Store {
    grants: Vec<Grant>,
    /// Bumped on every snapshot, so the writer can skip stale ones.
    version: u64,
}

/// The grant list as it was at one moment, ready to be written.
pub(crate) struct Snapshot {
    version: u64,
    body: Vec<u8>,
}

impl Store {
    /// Reads the grant list. Blocking; called once at startup.
    pub(crate) fn load(state_dir: &Path) -> Result<Self, Error> {
        create_private_dir(state_dir)?;
        check_private(state_dir)?;
        let path = file_path(state_dir);
        if path.exists() {
            check_private(&path)?;
        }
        let grants = match std::fs::read(&path) {
            Ok(bytes) => {
                let f: FileFormat = serde_json::from_slice(&bytes)
                    .map_err(|e| Error::StateFile(format!("{}: {e}", path.display())))?;
                if f.version != 1 {
                    return Err(Error::StateFile(format!(
                        "{}: unsupported version {}",
                        path.display(),
                        f.version
                    )));
                }
                f.grants
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(Error::Io(e)),
        };
        Ok(Self { grants, version: 0 })
    }

    pub(crate) fn grants(&self) -> &[Grant] {
        &self.grants
    }

    pub(crate) fn get_mut(&mut self, id: &str) -> Option<&mut Grant> {
        self.grants.iter_mut().find(|g| g.id == id)
    }

    pub(crate) fn insert(&mut self, g: Grant) {
        self.grants.push(g);
    }

    pub(crate) fn take(&mut self, id: &str) -> Option<Grant> {
        let i = self.grants.iter().position(|g| g.id == id)?;
        Some(self.grants.remove(i))
    }

    pub(crate) fn take_all(&mut self) -> Vec<Grant> {
        std::mem::take(&mut self.grants)
    }

    /// Replaces the whole list; used to undo a change whose save failed.
    pub(crate) fn replace(&mut self, grants: Vec<Grant>) {
        self.grants = grants;
    }

    /// Serializes the current list. Cheap; meant to be taken under the lock
    /// and handed to [`Writer::write`] after the lock is released.
    pub(crate) fn snapshot(&mut self) -> Snapshot {
        self.version += 1;
        let body = serde_json::to_vec_pretty(&FileFormat { version: 1, grants: self.grants.clone() })
            .expect("grant list serializes");
        Snapshot { version: self.version, body }
    }
}

fn file_path(state_dir: &Path) -> PathBuf {
    state_dir.join("tokens.json")
}

/// Writes snapshots to disk on the blocking pool, one at a time and never
/// older over newer: a snapshot taken before one already on disk is skipped,
/// since the newer one includes its changes.
pub(crate) struct Writer {
    path: PathBuf,
    written: tokio::sync::Mutex<u64>,
    #[cfg(test)]
    pub fail: std::sync::atomic::AtomicBool,
    /// Fails the next write only.
    #[cfg(test)]
    pub fail_once: std::sync::atomic::AtomicBool,
    /// Milliseconds each write waits before doing anything.
    #[cfg(test)]
    pub delay_ms: std::sync::atomic::AtomicU64,
    /// Writes begun.
    #[cfg(test)]
    pub started: std::sync::atomic::AtomicUsize,
}

impl Writer {
    pub(crate) fn new(state_dir: &Path) -> Self {
        Self {
            path: file_path(state_dir),
            written: tokio::sync::Mutex::new(0),
            #[cfg(test)]
            fail: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_once: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            delay_ms: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            started: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(crate) async fn write(&self, snap: Snapshot) -> Result<(), Error> {
        let mut written = self.written.lock().await;
        if snap.version <= *written {
            return Ok(());
        }
        #[cfg(test)]
        {
            use std::sync::atomic::Ordering::SeqCst;
            self.started.fetch_add(1, SeqCst);
            let delay = self.delay_ms.load(SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            if self.fail.load(SeqCst) || self.fail_once.swap(false, SeqCst) {
                return Err(Error::Io(std::io::Error::other("injected write failure")));
            }
        }
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || write_file(&path, &snap.body))
            .await
            .map_err(|e| Error::StateFile(e.to_string()))??;
        *written = snap.version;
        Ok(())
    }
}

/// Writes the file through a temporary file and a rename, mode 0600.
fn write_file(path: &Path, body: &[u8]) -> Result<(), Error> {
    let tmp = path.with_extension("json.tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Refuses a path that group or other can read, write or enter.
fn check_private(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(Error::StateFile(format!(
                "{} has mode {mode:03o}; it must not be accessible to group or other (chmod go-rwx)",
                path.display()
            )));
        }
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> Result<(), Error> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)?;
    Ok(())
}
