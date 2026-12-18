//! `writes.jsonl`: one line per write through the tools and per note repair
//! attempt on the `/tokens` page, without note content, so a change made
//! through the server can be traced afterwards.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use serde::Serialize;

/// The journal is moved to `writes.jsonl.1` (replacing an older one) once
/// it reaches this size.
pub const ROTATE_BYTES: u64 = 5 * 1024 * 1024;

/// Entries waiting for the disk. When the queue is full (the disk has
/// stalled), new entries are dropped and counted rather than held.
pub const QUEUE_LEN: usize = 1024;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// RFC 3339, UTC.
    pub time: String,
    /// The grant the write came through; [`TOKENS_PAGE`] for the page.
    pub grant_id: String,
    pub tool: &'static str,
    /// `ok`, or `unconfirmed` when the vault could not tell whether the
    /// write was saved. A repair can also be `skipped` or `failed`
    /// (nothing written).
    pub outcome: &'static str,
    pub path: String,
    pub version_before: Option<String>,
    pub version_after: Option<String>,
    pub bytes_before: Option<usize>,
    pub bytes_after: Option<usize>,
    /// The document revision a repair wrote or found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    /// Why a repair wrote nothing or could not be confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `grant_id` of a repair started on the `/tokens` page, which signs in
/// without a grant.
pub const TOKENS_PAGE: &str = "tokens-page";

/// Appends entries on a thread of its own, so requests never wait on disk.
#[derive(Clone)]
pub struct Journal {
    inner: Arc<Inner>,
}

struct Inner {
    tx: Mutex<Option<SyncSender<Entry>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    dropped: AtomicU64,
}

impl Journal {
    /// Opens `<state_dir>/writes.jsonl`, tightening an existing file to mode
    /// 0600, and starts the writer thread.
    pub fn open(state_dir: &Path) -> std::io::Result<Self> {
        let path = state_dir.join("writes.jsonl");
        match fs::metadata(&path) {
            Ok(m) if m.permissions().mode() & 0o777 != 0o600 => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Self::start(path, QUEUE_LEN, None)
    }

    /// The writer thread; with `gate`, each entry waits for that lock, so a
    /// test can hold the writer up.
    fn start(path: PathBuf, queue_len: usize, gate: Option<Arc<Mutex<()>>>) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::sync_channel::<Entry>(queue_len);
        let worker = std::thread::Builder::new()
            .name("write-journal".into())
            .spawn(move || {
                for entry in rx {
                    let _held = gate.as_ref().map(|g| g.lock().unwrap_or_else(|e| e.into_inner()));
                    if let Err(error) = append(&path, &entry) {
                        tracing::error!(%error, journal = %path.display(), "could not write the write journal");
                    }
                }
            })?;
        Ok(Self {
            inner: Arc::new(Inner {
                tx: Mutex::new(Some(tx)),
                worker: Mutex::new(Some(worker)),
                dropped: AtomicU64::new(0),
            }),
        })
    }

    pub fn record(&self, entry: Entry) {
        let tx = self.inner.tx.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tx) = tx.as_ref() else {
            tracing::error!("write journal entry after shutdown dropped");
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match tx.try_send(entry) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.inner.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::error!("write journal queue full; entry dropped");
            }
            Err(TrySendError::Disconnected(_)) => {
                self.inner.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::error!("the write journal thread has stopped; entry dropped");
            }
        }
    }

    /// Entries lost because the queue was full or the writer had stopped.
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Writes out every queued entry and stops the writer. Later entries are
    /// dropped and counted.
    pub fn shutdown(&self) {
        drop(self.inner.tx.lock().unwrap_or_else(|e| e.into_inner()).take());
        if let Some(worker) = self.inner.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if worker.join().is_err() {
                tracing::error!("the write journal thread panicked");
            }
        }
    }
}

fn append(path: &PathBuf, entry: &Entry) -> std::io::Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.len() >= ROTATE_BYTES) {
        let mut rotated = path.clone().into_os_string();
        rotated.push(".1");
        // A failed rotation leaves the file growing; the entry is still kept.
        if let Err(error) = fs::rename(path, rotated) {
            tracing::error!(%error, journal = %path.display(), "could not rotate the write journal");
        }
    }
    let mut line = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut file = OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    file.write_all(&line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str) -> Entry {
        Entry {
            time: "2026-12-17T00:00:00Z".into(),
            grant_id: "g".into(),
            tool: "edit",
            outcome: "ok",
            path: path.into(),
            version_before: Some("aaaaaaaaaaaa".into()),
            version_after: Some("bbbbbbbbbbbb".into()),
            bytes_before: Some(1),
            bytes_after: Some(2),
            rev: None,
            reason: None,
        }
    }

    fn temp_dir() -> PathBuf {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("obsidian-mcp-journal-{}", u64::from_le_bytes(r)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn lines(path: &Path) -> usize {
        fs::read_to_string(path).unwrap_or_default().lines().count()
    }

    #[test]
    fn appends_with_mode_0600_and_rotates() {
        let dir = temp_dir();
        let path = dir.join("writes.jsonl");
        append(&path, &entry("a.md")).unwrap();
        append(&path, &entry("b.md")).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["path"], "a.md");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);

        fs::OpenOptions::new().append(true).open(&path).unwrap().set_len(ROTATE_BYTES).unwrap();
        append(&path, &entry("c.md")).unwrap();
        assert_eq!(lines(&path), 1);
        assert_eq!(fs::metadata(dir.join("writes.jsonl.1")).unwrap().len(), ROTATE_BYTES);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_failed_rotation_keeps_later_entries() {
        let dir = temp_dir();
        let path = dir.join("writes.jsonl");
        // A directory where the rotated file would go makes the rename fail.
        fs::create_dir_all(dir.join("writes.jsonl.1/x")).unwrap();
        fs::write(&path, vec![b'x'; ROTATE_BYTES as usize]).unwrap();
        append(&path, &entry("a.md")).unwrap();
        append(&path, &entry("b.md")).unwrap();
        assert!(fs::read_to_string(&path).unwrap().ends_with("\"bytes_after\":2}\n"));
        assert_eq!(fs::metadata(&path).unwrap().len() as usize, ROTATE_BYTES as usize + 2 * (serde_json::to_vec(&entry("a.md")).unwrap().len() + 1));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_tightens_the_mode_and_shutdown_drains_the_queue() {
        let dir = temp_dir();
        let path = dir.join("writes.jsonl");
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let journal = Journal::open(&dir).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        for i in 0..200 {
            journal.record(entry(&format!("{i}.md")));
        }
        journal.shutdown();
        assert_eq!(lines(&path), 200);
        journal.record(entry("late.md"));
        assert_eq!(journal.dropped(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_full_queue_drops_and_counts() {
        let dir = temp_dir();
        let gate = Arc::new(Mutex::new(()));
        let held = gate.lock().unwrap();
        let journal = Journal::start(dir.join("writes.jsonl"), 4, Some(gate.clone())).unwrap();
        for i in 0..20 {
            journal.record(entry(&format!("{i}.md")));
        }
        // The writer holds at most one entry and the queue four.
        assert!(journal.dropped() >= 15, "{}", journal.dropped());
        drop(held);
        journal.shutdown();
        let written = lines(&dir.join("writes.jsonl")) as u64;
        assert_eq!(written + journal.dropped(), 20);
        fs::remove_dir_all(dir).unwrap();
    }
}
