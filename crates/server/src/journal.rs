//! `writes.jsonl`: one line per write through the tools, without note
//! content, so a change made through the server can be traced afterwards.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use serde::Serialize;

/// The journal is moved to `writes.jsonl.1` (replacing an older one) once
/// it reaches this size.
pub const ROTATE_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    /// RFC 3339, UTC.
    pub time: String,
    pub grant_id: String,
    pub tool: &'static str,
    /// `ok`, or `unconfirmed` when the vault could not tell whether the
    /// write was saved.
    pub outcome: &'static str,
    pub path: String,
    pub version_before: Option<String>,
    pub version_after: Option<String>,
    pub bytes_before: Option<usize>,
    pub bytes_after: Option<usize>,
}

/// Appends entries on a thread of its own, so requests never wait on disk.
#[derive(Clone)]
pub struct Journal {
    tx: mpsc::Sender<Entry>,
}

impl Journal {
    pub fn open(state_dir: &Path) -> Self {
        let path = state_dir.join("writes.jsonl");
        let (tx, rx) = mpsc::channel::<Entry>();
        std::thread::Builder::new()
            .name("write-journal".into())
            .spawn(move || {
                for entry in rx {
                    if let Err(error) = append(&path, &entry) {
                        tracing::error!(%error, journal = %path.display(), "could not write the write journal");
                    }
                }
            })
            .expect("spawning the journal thread");
        Self { tx }
    }

    pub fn record(&self, entry: Entry) {
        if self.tx.send(entry).is_err() {
            tracing::error!("the write journal thread has stopped");
        }
    }
}

fn append(path: &PathBuf, entry: &Entry) -> std::io::Result<()> {
    if fs::metadata(path).is_ok_and(|m| m.len() >= ROTATE_BYTES) {
        let mut rotated = path.clone().into_os_string();
        rotated.push(".1");
        fs::rename(path, rotated)?;
    }
    let mut line = serde_json::to_vec(entry).map_err(std::io::Error::other)?;
    line.push(b'\n');
    let mut file = OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    file.write_all(&line)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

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
        }
    }

    #[test]
    fn appends_with_mode_0600_and_rotates() {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let dir = std::env::temp_dir().join(format!("obsidian-mcp-journal-{}", u64::from_le_bytes(r)));
        fs::create_dir_all(&dir).unwrap();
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
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
        assert_eq!(fs::metadata(dir.join("writes.jsonl.1")).unwrap().len(), ROTATE_BYTES);
        fs::remove_dir_all(dir).unwrap();
    }
}
