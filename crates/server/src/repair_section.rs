//! The `/tokens` page's section for notes stored in the shape LiveSync
//! itself never writes: lists them and repairs one or all.
//!
//! Viewing the page never opens or replaces a vault: it lists from the vault
//! already open with the session's login, so a page login with another
//! CouchDB user than the tokens carry doesn't reload the mirror under the
//! MCP clients. Opening takes the Load button. Repairs run in a task of
//! their own, so they finish when the browser goes away, and each attempt
//! adds a line to `writes.jsonl`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use livesync_core::SyncBackend;
use obsidian_auth::{
    ActResult, ItemAction, ItemOutcome, SectionAction, SectionItem, SectionView, Target, TokensSection,
    VaultCredentials,
};
use obsidian_vault::{LegacyNote, RepairOutcome, Vault, VaultError};

use crate::holder::{Fingerprint, Peek, VaultHolder};
use crate::journal::{Entry, Journal, TOKENS_PAGE};

const REPAIR: &str = "repair";
const LOAD: &str = "load";

/// How long a listing is reused before the mirror is walked again. Any
/// action clears it.
const LIST_TTL: Duration = Duration::from_secs(30);

/// How long a view waits for a listing in progress before saying so. Below
/// the page's own limit for the section.
const LIST_WAIT: Duration = Duration::from_secs(8);

/// How long a request waits for its repair or load before answering; the
/// work goes on after that.
const ACT_WAIT: Duration = Duration::from_secs(25);

const STILL_RUNNING: &str = "still running; it finishes on its own. Reload the page later: \
writes.jsonl in the server's state directory has a line for each note.";

pub struct RepairSection<B: SyncBackend + 'static> {
    inner: Arc<Inner<B>>,
}

struct Inner<B: SyncBackend + 'static> {
    holder: Arc<VaultHolder<B>>,
    journal: Journal,
    /// One repair or load at a time.
    busy: Arc<tokio::sync::Mutex<()>>,
    listing: Mutex<Listing>,
    /// Woken when a listing task ends.
    listed: tokio::sync::Notify,
}

/// The cached list of old-format notes. A listing walks the mirror and asks
/// CouchDB about each old-format note, which can outlast a page view, so it
/// runs in a task of its own, one at a time, and keeps its result for the
/// next view.
#[derive(Default)]
struct Listing {
    /// Bumped by every repair or load; a listing that started under an
    /// older generation doesn't store its result.
    generation: u64,
    running: bool,
    last: Option<Listed>,
}

struct Listed {
    fingerprint: Fingerprint,
    at: Instant,
    result: Result<Vec<LegacyNote>, ListFailure>,
}

/// A listing that failed: shown to the next view, then forgotten.
#[derive(Clone)]
enum ListFailure {
    Rejected,
    Text(String),
}

/// What a view or action can do with the session's login.
enum Opened<B: SyncBackend + 'static> {
    Ready(Vault<B>),
    /// The text to show, and the buttons that go with it.
    Not(String, bool),
    Rejected,
}

impl<B: SyncBackend + 'static> RepairSection<B> {
    pub fn new(holder: Arc<VaultHolder<B>>, journal: Journal) -> Self {
        Self {
            inner: Arc::new(Inner {
                holder,
                journal,
                busy: Arc::new(tokio::sync::Mutex::new(())),
                listing: Mutex::new(Listing::default()),
                listed: tokio::sync::Notify::new(),
            }),
        }
    }
}

impl<B: SyncBackend + 'static> Inner<B> {
    /// The vault already open with this login. Never connects.
    fn opened(&self, creds: &VaultCredentials) -> Opened<B> {
        match self.holder.peek(creds) {
            Peek::Open(v) if v.ready() => Opened::Ready(v),
            Peek::Open(_) => Opened::Not("The vault is still loading. Reload the page in a moment.".into(), false),
            Peek::Rejected => Opened::Rejected,
            Peek::Other => Opened::Not(
                "The vault is open with another login, presumably the one your tokens carry. Loading it with \
this login closes that connection, and MCP clients load the vault again on their next call."
                    .into(),
                true,
            ),
            Peek::Closed => Opened::Not("The vault isn't open with this login.".into(), true),
        }
    }

    fn listing(&self) -> std::sync::MutexGuard<'_, Listing> {
        self.listing.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn forget_list(&self) {
        let mut l = self.listing();
        l.generation += 1;
        l.last = None;
    }

    /// The stored listing for this login, if recent. A failure is returned
    /// once.
    fn stored(&self, fingerprint: &Fingerprint) -> Option<Result<Vec<LegacyNote>, ListFailure>> {
        let mut l = self.listing();
        let last = l.last.as_ref().filter(|last| last.fingerprint.matches(fingerprint) && last.at.elapsed() < LIST_TTL)?;
        match &last.result {
            Ok(notes) => Some(Ok(notes.clone())),
            Err(_) => l.last.take().map(|last| last.result),
        }
    }

    /// The old-format notes for this login: the stored listing when recent,
    /// otherwise from a listing task, started unless one is running, waited
    /// for up to [`LIST_WAIT`]. `None` while it is still running.
    async fn list(self: &Arc<Self>, creds: &VaultCredentials, vault: &Vault<B>) -> Option<Result<Vec<LegacyNote>, ListFailure>> {
        let fingerprint = self.holder.fingerprint(creds);
        let done = self.listed.notified();
        tokio::pin!(done);
        done.as_mut().enable();
        if let Some(found) = self.stored(&fingerprint) {
            return Some(found);
        }
        {
            let mut l = self.listing();
            if !l.running {
                l.running = true;
                let generation = l.generation;
                let (inner, creds, vault) = (self.clone(), creds.clone(), vault.clone());
                tokio::spawn(async move { inner.refresh(&creds, &vault, fingerprint, generation).await });
            }
        }
        let _ = tokio::time::timeout(LIST_WAIT, done).await;
        self.stored(&fingerprint)
    }

    async fn refresh(&self, creds: &VaultCredentials, vault: &Vault<B>, fingerprint: Fingerprint, generation: u64) {
        let result = match vault.legacy_shape_notes().await {
            Ok(notes) => Ok(notes),
            Err(VaultError::CredentialsRejected) => {
                self.holder.discard(&fingerprint);
                Err(ListFailure::Rejected)
            }
            Err(e) => Err(ListFailure::Text(self.explain(creds, &e))),
        };
        self.store(fingerprint, generation, result);
        self.listed.notify_waiters();
    }

    /// Ends a listing task; its result is kept unless a repair or load came
    /// after it started.
    fn store(&self, fingerprint: Fingerprint, generation: u64, result: Result<Vec<LegacyNote>, ListFailure>) {
        let mut l = self.listing();
        l.running = false;
        if l.generation == generation {
            l.last = Some(Listed { fingerprint, at: Instant::now(), result });
        }
    }

    /// Text for an error. A refused login or a rebuilt database drops the
    /// vault, as a tool call does.
    fn explain(&self, creds: &VaultCredentials, e: &VaultError) -> String {
        match e {
            VaultError::CredentialsRejected => {
                self.holder.discard(&self.holder.fingerprint(creds));
                "The vault refused this login.".into()
            }
            VaultError::Rebuilt => {
                self.holder.discard(&self.holder.fingerprint(creds));
                "The vault's database was rebuilt. Press Load to open it again.".into()
            }
            VaultError::NotReady => "The vault is still loading. Reload the page in a moment.".into(),
            VaultError::Unavailable => "The vault could not be reached. Try again shortly.".into(),
            other => other.to_string(),
        }
    }

    /// Repairs `paths` in order, writing a journal line for each attempt.
    /// Stops at a refused login, a rebuilt database or a repair that could
    /// not be confirmed, and says how many were left.
    async fn repair(&self, creds: &VaultCredentials, vault: &Vault<B>, paths: Vec<String>, known: &[LegacyNote]) -> ActResult {
        let mut result = ActResult::default();
        let total = paths.len();
        for (done, path) in paths.into_iter().enumerate() {
            let before = known.iter().find(|n| n.path == path);
            let outcome = vault.repair_legacy_shape(&path).await;
            self.journal.record(journal_entry(&path, before, &outcome));
            let stop = match &outcome {
                RepairOutcome::Failed(e) => {
                    let rejected = matches!(e, VaultError::CredentialsRejected);
                    result.login_rejected |= rejected;
                    rejected || matches!(e, VaultError::Rebuilt)
                }
                RepairOutcome::Unverified { .. } => true,
                _ => false,
            };
            let (ok, text) = match &outcome {
                RepairOutcome::Failed(e) => (false, format!("failed, the note is unchanged: {}", self.explain(creds, e))),
                o => outcome_text(o),
            };
            tracing::info!(ok, "tokens page: old-format note repair");
            result.outcomes.push(ItemOutcome { item: path, text, ok });
            if stop {
                let left = total - done - 1;
                if left > 0 {
                    result.outcomes.push(ItemOutcome {
                        item: "Repair all".into(),
                        text: format!(
                            "stopped here; {left} note{} left untouched",
                            if left == 1 { " was" } else { "s were" }
                        ),
                        ok: false,
                    });
                }
                break;
            }
        }
        self.forget_list();
        result
    }
}

fn journal_entry(path: &str, before: Option<&LegacyNote>, outcome: &RepairOutcome) -> Entry {
    let (name, after, rev, reason) = match outcome {
        RepairOutcome::Repaired { rev, version, .. } => ("ok", Some(version.clone()), Some(rev.clone()), None),
        RepairOutcome::Skipped { reason } => ("skipped", None, None, Some(reason.to_string())),
        RepairOutcome::Failed(e) => ("failed", None, None, Some(e.to_string())),
        RepairOutcome::Unverified { rev, reason, .. } => ("unconfirmed", None, rev.clone(), Some(reason.clone())),
    };
    let bytes_after = after.as_ref().and(before.map(|n| n.bytes));
    Entry {
        time: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        grant_id: TOKENS_PAGE.into(),
        tool: "repair",
        outcome: name,
        path: path.to_string(),
        version_before: before.map(|n| n.version.clone()),
        version_after: after,
        bytes_before: before.map(|n| n.bytes),
        bytes_after,
        rev,
        reason,
    }
}

fn outcome_text(o: &RepairOutcome) -> (bool, String) {
    match o {
        RepairOutcome::Repaired { .. } => (true, "repaired".into()),
        RepairOutcome::Skipped { reason } => (false, format!("skipped: {reason}")),
        RepairOutcome::Failed(error) => (false, format!("failed, the note is unchanged: {error}")),
        RepairOutcome::Unverified { reason, .. } => (false, format!("not confirmed: {reason}. Check the note by hand.")),
    }
}

fn format_mtime(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// An item id a form carries unchanged, whatever the path holds (a line
/// break or NUL would be rewritten by the browser).
fn item_id(path: &str) -> String {
    path.bytes().map(|b| format!("{b:02x}")).collect()
}

fn item_path(id: &str) -> Option<String> {
    if !id.len().is_multiple_of(2) {
        return None;
    }
    let bytes = (0..id.len())
        .step_by(2)
        .map(|i| {
            id.get(i..i + 2)
                .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        })
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok()
}

fn load_button() -> SectionAction {
    SectionAction { name: LOAD.into(), label: "Load".into(), confirm: None, carries: None }
}

/// Why the page offers no repair for this note, in plain words.
fn blocked(n: &LegacyNote) -> Option<String> {
    if n.conflicts > 0 {
        return Some("Resolve the conflict in Obsidian first.".into());
    }
    n.blocked.clone()
}

/// The notes a "Repair all" covers, as its form carries them: hex path and
/// version per note, separated by spaces.
fn carried_set(notes: &[&LegacyNote]) -> String {
    notes.iter().map(|n| format!("{}.{}", item_id(&n.path), n.version)).collect::<Vec<_>>().join(" ")
}

fn shown_set(carried: &str) -> Option<Vec<(String, String)>> {
    carried
        .split(' ')
        .map(|entry| {
            let (id, version) = entry.split_once('.')?;
            Some((item_path(id)?, version.to_string()))
        })
        .collect()
}

fn one(item: &str, text: impl Into<String>, ok: bool) -> ActResult {
    ActResult { outcomes: vec![ItemOutcome { item: item.into(), text: text.into(), ok }], login_rejected: false }
}

// async-trait marks the boxed future #[must_use], which it already is.
#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
impl<B: SyncBackend + 'static> TokensSection for RepairSection<B> {
    fn title(&self) -> String {
        "Notes in the old format".into()
    }

    async fn view(&self, creds: &VaultCredentials) -> SectionView {
        let inner = &self.inner;
        let status = |s: String| SectionView { status: vec![s], ..Default::default() };
        let vault = match inner.opened(creds) {
            Opened::Ready(v) => v,
            Opened::Rejected => return SectionView { login_rejected: true, ..Default::default() },
            Opened::Not(msg, load) => {
                let mut v = status(msg);
                if load {
                    v.status.push("Press Load to open it with this login and list the notes in the old format.".into());
                    v.actions.push(load_button());
                }
                return v;
            }
        };
        let notes = match inner.list(creds, &vault).await {
            Some(Ok(n)) => n,
            Some(Err(ListFailure::Rejected)) => return SectionView { login_rejected: true, ..Default::default() },
            Some(Err(ListFailure::Text(e))) => return status(e),
            None => return status("Still listing the notes in the old format. Reload the page in a moment.".into()),
        };
        if notes.is_empty() {
            return status("No notes are stored in the old format.".into());
        }
        let repairable: Vec<&LegacyNote> = notes.iter().filter(|n| blocked(n).is_none()).collect();
        let plural = |n: usize| if n == 1 { "" } else { "s" };
        let mut status = vec![
            format!(
                "{} note{} stored in a format LiveSync doesn't write. Repairing rewrites a note in LiveSync's format \
with the same text and times; a note that changed since it was loaded is skipped.",
                notes.len(),
                if notes.len() == 1 { " is" } else { "s are" },
            ),
            "Repair while your devices are synced and idle. A device that has stopped syncing at one of these \
notes starts again only when all of them are repaired. Repair one first and look at it in Obsidian before \
repairing the rest."
                .into(),
        ];
        let left_out = notes.len() - repairable.len();
        if left_out > 0 {
            status.push(format!(
                "{left_out} note{} can't be repaired here; the reason is in {}.",
                if left_out == 1 { "" } else { "s" },
                if left_out == 1 { "its row" } else { "their rows" },
            ));
        }
        SectionView {
            status,
            columns: vec!["Note".into(), "Modified".into(), "Bytes".into(), "Version".into(), "Conflicts".into()],
            items: notes
                .iter()
                .map(|n| SectionItem {
                    id: item_id(&n.path),
                    cells: vec![
                        n.path.clone(),
                        format_mtime(n.mtime),
                        n.bytes.to_string(),
                        n.version.clone(),
                        n.conflicts.to_string(),
                    ],
                    blocked: blocked(n),
                })
                .collect(),
            item_actions: vec![ItemAction { name: REPAIR.into(), label: "Repair".into() }],
            actions: if !repairable.is_empty() {
                let count = repairable.len();
                vec![SectionAction {
                    name: REPAIR.into(),
                    label: "Repair all".into(),
                    confirm: Some(format!("Repair all {count} note{} listed with a Repair button", plural(count))),
                    carries: Some(carried_set(&repairable)),
                }]
            } else {
                Vec::new()
            },
            login_rejected: false,
        }
    }

    async fn act(&self, creds: &VaultCredentials, action: &str, target: Target<'_>) -> ActResult {
        let inner = self.inner.clone();
        // One note, or the set the page showed.
        let (item, shown) = match (action, target) {
            (LOAD, Target::Section { .. }) => (None, None),
            (REPAIR, Target::Item(id)) => match item_path(id) {
                Some(path) => (Some(path), None),
                None => return one("Repair", "unknown note", false),
            },
            (REPAIR, Target::Section { confirmed: false, .. }) => {
                return one("Repair all", "nothing done: tick the box to confirm", false);
            }
            (REPAIR, Target::Section { confirmed: true, carried }) => match carried.and_then(shown_set) {
                Some(shown) => (None, Some(shown)),
                None => return one("Repair all", "nothing done: reload the page and try again", false),
            },
            _ => return one(action, "unknown action", false),
        };
        let label = item.clone().unwrap_or_else(|| if action == LOAD { "Load" } else { "Repair all" }.into());
        let Ok(busy) = inner.busy.clone().try_lock_owned() else {
            return one(&label, "another repair or load is running; reload the page in a moment", false);
        };
        let creds = creds.clone();
        let load = action == LOAD;
        let task_label = label.clone();
        let work = tokio::spawn(async move {
            let label = task_label;
            let _busy = busy;
            inner.forget_list();
            if load {
                return match inner.holder.vault(&creds).await {
                    Ok(_) => one("Load", "the vault is open with this login", true),
                    Err(VaultError::CredentialsRejected) => ActResult { login_rejected: true, ..Default::default() },
                    Err(e) => one("Load", inner.explain(&creds, &e), false),
                };
            }
            let vault = match inner.opened(&creds) {
                Opened::Ready(v) => v,
                Opened::Rejected => return ActResult { login_rejected: true, ..Default::default() },
                Opened::Not(msg, _) => return one(&label, format!("nothing done: {msg}"), false),
            };
            let known = match vault.legacy_shape_notes().await {
                Ok(n) => n,
                Err(VaultError::CredentialsRejected) => {
                    inner.holder.discard(&inner.holder.fingerprint(&creds));
                    return ActResult { login_rejected: true, ..Default::default() };
                }
                Err(e) => return one(&label, inner.explain(&creds, &e), false),
            };
            let Some(shown) = shown else {
                return inner.repair(&creds, &vault, item.into_iter().collect(), &known).await;
            };
            // Only what the page showed, and only as it was shown.
            let mut skipped = Vec::new();
            let mut paths = Vec::new();
            for (path, version) in &shown {
                let text = match known.iter().find(|n| &n.path == path) {
                    None => Some("skipped: no longer stored in the old format, or gone".to_string()),
                    Some(n) if &n.version != version => {
                        Some("skipped: it changed after the page was shown; reload to see it".into())
                    }
                    Some(n) => blocked(n).map(|why| format!("skipped: {why}")),
                };
                match text {
                    Some(text) => skipped.push(ItemOutcome { item: path.clone(), text, ok: false }),
                    None => paths.push(path.clone()),
                }
            }
            let new = known
                .iter()
                .filter(|n| blocked(n).is_none() && !shown.iter().any(|(p, _)| p == &n.path))
                .count();
            let mut result = inner.repair(&creds, &vault, paths, &known).await;
            result.outcomes.splice(0..0, skipped);
            if new > 0 {
                result.outcomes.push(ItemOutcome {
                    item: "Repair all".into(),
                    text: format!(
                        "{new} note{} in the old format appeared after the page was shown and {} not included; reload to see {}",
                        if new == 1 { "" } else { "s" },
                        if new == 1 { "was" } else { "were" },
                        if new == 1 { "it" } else { "them" },
                    ),
                    ok: false,
                });
            }
            result
        });
        match tokio::time::timeout(ACT_WAIT, work).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => one(&label, "stopped by an internal error; see the server log and writes.jsonl", false),
            Err(_) => one(&label, STILL_RUNNING, false),
        }
    }
}

#[cfg(test)]
mod tests {
    use obsidian_vault::memory::MemoryBackend;
    use obsidian_vault::Credentials;

    use super::*;
    use crate::holder::Connector;

    struct NoConnect;

    #[async_trait::async_trait]
    impl Connector<MemoryBackend> for NoConnect {
        async fn connect(&self, _: &Credentials) -> Result<Vault<MemoryBackend>, VaultError> {
            Err(VaultError::Unavailable)
        }
    }

    fn note(path: &str) -> LegacyNote {
        LegacyNote {
            path: path.into(),
            mtime: 0,
            bytes: 1,
            version: "aaaaaaaaaaaa".into(),
            conflicts: 0,
            blocked: None,
        }
    }

    #[test]
    fn rows_that_cannot_be_repaired_say_why() {
        assert_eq!(blocked(&note("a.md")), None);
        let refused = LegacyNote { blocked: Some("Another note has this path.".into()), ..note("b.md") };
        assert_eq!(blocked(&refused).as_deref(), Some("Another note has this path."));
        let conflicted = LegacyNote { conflicts: 2, ..refused };
        assert_eq!(blocked(&conflicted).as_deref(), Some("Resolve the conflict in Obsidian first."));
    }

    #[test]
    fn the_shown_set_comes_back_as_shown() {
        let a = note("line\nbreak.md");
        let b = LegacyNote { version: "bbbbbbbbbbbb".into(), ..note("Café.md") };
        let carried = carried_set(&[&a, &b]);
        assert!(!carried.contains(['\n', '+']));
        assert_eq!(
            shown_set(&carried).unwrap(),
            [(a.path.clone(), a.version.clone()), (b.path.clone(), b.version.clone())]
        );
        for bad in ["", "6162", "6162.v x", "zz.v", "6162.v  6364.v"] {
            assert_eq!(shown_set(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_listing_from_before_a_repair_is_not_kept() {
        let dir = std::env::temp_dir().join(format!("obsidian-mcp-listing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let section = RepairSection::new(Arc::new(VaultHolder::new(NoConnect)), Journal::open(&dir).unwrap());
        let inner = &section.inner;
        let creds = VaultCredentials { username: "u".into(), password: "p".into(), passphrase: None };
        let fp = inner.holder.fingerprint(&creds);
        let started = inner.listing().generation;
        inner.forget_list();
        inner.store(fp, started, Ok(vec![note("old.md")]));
        assert!(inner.stored(&fp).is_none(), "a stale listing was kept");
        assert!(!inner.listing().running);
        let now = inner.listing().generation;
        inner.store(fp, now, Ok(vec![note("new.md")]));
        assert_eq!(inner.stored(&fp).unwrap().ok().unwrap(), [note("new.md")]);
        // Another login doesn't get it.
        let other = VaultCredentials { username: "v".into(), password: "p".into(), passphrase: None };
        assert!(inner.stored(&inner.holder.fingerprint(&other)).is_none());
        // A failure is shown once.
        inner.store(fp, now, Err(ListFailure::Text("down".into())));
        assert!(matches!(inner.stored(&fp), Some(Err(ListFailure::Text(_)))));
        assert!(inner.stored(&fp).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn item_ids_carry_any_path() {
        for path in ["a.md", "line\r\nbreak.md", "nul\0.md", "Café/ö.md", ""] {
            let id = item_id(path);
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(item_path(&id).as_deref(), Some(path));
        }
        for bad in ["a", "zz", "ff", "c3", "+f+f", "-1", " f"] {
            assert_eq!(item_path(bad), None, "{bad}");
        }
    }
}
