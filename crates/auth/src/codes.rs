//! Authorization codes. A code is 32 random bytes the client carries through
//! the browser; the server keeps only its SHA-256 and, in memory, what the
//! code stands for. Codes are single use, expire after `CODE_TTL` and don't
//! survive a restart.

use std::collections::HashMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

use crate::VaultCredentials;

/// Most codes held at once, pending and recently used together. Consent
/// needs the owner at a LAN browser, so a handful is plenty.
pub(crate) const MAX_CODES: usize = 32;

/// What a code was issued for.
pub(crate) struct PendingCode {
    pub exp: u64,
    pub creds: VaultCredentials,
    pub client_id: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub resource: String,
    pub scope: Option<String>,
}

pub(crate) enum CodeEntry {
    Pending(PendingCode),
    /// Exchanged; kept until expiry so a second use can revoke the grant
    /// the first produced.
    Used { exp: u64, grant: String },
}

impl CodeEntry {
    fn exp(&self) -> u64 {
        match self {
            CodeEntry::Pending(p) => p.exp,
            CodeEntry::Used { exp, .. } => *exp,
        }
    }
}

#[derive(Default)]
pub(crate) struct Codes {
    entries: HashMap<[u8; 32], CodeEntry>,
}

fn key(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

impl Codes {
    fn purge(&mut self, now: u64) {
        self.entries.retain(|_, e| e.exp() > now);
    }

    /// Stores a new code and returns it, or `None` when too many are held.
    pub(crate) fn issue(&mut self, now: u64, pending: PendingCode) -> Option<String> {
        self.purge(now);
        if self.entries.len() >= MAX_CODES {
            return None;
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).expect("system random source");
        let code = URL_SAFE_NO_PAD.encode(raw);
        self.entries.insert(key(&code), CodeEntry::Pending(pending));
        Some(code)
    }

    /// The live entry for a code, if any.
    pub(crate) fn get(&mut self, now: u64, code: &str) -> Option<&CodeEntry> {
        self.purge(now);
        self.entries.get(&key(code))
    }

    /// Marks a pending code as exchanged for `grant`.
    pub(crate) fn consume(&mut self, code: &str, grant: String) {
        if let Some(e) = self.entries.get_mut(&key(code)) {
            let exp = e.exp();
            *e = CodeEntry::Used { exp, grant };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(exp: u64) -> PendingCode {
        PendingCode {
            exp,
            creds: VaultCredentials { username: "u".into(), password: "p".into(), passphrase: None },
            client_id: "c".into(),
            redirect_uri: "r".into(),
            challenge: "x".into(),
            resource: "res".into(),
            scope: None,
        }
    }

    #[test]
    fn issue_get_consume_expire() {
        let mut c = Codes::default();
        let code = c.issue(100, pending(160)).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(&code).unwrap().len(), 32);
        assert!(matches!(c.get(150, &code), Some(CodeEntry::Pending(_))));
        assert!(c.get(150, "other").is_none());
        c.consume(&code, "g".into());
        assert!(matches!(c.get(150, &code), Some(CodeEntry::Used { grant, .. }) if grant == "g"));
        assert!(c.get(160, &code).is_none(), "expired");
    }

    #[test]
    fn only_hashes_are_kept() {
        let mut c = Codes::default();
        let code = c.issue(0, pending(60)).unwrap();
        assert!(!c.entries.contains_key(URL_SAFE_NO_PAD.decode(&code).unwrap().as_slice()));
        assert!(c.entries.contains_key(&key(&code)));
    }

    #[test]
    fn cap_and_expiry_make_room() {
        let mut c = Codes::default();
        for _ in 0..MAX_CODES {
            assert!(c.issue(0, pending(60)).is_some());
        }
        assert!(c.issue(0, pending(60)).is_none());
        assert!(c.issue(60, pending(120)).is_some(), "expired codes are purged first");
    }
}
