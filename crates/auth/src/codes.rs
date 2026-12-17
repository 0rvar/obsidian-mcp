//! Authorization codes. A code is 32 random bytes the client carries through
//! the browser; the server keeps only its SHA-256 and, in memory, what the
//! code stands for. Codes are single use, expire after `CODE_TTL` and don't
//! survive a restart.

use std::collections::HashMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

use crate::VaultCredentials;

/// Most codes held at once, in every state. Consent needs the owner at a
/// LAN browser, so a handful is plenty.
pub(crate) const MAX_CODES: usize = 32;

/// What a code is bound to. An exchange, and a replay of a used code, must
/// match it before anything happens.
pub(crate) struct Binding {
    pub client_id: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub resource: String,
}

pub(crate) enum CodeState {
    Pending { creds: VaultCredentials, scope: Option<String> },
    /// An exchange is saving the grant.
    InFlight,
    /// Exchanged; kept until expiry so a second use can revoke the grant
    /// the first produced.
    Used { grant: String },
}

pub(crate) struct CodeEntry {
    pub exp: u64,
    pub binding: Binding,
    pub state: CodeState,
}

#[derive(Default)]
pub(crate) struct Codes {
    entries: HashMap<[u8; 32], CodeEntry>,
}

/// Length of a code as handed out: 32 bytes in unpadded base64url.
pub(crate) const CODE_LEN: usize = 43;

/// Whether `code` has the shape of a code this server issues. Checked
/// before taking the code lock or hashing anything.
pub(crate) fn well_formed(code: &str) -> bool {
    code.len() == CODE_LEN && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn key(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

impl Codes {
    fn purge(&mut self, now: u64) {
        self.entries.retain(|_, e| e.exp > now);
    }

    /// Stores a new pending code and returns it, or `None` when too many are
    /// held.
    pub(crate) fn issue(
        &mut self,
        now: u64,
        exp: u64,
        binding: Binding,
        creds: VaultCredentials,
        scope: Option<String>,
    ) -> Option<String> {
        self.purge(now);
        if self.entries.len() >= MAX_CODES {
            return None;
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).expect("system random source");
        let code = URL_SAFE_NO_PAD.encode(raw);
        self.entries.insert(key(&code), CodeEntry { exp, binding, state: CodeState::Pending { creds, scope } });
        Some(code)
    }

    /// The live entry for a code, if any.
    pub(crate) fn get_mut(&mut self, now: u64, code: &str) -> Option<&mut CodeEntry> {
        self.purge(now);
        self.entries.get_mut(&key(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Binding {
        Binding { client_id: "c".into(), redirect_uri: "r".into(), challenge: "x".into(), resource: "res".into() }
    }

    fn creds() -> VaultCredentials {
        VaultCredentials { username: "u".into(), password: "p".into(), passphrase: None }
    }

    #[test]
    fn issue_get_expire() {
        let mut c = Codes::default();
        let code = c.issue(100, 160, binding(), creds(), None).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(&code).unwrap().len(), 32);
        assert!(well_formed(&code));
        assert!(!well_formed(&code[1..]));
        assert!(!well_formed(&format!("{code}A")));
        assert!(!well_formed(&format!("{}=", &code[1..])));
        assert!(matches!(c.get_mut(150, &code).map(|e| &e.state), Some(CodeState::Pending { .. })));
        assert!(c.get_mut(150, "other").is_none());
        c.get_mut(150, &code).unwrap().state = CodeState::Used { grant: "g".into() };
        assert!(matches!(c.get_mut(150, &code).map(|e| &e.state), Some(CodeState::Used { grant }) if grant == "g"));
        assert!(c.get_mut(160, &code).is_none(), "expired");
    }

    #[test]
    fn only_hashes_are_kept() {
        let mut c = Codes::default();
        let code = c.issue(0, 60, binding(), creds(), None).unwrap();
        assert!(!c.entries.contains_key(URL_SAFE_NO_PAD.decode(&code).unwrap().as_slice()));
        assert!(c.entries.contains_key(&key(&code)));
    }

    #[test]
    fn cap_and_expiry_make_room() {
        let mut c = Codes::default();
        for _ in 0..MAX_CODES {
            assert!(c.issue(0, 60, binding(), creds(), None).is_some());
        }
        assert!(c.issue(0, 60, binding(), creds(), None).is_none());
        assert!(c.issue(60, 120, binding(), creds(), None).is_some(), "expired codes are purged first");
    }
}
