//! Login sessions for the `/tokens` page: in memory only, a fixed lifetime
//! from login, a small cap on how many live at once.

use std::collections::HashMap;
use std::sync::Arc;

use axum::http::{header, HeaderMap, HeaderValue};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

use crate::{ItemOutcome, VaultCredentials};

/// How long a session lasts from login. It is not extended by use.
pub(crate) const SESSION_TTL: u64 = 15 * 60;
/// Live sessions at most; a new login evicts the oldest.
pub(crate) const MAX_SESSIONS: usize = 8;
pub(crate) const COOKIE_NAME: &str = "tokens_session";
/// How often expired sessions are dropped (and their logins wiped) when no
/// request comes to do it.
pub(crate) const SESSION_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// What a request's cookie resolved to.
#[derive(Clone)]
pub(crate) struct Current {
    /// The hash of the session id, which forms are bound to.
    pub key: String,
    pub creds: Arc<VaultCredentials>,
}

struct Session {
    creds: Arc<VaultCredentials>,
    /// Login order, for evicting the oldest.
    seq: u64,
    expires: u64,
    /// Results of the last section action, shown once on the next page.
    outcomes: Option<Vec<ItemOutcome>>,
}

#[derive(Default)]
pub(crate) struct Sessions {
    /// Keyed by the SHA-256 of the session id; the id itself is only in the
    /// cookie.
    map: HashMap<String, Session>,
    next_seq: u64,
}

fn key_of(id: &str) -> Option<String> {
    let raw = URL_SAFE_NO_PAD.decode(id).ok()?;
    if raw.len() != 32 {
        return None;
    }
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(&raw)))
}

impl Sessions {
    pub(crate) fn sweep(&mut self, now: u64) {
        self.map.retain(|_, s| now < s.expires);
    }

    /// A new session for `creds`; returns the id for the cookie.
    pub(crate) fn create(&mut self, creds: VaultCredentials, now: u64) -> String {
        self.sweep(now);
        while self.map.len() >= MAX_SESSIONS {
            let oldest = self.map.iter().min_by_key(|(_, s)| s.seq).map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.map.remove(&k),
                None => break,
            };
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).expect("system random source");
        let id = URL_SAFE_NO_PAD.encode(raw);
        let key = URL_SAFE_NO_PAD.encode(Sha256::digest(raw));
        self.next_seq += 1;
        self.map.insert(
            key,
            Session { creds: Arc::new(creds), seq: self.next_seq, expires: now + SESSION_TTL, outcomes: None },
        );
        id
    }

    /// The live session the id names.
    pub(crate) fn get(&mut self, id: &str, now: u64) -> Option<Current> {
        self.sweep(now);
        let key = key_of(id)?;
        let s = self.map.get(&key)?;
        Some(Current { key, creds: s.creds.clone() })
    }

    pub(crate) fn remove(&mut self, key: &str) {
        self.map.remove(key);
    }

    /// Adds to the outcomes waiting to be shown, so actions that finish
    /// before the page is loaded again are all reported.
    pub(crate) fn add_outcomes(&mut self, key: &str, outcomes: Vec<ItemOutcome>) {
        if let Some(s) = self.map.get_mut(key) {
            s.outcomes.get_or_insert_with(Vec::new).extend(outcomes);
        }
    }

    pub(crate) fn take_outcomes(&mut self, key: &str) -> Option<Vec<ItemOutcome>> {
        self.map.get_mut(key).and_then(|s| s.outcomes.take())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }
}

/// Every session id the request's cookies carry. A site on a parent
/// domain can add values of its own, so the caller takes the one that names
/// a live session.
pub(crate) fn cookie_ids(headers: &HeaderMap) -> Vec<String> {
    let mut found = Vec::new();
    for h in headers.get_all(header::COOKIE) {
        let Ok(h) = h.to_str() else { continue };
        for pair in h.split(';') {
            if let Some((name, value)) = pair.trim().split_once('=') {
                if name == COOKIE_NAME {
                    found.push(value.to_string());
                }
            }
        }
    }
    found
}

/// `Set-Cookie` for a new session, or to clear it when `id` is `None`.
pub(crate) fn set_cookie(id: Option<&str>, secure: bool) -> HeaderValue {
    let (value, max_age) = match id {
        Some(id) => (id, SESSION_TTL),
        None => ("", 0),
    };
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={value}; Path=/tokens; Max-Age={max_age}; HttpOnly; SameSite=Strict{secure}"
    ))
    .expect("cookie is ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(u: &str) -> VaultCredentials {
        VaultCredentials { username: u.into(), password: "p".into(), passphrase: None }
    }

    #[test]
    fn lifetime_cap_and_ids() {
        let mut s = Sessions::default();
        let a = s.create(creds("a"), 100);
        assert_eq!(a.len(), 43);
        assert!(s.get(&a, 100 + SESSION_TTL - 1).is_some());
        assert!(s.get(&a, 100 + SESSION_TTL).is_none());
        assert_eq!(s.len(), 0);

        let first = s.create(creds("first"), 1);
        let rest: Vec<String> = (0..MAX_SESSIONS - 1).map(|i| s.create(creds("x"), 2 + i as u64)).collect();
        assert_eq!(s.len(), MAX_SESSIONS);
        let newest = s.create(creds("new"), 50);
        assert_eq!(s.len(), MAX_SESSIONS);
        assert!(s.get(&first, 60).is_none());
        assert!(s.get(&newest, 60).is_some() && rest.iter().all(|r| s.get(r, 60).is_some()));
        // The map holds hashes, never the id itself.
        assert!(!s.map.contains_key(&newest));
        assert!(s.get("not an id", 60).is_none() && s.get(&"A".repeat(43), 60).is_none());
    }

    #[test]
    fn same_second_logins_go_in_login_order() {
        let mut s = Sessions::default();
        let ids: Vec<String> = (0..MAX_SESSIONS + 3).map(|_| s.create(creds("x"), 7)).collect();
        for (i, id) in ids.iter().enumerate() {
            assert_eq!(s.get(id, 7).is_some(), i >= 3, "session {i}");
        }
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, "a=b; tokens_session=xyz; c=d".parse().unwrap());
        assert_eq!(cookie_ids(&h), ["xyz"]);
        h.append(header::COOKIE, "tokens_session=other".parse().unwrap());
        assert_eq!(cookie_ids(&h), ["xyz", "other"]);
        assert_eq!(
            set_cookie(Some("id"), true),
            "tokens_session=id; Path=/tokens; Max-Age=900; HttpOnly; SameSite=Strict; Secure"
        );
        assert_eq!(set_cookie(None, false), "tokens_session=; Path=/tokens; Max-Age=0; HttpOnly; SameSite=Strict");
    }
}
