//! Sealed tokens: `base64url(nonce || XChaCha20-Poly1305 ciphertext)` of a JSON
//! payload. Each kind of token is sealed with its own associated data, so a
//! token of one kind never opens as another.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use serde::{de::DeserializeOwned, Serialize};
use zeroize::Zeroizing;

const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Upper bound on a sealed value. `seal` refuses to produce a longer one,
/// so everything it hands out opens again.
pub(crate) const MAX_TOKEN_LEN: usize = 8192;

/// The payload would make a sealed value longer than `MAX_TOKEN_LEN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooLarge;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    Access,
    Refresh,
    Static,
    AuthRequest,
    Csrf,
}

impl Purpose {
    fn aad(self) -> &'static [u8] {
        match self {
            Purpose::Access => b"obsidian-auth/v1/access",
            Purpose::Refresh => b"obsidian-auth/v1/refresh",
            Purpose::Static => b"obsidian-auth/v1/static",
            Purpose::AuthRequest => b"obsidian-auth/v1/authreq",
            Purpose::Csrf => b"obsidian-auth/v1/csrf",
        }
    }
}

pub(crate) struct Sealer {
    cipher: XChaCha20Poly1305,
}

impl Sealer {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
        Self { cipher }
    }

    pub(crate) fn seal<T: Serialize>(&self, purpose: Purpose, value: &T) -> Result<String, TooLarge> {
        let plain = Zeroizing::new(serde_json::to_vec(value).expect("payload serializes"));
        if (NONCE_LEN + plain.len() + TAG_LEN).div_ceil(3) * 4 > MAX_TOKEN_LEN {
            return Err(TooLarge);
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).expect("system random source");
        let nonce = XNonce::from(nonce_bytes);
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: &plain, aad: purpose.aad() })
            .expect("encryption of an in-memory buffer");
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(URL_SAFE_NO_PAD.encode(out))
    }

    /// Returns `None` for anything that isn't a token of this purpose sealed
    /// with this key. Expiry is checked by the caller.
    pub(crate) fn open<T: DeserializeOwned>(&self, purpose: Purpose, token: &str) -> Option<T> {
        if token.len() > MAX_TOKEN_LEN {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(token.as_bytes()).ok()?;
        if raw.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, ct) = raw.split_at(NONCE_LEN);
        let nonce = XNonce::try_from(nonce).ok()?;
        let plain = Zeroizing::new(
            self.cipher
                .decrypt(&nonce, Payload { msg: ct, aad: purpose.aad() })
                .ok()?,
        );
        serde_json::from_slice(&plain).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct P {
        a: String,
        n: u64,
    }

    fn p() -> P {
        P { a: "hello".into(), n: 7 }
    }

    #[test]
    fn round_trip() {
        let s = Sealer::new(&[1; 32]);
        let t = s.seal(Purpose::Access, &p()).unwrap();
        assert_eq!(s.open::<P>(Purpose::Access, &t), Some(p()));
    }

    #[test]
    fn nonces_differ() {
        let s = Sealer::new(&[1; 32]);
        assert_ne!(s.seal(Purpose::Access, &p()).unwrap(), s.seal(Purpose::Access, &p()).unwrap());
    }

    #[test]
    fn cross_purpose_rejected() {
        let s = Sealer::new(&[1; 32]);
        let all = [
            Purpose::Access,
            Purpose::Refresh,
            Purpose::Static,
            Purpose::AuthRequest,
            Purpose::Csrf,
        ];
        for a in all {
            let t = s.seal(a, &p()).unwrap();
            for b in all {
                assert_eq!(s.open::<P>(b, &t).is_some(), a == b, "{a:?} opened as {b:?}");
            }
        }
    }

    #[test]
    fn other_key_rejected() {
        let t = Sealer::new(&[1; 32]).seal(Purpose::Access, &p()).unwrap();
        assert!(Sealer::new(&[2; 32]).open::<P>(Purpose::Access, &t).is_none());
    }

    #[test]
    fn tampered_rejected() {
        let s = Sealer::new(&[1; 32]);
        let t = s.seal(Purpose::Access, &p()).unwrap();
        let mut raw = URL_SAFE_NO_PAD.decode(&t).unwrap();
        for i in [0, NONCE_LEN, raw.len() - 1] {
            raw[i] ^= 1;
            assert!(s.open::<P>(Purpose::Access, &URL_SAFE_NO_PAD.encode(&raw)).is_none());
            raw[i] ^= 1;
        }
        assert!(s.open::<P>(Purpose::Access, &t[..t.len() - 2]).is_none());
        assert!(s.open::<P>(Purpose::Access, "").is_none());
        assert!(s.open::<P>(Purpose::Access, "not base64 !!").is_none());
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;

    #[test]
    fn seal_refuses_what_open_would_refuse() {
        let s = Sealer::new(&[1; 32]);
        // Every length around the limit: what seal returns always opens.
        let mut largest = 0;
        for n in 6000..6200 {
            let v = "a".repeat(n);
            match s.seal(Purpose::Access, &v) {
                Ok(t) => {
                    assert!(t.len() <= MAX_TOKEN_LEN);
                    assert_eq!(s.open::<String>(Purpose::Access, &t), Some(v));
                    largest = n;
                }
                Err(TooLarge) => assert!(n > largest),
            }
        }
        assert!(largest > 6000 && largest < 6199, "{largest}");
    }
}
