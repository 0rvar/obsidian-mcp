//! Payloads carried inside sealed tokens and forms.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The vault login a grant uses. Nothing secret is written to disk: on the
/// wire the credentials travel only inside sealed tokens, and the state file
/// lists grants without them. The running process does hold them in memory:
/// pending authorization codes, the requests in flight, and whatever the
/// server keeps for active grants (an open vault per grant, for instance).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultCredentials {
    #[serde(rename = "u")]
    pub username: String,
    #[serde(rename = "p")]
    pub password: String,
    #[serde(rename = "e", default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for VaultCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultCredentials")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .field("passphrase", &self.passphrase.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Access, refresh and static tokens. `exp` is absent only for static tokens.
#[derive(Serialize, Deserialize)]
pub(crate) struct TokenClaims {
    pub jti: String,
    pub gid: String,
    pub iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
    pub creds: VaultCredentials,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// The OAuth request parameters, carried through the consent form.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct AuthRequest {
    pub exp: u64,
    pub client_id: String,
    pub redirect_uri: String,
    pub challenge: String,
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Anti-forgery field for the LAN pages' forms.
#[derive(Serialize, Deserialize)]
pub(crate) struct CsrfClaims {
    pub form: String,
    pub exp: u64,
    /// The key of the `/tokens` session the form was shown to, for forms
    /// that need one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_hides_secrets() {
        let c = VaultCredentials {
            username: "alice".into(),
            password: "hunter2".into(),
            passphrase: Some("sesame".into()),
        };
        let s = format!("{c:?}");
        assert!(!s.contains("alice") && !s.contains("hunter2") && !s.contains("sesame"), "{s}");
    }
}
