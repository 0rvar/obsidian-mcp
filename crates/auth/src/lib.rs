//! A minimal OAuth 2.1 authorization server for a single-user MCP server, and
//! the bearer check in front of the MCP endpoint.
//!
//! Access, refresh and static tokens are sealed (XChaCha20-Poly1305 under the
//! server key) and carry the vault credentials themselves, so nothing secret
//! is written to disk. The running process does hold credentials in memory
//! (pending authorization codes, requests in flight). Authorization codes are
//! opaque random values kept in memory only, and so are the `/tokens` page's
//! login sessions. The state file lists live grants only; a token whose grant
//! is gone is refused.
//!
//! Endpoints (see [`Auth::router`]):
//! - `/.well-known/oauth-protected-resource[/<resource path>]` and
//!   `/.well-known/oauth-authorization-server`: discovery metadata.
//! - `/authorize` (LAN only): consent page asking for the vault credentials.
//! - `/token`: code exchange and refresh-token rotation.
//! - `/tokens` (LAN only): after a login with the vault credentials, list and
//!   revoke grants, mint static tokens, and use the server's
//!   [`TokensSection`] if it has one.
//!
//! The router needs the peer address: serve it with
//! `into_make_service_with_connect_info::<SocketAddr>()`. Requests without
//! `ConnectInfo` are refused on the LAN-only pages.

mod authorize;
mod bearer;
mod claims;
mod codes;
mod html;
mod lan;
mod limit;
mod metadata;
mod seal;
mod section;
mod session;
mod signin;
mod state;
mod token;
mod tokens_page;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    routing::{any, get, post},
    Router,
};
use ipnet::IpNet;
use tokio::sync::Mutex;
use url::Url;

pub use bearer::{require_bearer, RequireBearerLayer};
pub use claims::VaultCredentials;
pub use section::{
    ActResult, ItemAction, ItemOutcome, SectionAction, SectionItem, SectionView, Target, TokensSection, MAX_CARRIED_LEN,
};
pub use state::GrantKind;

use claims::{CsrfClaims, TokenClaims};
use seal::{Purpose, Sealer};
use state::{Grant, RefreshState, Store};

pub(crate) const CODE_TTL: u64 = 60;
pub(crate) const ACCESS_TTL: u64 = 3600;
pub(crate) const REFRESH_TTL: u64 = 90 * 86_400;
/// How long the refresh token a rotation replaced keeps working. It covers
/// two refreshers racing and a client retrying a refresh whose answer it
/// lost, so a late retry doesn't delete the grant and send the owner home to
/// sign in again. The cost, accepted: within this window a copy of the
/// replaced token gets a working successor too (the same refresh-token id
/// the legitimate client got), and that reuse is not detected. A token
/// older than the replaced one still revokes the grant.
pub(crate) const PREVIOUS_REFRESH_WINDOW: u64 = 3600;
/// Long enough to type the credentials; short, since anyone can send the
/// owner a link to a consent page for a flow they started.
pub(crate) const AUTHREQ_TTL: u64 = 180;
pub(crate) const CSRF_TTL: u64 = 3600;
pub(crate) const LAST_USED_GRANULARITY: u64 = 60;
pub(crate) const RATE_WINDOW: u64 = 600;
pub(crate) const RATE_MAX_FAILURES: usize = 5;
pub(crate) const RATE_LOCKOUT: u64 = 600;
/// Failed verifications from all addresses together, within `RATE_WINDOW`,
/// that lock every address out for `RATE_LOCKOUT`.
pub(crate) const RATE_GLOBAL_MAX_FAILURES: usize = 50;
/// Longest a credential check may run. It holds the one-at-a-time slot
/// until it ends or this runs out, whether or not its request is still
/// waiting. Work a verifier leaves running past its own future (a key
/// derivation on the blocking pool) is the verifier's to keep exclusive, as
/// the server's does.
pub(crate) const VERIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a login waits for another one's verification before it is told
/// to try again. Verifications run one at a time.
pub(crate) const VERIFY_QUEUE_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Longest `state` accepted on /authorize.
pub(crate) const MAX_STATE_LEN: usize = 512;
/// Longest `scope` accepted on /authorize.
pub(crate) const MAX_SCOPE_LEN: usize = 256;
/// Longest username, password or passphrase accepted on the forms, in bytes.
/// Keeps the tokens that carry them under the sealed-size limit.
pub(crate) const MAX_CREDENTIAL_LEN: usize = 1024;
/// Largest request body any route of [`Auth::router`] reads. The biggest
/// legitimate one, the consent form, stays under 8 KiB.
pub(crate) const MAX_FORM_BODY: usize = 16 * 1024;
/// Longest path and query a sign-in page request on the public host may have
/// to be redirected to the sign-in origin. The longest /authorize request the
/// consent page accepts from claude.ai is about 2.7 KiB: `state` and `scope`
/// at their limits (512 and 256 bytes) tripled by percent-encoding, plus the
/// fixed client id, redirect URI, resource, 43-byte challenge and the short
/// parameters. Only parameters the page ignores could make it longer.
pub(crate) const MAX_SIGNIN_REDIRECT_LEN: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("auth configuration: {0}")]
    Config(String),
    #[error("auth state file: {0}")]
    StateFile(String),
    #[error("auth state I/O: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Why a credential check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The vault refused the credentials (wrong login or passphrase). Counts
    /// towards the failed-login limit.
    Rejected,
    /// The vault could not be reached or answered unexpectedly. Does not count
    /// towards the limit.
    Unavailable,
}

/// Checks vault credentials entered on the consent and token pages. The vault
/// URL and database come from the server's own configuration.
// async-trait marks the boxed future #[must_use], which it already is.
#[allow(clippy::double_must_use)]
#[async_trait::async_trait]
pub trait CredentialVerifier: Send + Sync + 'static {
    async fn verify(&self, creds: &VaultCredentials) -> Result<(), VerifyError>;
}

/// A client allowed to use `/authorize`. The metadata document behind
/// `client_id` is never fetched; this entry is all the server knows of it.
#[derive(Clone, Debug)]
pub struct AllowedClient {
    pub client_id: String,
    /// Exact-match redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Shown on the consent page and as the label of grants it receives.
    pub name: String,
}

/// Claude's client id: its client metadata document URL.
pub const CLAUDE_CLIENT_ID: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";

/// The callbacks Claude may send the browser back to. Anthropic's docs say
/// the callback may move to claude.com, so both are accepted. Add a new one
/// here, or push onto `AllowedClient::redirect_uris` in the server's config.
pub const CLAUDE_REDIRECT_URIS: &[&str] = &[
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
];

impl AllowedClient {
    /// claude.ai, Claude Desktop and the mobile apps.
    pub fn claude_ai() -> Self {
        Self {
            client_id: CLAUDE_CLIENT_ID.into(),
            redirect_uris: CLAUDE_REDIRECT_URIS.iter().map(|u| u.to_string()).collect(),
            name: "Claude".into(),
        }
    }
}

#[derive(Clone)]
pub struct AuthConfig {
    /// Authorization server issuer, an origin without a path, e.g.
    /// `https://obsidian.example.com`.
    pub issuer: Url,
    /// The protected MCP endpoint, e.g. `https://obsidian.example.com/mcp`.
    pub resource: Url,
    pub server_key: [u8; 32],
    pub state_dir: PathBuf,
    pub clients: Vec<AllowedClient>,
    /// Client addresses allowed on the LAN-only pages.
    pub lan_allow: Vec<IpNet>,
    /// Addresses refused even when inside `lan_allow` (the home gateway,
    /// which stands for traffic that came in through the public address).
    pub lan_deny: Vec<IpNet>,
    /// Peers whose `X-Real-IP` header names the client. When this is not
    /// empty, the server is taken to run behind a proxy and the LAN-only
    /// pages refuse every other peer, however local its address. Empty means
    /// clients connect directly and the socket peer is the client.
    pub trusted_proxies: Vec<IpNet>,
    /// Origins allowed to submit the LAN pages' forms (an `Origin` header
    /// outside this list is refused). Defaults to the issuer's origin. Not
    /// used when `signin_origin` names another origin: the forms then need
    /// exactly one `Origin` header, equal to the sign-in origin.
    pub form_origins: Vec<String>,
    /// Origins allowed on requests through [`Auth::require_bearer`]. A request
    /// without an `Origin` header is always allowed past this check.
    pub bearer_origins: Vec<String>,
    /// Where the sign-in pages (`/authorize`, `/tokens`) are served, an
    /// origin such as `http://obsidian.home`. `None`, or the issuer's own
    /// origin, serves them on the issuer. Otherwise requests are told apart
    /// by their `Host` header: on the issuer's host the sign-in pages only
    /// redirect here, and on this host nothing but the sign-in pages exists.
    /// Its forms are accepted only from this origin, whatever
    /// `form_origins` holds.
    pub signin_origin: Option<Url>,
    /// An extra section on the `/tokens` page, shown to a signed-in session.
    pub tokens_section: Option<Arc<dyn TokensSection>>,
}

impl std::fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthConfig")
            .field("issuer", &self.issuer.as_str())
            .field("resource", &self.resource.as_str())
            .field("server_key", &"<redacted>")
            .field("state_dir", &self.state_dir)
            .field("clients", &self.clients)
            .field("lan_allow", &self.lan_allow)
            .field("lan_deny", &self.lan_deny)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("form_origins", &self.form_origins)
            .field("bearer_origins", &self.bearer_origins)
            .field("signin_origin", &self.signin_origin.as_ref().map(Url::as_str))
            .field("tokens_section", &self.tokens_section.as_ref().map(|s| s.title()))
            .finish()
    }
}

impl AuthConfig {
    /// A config with the defaults: claude.ai as the only client, the private
    /// and loopback ranges as LAN, an empty deny list, loopback as the trusted
    /// proxy, the issuer as the only form origin and `https://claude.ai` and
    /// `https://claude.com` as the bearer origins.
    pub fn new(issuer: Url, resource: Url, server_key: [u8; 32], state_dir: PathBuf) -> Self {
        let nets = |l: &[&str]| l.iter().map(|s| s.parse().expect("valid CIDR")).collect();
        let form_origins = vec![issuer.origin().ascii_serialization()];
        Self {
            issuer,
            resource,
            server_key,
            state_dir,
            clients: vec![AllowedClient::claude_ai()],
            lan_allow: nets(&[
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "127.0.0.0/8",
                "fc00::/7",
                "::1/128",
            ]),
            lan_deny: Vec::new(),
            trusted_proxies: nets(&["127.0.0.0/8", "::1/128"]),
            form_origins,
            bearer_origins: vec!["https://claude.ai".into(), "https://claude.com".into()],
            signin_origin: None,
            tokens_section: None,
        }
    }
}

/// Put into the request extensions by [`Auth::require_bearer`].
#[derive(Clone)]
pub struct Authed {
    pub grant_id: String,
    pub credentials: Arc<VaultCredentials>,
}

impl std::fmt::Debug for Authed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authed").field("grant_id", &self.grant_id).finish_non_exhaustive()
    }
}

/// The authorization server and bearer check. Cheap to clone.
#[derive(Clone)]
pub struct Auth {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub issuer: String,
    pub resource: String,
    pub resource_path: String,
    pub sealer: Sealer,
    pub clients: Vec<AllowedClient>,
    pub lan: lan::LanPolicy,
    pub form_origins: Vec<String>,
    pub bearer_origins: Vec<String>,
    /// The sign-in origin when it differs from the issuer.
    pub signin: Option<signin::SigninHost>,
    pub verifier: Arc<dyn CredentialVerifier>,
    pub store: Mutex<Store>,
    pub writer: state::Writer,
    /// Every change to the grant list goes through `Auth::commit` under this
    /// lock, from the change through the save and, when the save fails, the
    /// rollback. So no request ever sees or reports a change that isn't on
    /// disk, and no rollback can undo another request's saved change.
    pub commit_lock: Mutex<()>,
    /// Grants revoked for token misuse whose removal couldn't be saved yet.
    /// They are refused at once; the next successful commit removes them
    /// from the file too.
    pub unsaved_revocations: std::sync::Mutex<HashSet<String>>,
    /// Pending and recently used authorization codes.
    pub codes: Mutex<codes::Codes>,
    pub limiter: std::sync::Mutex<limit::Limiter>,
    /// Held across limit check, verification and recording the result, so
    /// parallel attempts can't get past the limit together.
    pub verify_slot: Mutex<()>,
    /// The `/tokens` page's login sessions.
    pub sessions: std::sync::Mutex<session::Sessions>,
    /// Whether the session cookie is marked `Secure`: the pages are served
    /// over https.
    pub secure_cookie: bool,
    pub section: Option<Arc<dyn TokensSection>>,
    /// Added to the system clock; tests move time with it.
    pub clock_offset: AtomicU64,
    /// In tests the clock stands still at this time plus `clock_offset`, so
    /// a wall-clock second ticking mid-test can't move a boundary.
    #[cfg(test)]
    pub clock_base: u64,
}

fn origin_only(u: &Url, what: &str) -> Result<String> {
    if !matches!(u.scheme(), "https" | "http") || u.host().is_none() {
        return Err(Error::Config(format!("{what} must be an http(s) URL")));
    }
    if u.query().is_some() || u.fragment().is_some() {
        return Err(Error::Config(format!("{what} must have no query or fragment")));
    }
    Ok(u.origin().ascii_serialization())
}

impl Auth {
    pub async fn new(cfg: AuthConfig, verifier: Arc<dyn CredentialVerifier>) -> Result<Self> {
        let issuer = origin_only(&cfg.issuer, "issuer")?;
        if cfg.issuer.path() != "/" {
            return Err(Error::Config("issuer must have no path".into()));
        }
        origin_only(&cfg.resource, "resource")?;
        // `Url` writes an empty path as "/"; the resource identifier keeps the
        // form the MCP URL was given in, minus that implied slash.
        let resource = cfg.resource.as_str().trim_end_matches('/').to_string();
        let resource_path = cfg.resource.path().trim_end_matches('/').to_string();
        if cfg.clients.is_empty() {
            return Err(Error::Config("no allowed clients".into()));
        }
        if cfg.clients.iter().any(|c| c.redirect_uris.is_empty()) {
            return Err(Error::Config("an allowed client has no redirect URI".into()));
        }
        let signin = match &cfg.signin_origin {
            None => None,
            Some(u) => signin::SigninHost::new(u, &cfg.issuer)?,
        };
        let secure_cookie = cfg.signin_origin.as_ref().unwrap_or(&cfg.issuer).scheme() == "https";
        let form_origins = match &signin {
            Some(s) => vec![s.origin.clone()],
            None => cfg.form_origins,
        };
        let state_dir = cfg.state_dir.clone();
        let store = tokio::task::spawn_blocking(move || Store::load(&state_dir))
            .await
            .map_err(|e| Error::StateFile(e.to_string()))??;
        let auth = Self {
            inner: Arc::new(Inner {
                issuer,
                resource,
                resource_path,
                sealer: Sealer::new(&cfg.server_key),
                clients: cfg.clients,
                lan: lan::LanPolicy {
                    allow: cfg.lan_allow,
                    deny: cfg.lan_deny,
                    trusted_proxies: cfg.trusted_proxies,
                },
                form_origins,
                bearer_origins: cfg.bearer_origins,
                signin,
                verifier,
                store: Mutex::new(store),
                writer: state::Writer::new(&cfg.state_dir),
                commit_lock: Mutex::new(()),
                unsaved_revocations: std::sync::Mutex::new(HashSet::new()),
                codes: Mutex::new(codes::Codes::default()),
                limiter: std::sync::Mutex::new(limit::Limiter::default()),
                verify_slot: Mutex::new(()),
                sessions: std::sync::Mutex::new(session::Sessions::default()),
                secure_cookie,
                section: cfg.tokens_section,
                clock_offset: AtomicU64::new(0),
                #[cfg(test)]
                clock_base: system_secs(),
            }),
        };
        auth.sweep_sessions();
        Ok(auth)
    }

    /// Discovery metadata, `/authorize`, `/token` and `/tokens`. Mount at the
    /// root of the issuer. With a separate sign-in origin the routes are split
    /// by host as [`Auth::split_hosts`] describes; routes merged in later need
    /// `split_hosts` over the whole app to get the same split.
    pub fn router(&self) -> Router {
        let lan_only = Router::new()
            .route("/authorize", get(authorize::get).post(authorize::post))
            .route("/authorize/{*rest}", any(not_found))
            .route("/tokens", get(tokens_page::get))
            .route("/tokens/login", post(tokens_page::login))
            .route("/tokens/logout", post(tokens_page::logout))
            .route("/tokens/static", post(tokens_page::mint))
            .route("/tokens/revoke", post(tokens_page::revoke))
            .route("/tokens/revoke-all", post(tokens_page::revoke_all))
            .route("/tokens/{*rest}", any(not_found))
            .route_layer(axum::middleware::from_fn_with_state(self.clone(), tokens_page::lan_guard));
        let prm_path = format!("/.well-known/oauth-protected-resource{}", self.inner.resource_path);
        let mut public = Router::new()
            .route("/.well-known/oauth-protected-resource", get(metadata::protected_resource))
            .route("/.well-known/oauth-authorization-server", get(metadata::authorization_server))
            .route("/token", post(token::token));
        if prm_path != "/.well-known/oauth-protected-resource" {
            public = public.route(&prm_path, get(metadata::protected_resource));
        }
        // The section's form carries the list it showed, so it gets a larger
        // body limit than every other form, on a router of its own (a limit
        // set on the method router alone was not applied).
        let section = Router::new()
            .route("/tokens/section", post(tokens_page::section_action))
            .route_layer(axum::middleware::from_fn_with_state(self.clone(), tokens_page::lan_guard))
            .layer(axum::extract::DefaultBodyLimit::max(MAX_CARRIED_LEN + MAX_FORM_BODY));
        let app = public
            .merge(lan_only)
            .layer(axum::extract::DefaultBodyLimit::max(MAX_FORM_BODY))
            .merge(section)
            .with_state(self.clone());
        self.split_hosts(app)
    }

    /// With a sign-in origin apart from the issuer, splits `app` by the
    /// request's `Host`. On the sign-in host only the sign-in pages exist,
    /// and every other route answers 404, so nothing else (tokens above all)
    /// travels over that name. On any other host a GET or HEAD of a sign-in
    /// page is redirected to the same path and query on the sign-in origin,
    /// before the LAN check, and any other method is refused with 405. Without
    /// a separate sign-in origin `app` is returned unchanged.
    pub fn split_hosts(&self, app: Router) -> Router {
        if self.inner.signin.is_none() {
            return app;
        }
        app.layer(axum::middleware::from_fn_with_state(self.clone(), signin::split))
    }

    /// Middleware for the MCP route: requires a valid access or static token,
    /// answers 401 with `WWW-Authenticate` otherwise, and puts [`Authed`] into
    /// the request extensions.
    pub fn require_bearer(&self) -> RequireBearerLayer {
        bearer::layer(self.clone())
    }

    pub(crate) fn now(&self) -> u64 {
        #[cfg(not(test))]
        let base = system_secs();
        #[cfg(test)]
        let base = self.inner.clock_base;
        base + self.inner.clock_offset.load(Ordering::Relaxed)
    }

    pub(crate) fn find_client(&self, client_id: &str) -> Option<&AllowedClient> {
        self.inner.clients.iter().find(|c| c.client_id == client_id)
    }

    pub(crate) fn resource_metadata_url(&self) -> String {
        format!("{}/.well-known/oauth-protected-resource{}", self.inner.issuer, self.inner.resource_path)
    }

    pub(crate) fn csrf(&self, form: &str) -> String {
        self.csrf_for(form, None)
    }

    /// A CSRF field for `form`, bound to the session `session` names (its
    /// key) when given: such a field is valid only with that session.
    pub(crate) fn csrf_for(&self, form: &str, session: Option<&str>) -> String {
        let claims = CsrfClaims { form: form.into(), exp: self.now() + CSRF_TTL, sid: session.map(str::to_string) };
        self.inner.sealer.seal(Purpose::Csrf, &claims).expect("a CSRF payload is small")
    }

    pub(crate) fn check_csrf(&self, form: &str, token: Option<&str>) -> bool {
        self.check_csrf_for(form, None, token)
    }

    pub(crate) fn check_csrf_for(&self, form: &str, session: Option<&str>, token: Option<&str>) -> bool {
        let Some(c) = token.and_then(|t| self.inner.sealer.open::<CsrfClaims>(Purpose::Csrf, t)) else {
            return false;
        };
        c.form == form && self.now() < c.exp && c.sid.as_deref() == session
    }

    /// The live `/tokens` session the request's cookie names.
    pub(crate) fn session(&self, headers: &axum::http::HeaderMap) -> Option<session::Current> {
        let mut sessions = self.inner.sessions.lock().unwrap_or_else(|e| e.into_inner());
        session::cookie_ids(headers).iter().find_map(|id| sessions.get(id, self.now()))
    }

    /// Drops expired sessions every [`session::SESSION_SWEEP_INTERVAL`], so
    /// their logins are wiped even when no request comes. Stops when the
    /// last `Auth` is dropped.
    fn sweep_sessions(&self) {
        let inner = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(session::SESSION_SWEEP_INTERVAL).await;
                let Some(inner) = inner.upgrade() else { return };
                let auth = Auth { inner };
                let now = auth.now();
                auth.inner.sessions.lock().unwrap_or_else(|e| e.into_inner()).sweep(now);
            }
        });
    }

    /// Runs the verifier under the failed-login limit for `client`, the
    /// address the LAN guard established.
    /// The check runs in a task of its own: a request that goes away mid-check
    /// leaves it running to the end, holding the slot and counting a failure,
    /// so dropping requests can neither overlap checks nor dodge the limit.
    pub(crate) async fn verify_limited(&self, creds: &VaultCredentials, client: IpAddr) -> Result<(), LoginError> {
        let auth = self.clone();
        let creds = creds.clone();
        let check = tokio::spawn(async move { auth.verify_in_slot(&creds, client).await });
        check.await.unwrap_or(Err(LoginError::Unavailable))
    }

    async fn verify_in_slot(&self, creds: &VaultCredentials, client: IpAddr) -> Result<(), LoginError> {
        let Ok(_slot) = tokio::time::timeout(VERIFY_QUEUE_WAIT, self.inner.verify_slot.lock()).await else {
            return Err(LoginError::Busy);
        };
        if self.inner.limiter.lock().unwrap().locked(client, self.now()) {
            return Err(LoginError::Locked);
        }
        match tokio::time::timeout(VERIFY_TIMEOUT, self.inner.verifier.verify(creds)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(VerifyError::Rejected)) => {
                self.inner.limiter.lock().unwrap().fail(client, self.now());
                Err(LoginError::Rejected)
            }
            Ok(Err(VerifyError::Unavailable)) | Err(_) => Err(LoginError::Unavailable),
        }
    }

    pub(crate) fn seal_token(&self, purpose: Purpose, claims: &TokenClaims) -> Result<String, seal::TooLarge> {
        self.inner.sealer.seal(purpose, claims)
    }

    /// Whether tokens carrying these credentials stay under the sealed-size
    /// limit. Checked before a code or grant is created, so the failure is
    /// an input error on the form rather than a broken exchange later.
    pub(crate) fn token_fits(&self, creds: &VaultCredentials, client_id: Option<&str>, scope: Option<&str>) -> bool {
        let probe = TokenClaims {
            jti: random_id(),
            gid: random_id(),
            iat: u64::MAX,
            exp: Some(u64::MAX),
            creds: creds.clone(),
            client_id: client_id.map(Into::into),
            scope: scope.map(Into::into),
        };
        self.seal_token(Purpose::Refresh, &probe).is_ok()
    }

    /// Ends a grant: every token belonging to it stops working, and the
    /// client gets a 401 and has to sign in again. Returns whether the change
    /// was saved; when it wasn't, the grant is kept, in memory as in the file.
    /// An unknown id counts as success.
    pub async fn revoke_grant(&self, grant_id: &str) -> bool {
        let ok = self.delete_grants(Some(grant_id)).await.is_ok();
        if ok {
            tracing::info!(grant_id = %grant_id, "grant revoked by the server");
        }
        ok
    }

    /// Applies `change` to the grant list and saves it, as one step: commits
    /// run one at a time, and when the save fails the list goes back to
    /// what it was before, which is what the file holds. Revocations waiting
    /// in `unsaved_revocations` are applied first and leave that set once
    /// saved. Returns what `change` returned and whether the save worked.
    pub(crate) async fn commit<R>(&self, change: impl FnOnce(&mut Store) -> R) -> (R, Result<(), Error>) {
        let _commit = self.inner.commit_lock.lock().await;
        let waiting: Vec<String> = self.inner.unsaved_revocations.lock().unwrap().iter().cloned().collect();
        let (before, out, snap) = {
            let mut store = self.inner.store.lock().await;
            let before = store.grants().to_vec();
            for id in &waiting {
                store.take(id);
            }
            let out = change(&mut store);
            (before, out, store.snapshot())
        };
        match self.inner.writer.write(snap).await {
            Ok(()) => {
                let mut set = self.inner.unsaved_revocations.lock().unwrap();
                for id in &waiting {
                    set.remove(id);
                }
                (out, Ok(()))
            }
            Err(e) => {
                tracing::error!(error = %e, "could not save the grant list; change undone");
                self.inner.store.lock().await.replace(before);
                (out, Err(e))
            }
        }
    }

    /// Whether a grant was revoked for misuse and is waiting to be saved.
    pub(crate) fn revoked_unsaved(&self, id: &str) -> bool {
        self.inner.unsaved_revocations.lock().unwrap().contains(id)
    }

    /// Creates a grant and saves the state file.
    pub(crate) async fn create_grant(&self, kind: GrantKind, label: String, refresh: Option<RefreshState>) -> Result<String, Error> {
        let id = random_id();
        let now = self.now();
        let grant = Grant { id: id.clone(), kind, label, created: now, last_used: now, refresh };
        self.commit(|store| store.insert(grant)).await.1?;
        Ok(id)
    }

    /// Revokes a grant after token misuse. It is refused from this moment,
    /// even when the file can't be saved: refusing a possibly stolen token
    /// matters more than the file agreeing. An unsaved removal is retried
    /// with the next commit.
    pub(crate) async fn revoke_fail_closed(&self, id: &str) {
        self.inner.unsaved_revocations.lock().unwrap().insert(id.to_string());
        if let (_, Err(e)) = self.commit(|_| ()).await {
            tracing::error!(error = %e, grant_id = %id, "grant revoked in memory, but the grant list could not be saved");
        }
    }

    /// Deletes grants (all of them for `None`); every token belonging to them
    /// stops working. When the file can't be saved nothing changes, in
    /// memory as in the file, and the error is returned.
    pub(crate) async fn delete_grants(&self, id: Option<&str>) -> Result<(), Error> {
        self.commit(|store| match id {
            Some(id) => {
                store.take(id);
            }
            None => {
                store.take_all();
            }
        })
        .await
        .1
    }
}

pub(crate) enum LoginError {
    Busy,
    Locked,
    Rejected,
    Unavailable,
}

fn system_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub(crate) fn random_id() -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("system random source");
    URL_SAFE_NO_PAD.encode(b)
}

async fn not_found() -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_FOUND
}
