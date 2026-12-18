//! End-to-end tests against the router.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{ConnectInfo, Extension},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    routing::post,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use crate::session::{MAX_SESSIONS, SESSION_SWEEP_INTERVAL, SESSION_TTL};
use crate::*;

const CLIENT: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
const RESOURCE: &str = "https://obsidian.example/mcp";
const LAN: &str = "10.20.20.5:5555";
const PUBLIC: &str = "203.0.113.9:5555";
// Long and distinctive, so no random id or token in a file or page can
// contain them by chance.
const PW: &str = "vault-password-7f3a9c";
const PP: &str = "e2ee-passphrase-4b1d8e";

/// Accepts alice with PW and PP. "down" is Unavailable, "slow" is rejected
/// after a short wait, "hang" never answers. Counts calls and how many run at
/// once.
#[derive(Default)]
struct Fake {
    calls: AtomicUsize,
    active: AtomicUsize,
    max_active: AtomicUsize,
}

#[async_trait::async_trait]
impl CredentialVerifier for Fake {
    async fn verify(&self, c: &VaultCredentials) -> Result<(), VerifyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(now, Ordering::SeqCst);
        match c.username.as_str() {
            "slow" => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
            "hang" => std::future::pending::<()>().await,
            _ => {}
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        match (c.username.as_str(), c.password.as_str(), c.passphrase.as_deref()) {
            ("down", _, _) => Err(VerifyError::Unavailable),
            ("alice", PW, Some(PP)) => Ok(()),
            _ => Err(VerifyError::Rejected),
        }
    }
}

struct T {
    auth: Auth,
    fake: Arc<Fake>,
    app: Router,
    dir: PathBuf,
    /// The `/tokens` session cookie, sent with every request once set.
    cookie: std::sync::Mutex<Option<String>>,
}

impl Drop for T {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
    fn location(&self) -> url::Url {
        url::Url::parse(self.headers[header::LOCATION].to_str().unwrap()).unwrap()
    }
}

fn query_param(u: &url::Url, k: &str) -> Option<String> {
    u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned())
}

fn config(dir: &std::path::Path) -> AuthConfig {
    let mut cfg = AuthConfig::new(
        "https://obsidian.example".parse().unwrap(),
        RESOURCE.parse().unwrap(),
        [7; 32],
        dir.to_path_buf(),
    );
    cfg.lan_deny = vec!["10.20.20.1/32".parse().unwrap()];
    // Clients connect directly; `lan_only_routes_behind_proxy` covers the
    // proxy mode.
    cfg.trusted_proxies = Vec::new();
    cfg
}

async fn mcp(Extension(a): Extension<Authed>) -> String {
    format!("{} {}", a.credentials.username, a.grant_id)
}

fn app_for(auth: &Auth) -> Router {
    auth.router().merge(Router::new().route("/mcp", post(mcp)).layer(auth.require_bearer()))
}

async fn setup() -> T {
    let dir = std::env::temp_dir().join(format!("obsidian-auth-test-{}", random_id()));
    let fake = Arc::new(Fake::default());
    let auth = Auth::new(config(&dir), fake.clone()).await.unwrap();
    T { app: app_for(&auth), auth, fake, dir, cookie: Default::default() }
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

fn extract(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle).unwrap_or_else(|| panic!("no {name} in {html}")) + needle.len();
    let end = start + html[start..].find('"').unwrap();
    html[start..end].replace("&amp;", "&")
}

async fn send_to(app: Router, mut req: Request<Body>, peer: Option<&str>) -> Resp {
    if let Some(p) = peer {
        req.extensions_mut().insert(ConnectInfo::<SocketAddr>(p.parse().unwrap()));
    }
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    Resp { status, headers, body }
}

/// A form post as a browser sends it from one of the server's own pages.
fn browser_post(uri: &str, body: String) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, "https://obsidian.example")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(body))
        .unwrap()
}

impl T {
    fn advance(&self, secs: u64) {
        self.auth.inner.clock_offset.fetch_add(secs, Ordering::Relaxed);
    }

    async fn send(&self, mut req: Request<Body>, peer: Option<&str>) -> Resp {
        if let Some(c) = self.cookie.lock().unwrap().clone() {
            if !req.headers().contains_key(header::COOKIE) {
                req.headers_mut().insert(header::COOKIE, c.parse().unwrap());
            }
        }
        send_to(self.app.clone(), req, peer).await
    }

    /// Posts the /tokens login form with alice's login and `password`, and
    /// keeps the session cookie it sets.
    async fn tokens_login(&self, password: &str) -> Resp {
        // Fetched without the current session, which would show the list.
        let req = Request::get("/tokens").header(header::COOKIE, "other=1").body(Body::empty()).unwrap();
        let page = self.send(req, Some(LAN)).await;
        let body = form(&[("csrf", &extract(&page.body, "csrf")), ("username", "alice"), ("password", password), ("passphrase", PP)]);
        let r = self.post_form("/tokens/login", body, LAN).await;
        self.keep_cookie(&r);
        r
    }

    /// Signs in on /tokens; later requests carry the session.
    async fn sign_in_tokens(&self) {
        let r = self.tokens_login(PW).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    }

    fn keep_cookie(&self, r: &Resp) {
        if let Some(v) = r.headers.get(header::SET_COOKIE) {
            let pair = v.to_str().unwrap().split(';').next().unwrap().to_string();
            *self.cookie.lock().unwrap() = (!pair.ends_with('=')).then_some(pair);
        }
    }

    async fn get(&self, uri: &str, peer: &str) -> Resp {
        self.send(Request::get(uri).body(Body::empty()).unwrap(), Some(peer)).await
    }

    async fn post_form(&self, uri: &str, body: String, peer: &str) -> Resp {
        self.send(browser_post(uri, body), Some(peer)).await
    }

    /// A token request as Claude's backend sends it: no browser headers.
    async fn token(&self, pairs: &[(&str, &str)]) -> Resp {
        let req = Request::post("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form(pairs)))
            .unwrap();
        self.send(req, Some(PUBLIC)).await
    }

    async fn call_mcp(&self, token: Option<&str>) -> Resp {
        let mut b = Request::post("/mcp");
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        self.send(b.body(Body::empty()).unwrap(), Some(PUBLIC)).await
    }

    fn authorize_uri(&self, challenge: &str, overrides: &[(&str, &str)]) -> String {
        let mut p: Vec<(&str, &str)> = vec![
            ("response_type", "code"),
            ("client_id", CLIENT),
            ("redirect_uri", REDIRECT),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("state", "st&ate"),
            ("scope", "notes offline_access"),
            ("resource", RESOURCE),
        ];
        for (k, v) in overrides {
            p.retain(|(n, _)| n != k);
            if !v.is_empty() {
                p.push((k, v));
            }
        }
        format!("/authorize?{}", form(&p))
    }

    /// Consent form for a fresh PKCE pair: (page, verifier).
    async fn consent(&self) -> (Resp, String) {
        let verifier = format!("{}{}", random_id(), random_id());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let page = self.get(&self.authorize_uri(&challenge, &[]), LAN).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        (page, verifier)
    }

    async fn submit_consent(&self, page: &Resp, user: &str, pw: &str, pp: &str) -> Resp {
        let body = form(&[
            ("authreq", &extract(&page.body, "authreq")),
            ("csrf", &extract(&page.body, "csrf")),
            ("username", user),
            ("password", pw),
            ("passphrase", pp),
            ("decision", "approve"),
        ]);
        self.post_form("/authorize", body, LAN).await
    }

    /// Runs consent and returns (code, verifier).
    async fn code(&self) -> (String, String) {
        let (page, verifier) = self.consent().await;
        let r = self.submit_consent(&page, "alice", PW, PP).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        // The redirect's own policy governs the Referer of the request to the
        // callback; same-origin sends none to another origin.
        assert_eq!(r.headers[header::REFERRER_POLICY], "same-origin");
        let loc = r.location();
        assert_eq!(format!("{}://{}{}", loc.scheme(), loc.host_str().unwrap(), loc.path()), REDIRECT);
        assert_eq!(query_param(&loc, "state").as_deref(), Some("st&ate"));
        assert_eq!(query_param(&loc, "iss").as_deref(), Some("https://obsidian.example"));
        (query_param(&loc, "code").unwrap(), verifier)
    }

    async fn exchange(&self, code: &str, verifier: &str) -> Resp {
        self.token(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("client_id", CLIENT),
            ("code_verifier", verifier),
            ("resource", RESOURCE),
        ])
        .await
    }

    /// A full login: (access, refresh).
    async fn login(&self) -> (String, String) {
        let (code, verifier) = self.code().await;
        let r = self.exchange(&code, &verifier).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let j = r.json();
        (j["access_token"].as_str().unwrap().into(), j["refresh_token"].as_str().unwrap().into())
    }

    async fn refresh(&self, rt: &str) -> Resp {
        self.token(&[("grant_type", "refresh_token"), ("refresh_token", rt), ("client_id", CLIENT)]).await
    }

    fn grant_count(&self) -> usize {
        self.auth.inner.store.try_lock().unwrap().grants().len()
    }
}

fn assert_invalid_grant(r: &Resp) {
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(r.json()["error"], "invalid_grant", "{}", r.body);
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn metadata_documents() {
    let t = setup().await;
    let expected_prm = json!({
        "resource": RESOURCE,
        "authorization_servers": ["https://obsidian.example"],
        "scopes_supported": ["notes"],
        "bearer_methods_supported": ["header"],
    });
    for path in ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"] {
        let r = t.get(path, PUBLIC).await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.json(), expected_prm);
    }
    let r = t.get("/.well-known/oauth-authorization-server", PUBLIC).await;
    assert_eq!(
        r.json(),
        json!({
            "issuer": "https://obsidian.example",
            "authorization_endpoint": "https://obsidian.example/authorize",
            "token_endpoint": "https://obsidian.example/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": true,
            "scopes_supported": ["notes", "offline_access"],
            "authorization_response_iss_parameter_supported": true,
        })
    );
    assert!(r.json().get("registration_endpoint").is_none());
}

#[tokio::test]
async fn full_flow() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    for (h, v) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "same-origin"),
    ] {
        assert_eq!(page.headers[h], v);
    }
    assert!(page.body.contains(
        "Approve only if you started this yourself in Claude a moment ago. Anyone can send you a link to this page."
    ));
    let csp = page.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.starts_with("default-src 'none'"), "{csp}");
    assert!(csp.contains("form-action 'self' https://claude.ai"), "{csp}");
    assert!(page.body.contains("Claude") && page.body.contains("claude.ai"));
    assert!(!page.body.contains("<script"));

    let (code, verifier) = t.code().await;
    let r = t.exchange(&code, &verifier).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    let j = r.json();
    assert_eq!(j["token_type"], "Bearer");
    assert_eq!(j["expires_in"], 3600);
    assert_eq!(j["scope"], "notes offline_access");
    let access = j["access_token"].as_str().unwrap();

    let ok = t.call_mcp(Some(access)).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(ok.body.starts_with("alice "), "{}", ok.body);

    let none = t.call_mcp(None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        none.headers[header::WWW_AUTHENTICATE],
        r#"Bearer resource_metadata="https://obsidian.example/.well-known/oauth-protected-resource/mcp""#
    );
    let bad = t.call_mcp(Some("nonsense")).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert!(bad.headers[header::WWW_AUTHENTICATE].to_str().unwrap().contains(r#"error="invalid_token""#));

    // Origin allowlist on the MCP route.
    let mut req = Request::post("/mcp")
        .header(header::AUTHORIZATION, format!("Bearer {access}"))
        .header(header::ORIGIN, "https://evil.example")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(ConnectInfo::<SocketAddr>(PUBLIC.parse().unwrap()));
    assert_eq!(t.app.clone().oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN);
    let req = Request::post("/mcp")
        .header(header::AUTHORIZATION, format!("bearer {access}"))
        .header(header::ORIGIN, "https://claude.ai")
        .body(Body::empty())
        .unwrap();
    assert_eq!(t.send(req, Some(PUBLIC)).await.status, StatusCode::OK);

    // Access tokens expire after an hour.
    t.advance(3601);
    assert_eq!(t.call_mcp(Some(access)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn state_file_has_no_secrets_and_survives_restart() {
    let t = setup().await;
    let (access, _) = t.login().await;
    let path = t.dir.join("tokens.json");
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(!file.contains(PW) && !file.contains(PP) && !file.contains(&access), "{file}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let fake = Arc::new(Fake::default());
    let again = Auth::new(config(&t.dir), fake.clone()).await.unwrap();
    let t2 = T { app: app_for(&again), auth: again, fake, dir: t.dir.join("unused"), cookie: Default::default() };
    assert_eq!(t2.call_mcp(Some(&access)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn deny_redirects_with_access_denied() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    let body = form(&[
        ("authreq", &extract(&page.body, "authreq")),
        ("csrf", &extract(&page.body, "csrf")),
        ("decision", "deny"),
    ]);
    let r = t.post_form("/authorize", body, LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let loc = r.location();
    assert_eq!(query_param(&loc, "error").as_deref(), Some("access_denied"));
    assert!(query_param(&loc, "code").is_none());
}

#[tokio::test]
async fn wrong_credentials_get_no_code() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    for (u, p, pp) in [("alice", "wrong", PP), ("alice", PW, ""), ("bob", PW, PP)] {
        let r = t.submit_consent(&page, u, p, pp).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{u} {p} {pp}");
        assert!(!r.headers.contains_key(header::LOCATION));
        assert!(r.body.contains("did not accept"));
    }
    let r = t.submit_consent(&page, "down", PW, PP).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    // The re-rendered form still works.
    let r = t.submit_consent(&page, "alice", PW, PP).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn rate_limit() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    for _ in 0..5 {
        assert_eq!(t.submit_consent(&page, "alice", "bad", PP).await.status, StatusCode::UNAUTHORIZED);
    }
    let r = t.submit_consent(&page, "alice", PW, PP).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    // Also on the /tokens login: the limit is per address, across forms.
    assert_eq!(t.tokens_login(PW).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(t.cookie.lock().unwrap().is_none());
    t.advance(601);
    let (page, _) = t.consent().await;
    assert_eq!(t.submit_consent(&page, "alice", PW, PP).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn failures_outside_the_window_do_not_lock() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    for _ in 0..4 {
        t.submit_consent(&page, "alice", "bad", PP).await;
    }
    t.advance(601);
    let (page, _) = t.consent().await;
    t.submit_consent(&page, "alice", "bad", PP).await;
    assert_eq!(t.submit_consent(&page, "alice", PW, PP).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn reused_code_revokes_the_grant() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    let first = t.exchange(&code, &verifier).await;
    assert_eq!(first.status, StatusCode::OK);
    let access = first.json()["access_token"].as_str().unwrap().to_string();
    assert_invalid_grant(&t.exchange(&code, &verifier).await);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(t.grant_count(), 0);
}

#[tokio::test]
async fn code_exchange_checks() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    let base = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", CLIENT),
        ("code_verifier", verifier.as_str()),
    ];
    let with = |k: &str, v: &'static str| -> Vec<(&str, &str)> {
        base.iter().map(|&(n, x)| if n == k { (n, v) } else { (n, x) }).collect()
    };
    assert_invalid_grant(&t.token(&with("redirect_uri", "https://claude.ai/other")).await);
    assert_invalid_grant(&t.token(&with("client_id", "https://evil.example/client")).await);
    assert_invalid_grant(&t.token(&with("code_verifier", "x123456789x123456789x123456789x123456789x123")).await);
    let mut wrong_resource = base.to_vec();
    wrong_resource.push(("resource", "https://obsidian.example/other"));
    assert_eq!(t.token(&wrong_resource).await.json()["error"], "invalid_target");
    let r = t.token(&[("grant_type", "password")]).await;
    assert_eq!(r.json()["error"], "unsupported_grant_type");
    let mut dup = base.to_vec();
    dup.push(("code", "again"));
    assert_eq!(t.token(&dup).await.json()["error"], "invalid_request");
    // None of the failures used the code up.
    assert_eq!(t.token(&base).await.status, StatusCode::OK);
}

#[tokio::test]
async fn expired_code() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    t.advance(61);
    assert_invalid_grant(&t.exchange(&code, &verifier).await);
}

#[tokio::test]
async fn authorize_rejects_bad_requests() {
    let t = setup().await;
    let ch = URL_SAFE_NO_PAD.encode(Sha256::digest(b"verifier"));
    // Unknown client or redirect: an error page, never a redirect.
    for o in [
        [("client_id", "https://evil.example/client")],
        [("redirect_uri", "https://evil.example/cb")],
        [("redirect_uri", "https://claude.ai/api/mcp/auth_callback/")],
        [("client_id", "")],
    ] {
        let r = t.get(&t.authorize_uri(&ch, &o), LAN).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{o:?}");
        assert!(!r.headers.contains_key(header::LOCATION), "{o:?}");
    }
    // With a valid client and redirect, errors go back to the client.
    for (o, err) in [
        (("resource", "https://obsidian.example/other"), "invalid_target"),
        (("resource", ""), "invalid_target"),
        (("code_challenge_method", "plain"), "invalid_request"),
        (("code_challenge", ""), "invalid_request"),
        (("response_type", "token"), "unsupported_response_type"),
    ] {
        let r = t.get(&t.authorize_uri(&ch, &[o]), LAN).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{o:?}");
        let loc = r.location();
        assert!(loc.as_str().starts_with(REDIRECT));
        assert_eq!(query_param(&loc, "error").as_deref(), Some(err), "{o:?}");
        assert_eq!(query_param(&loc, "iss").as_deref(), Some("https://obsidian.example"));
    }
}

#[tokio::test]
async fn consent_post_checks() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    let authreq = extract(&page.body, "authreq");
    let csrf = extract(&page.body, "csrf");
    let ok = |a: &str, c: &str| {
        form(&[
            ("authreq", a),
            ("csrf", c),
            ("username", "alice"),
            ("password", PW),
            ("passphrase", PP),
            ("decision", "approve"),
        ])
    };
    // Forged or swapped sealed fields.
    assert_eq!(t.post_form("/authorize", ok(&authreq, &authreq), LAN).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.post_form("/authorize", ok(&csrf, &csrf), LAN).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.post_form("/authorize", ok("x", &csrf), LAN).await.status, StatusCode::BAD_REQUEST);
    // Cross-site posts, and the opaque origin a page with
    // `Referrer-Policy: no-referrer` would make the browser send.
    for (origin, site) in [
        (Some("https://evil.example"), None),
        (Some("https://evil.example"), Some("cross-site")),
        (None, Some("cross-site")),
        (None, Some("same-site")),
        (Some("null"), Some("same-origin")),
        (Some("null"), None),
    ] {
        let mut b = Request::post("/authorize");
        if let Some(o) = origin {
            b = b.header(header::ORIGIN, o);
        }
        if let Some(s) = site {
            b = b.header("sec-fetch-site", s);
        }
        let req = b.body(Body::from(ok(&authreq, &csrf))).unwrap();
        assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::FORBIDDEN, "{origin:?} {site:?}");
    }
    // What a browser sends from the page itself.
    assert_eq!(t.post_form("/authorize", ok(&authreq, &csrf), LAN).await.status, StatusCode::SEE_OTHER);
    // The sealed request lasts 3 minutes.
    t.advance(179);
    let r = t.post_form("/authorize", ok(&authreq, &t.auth.csrf("authorize")), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    t.advance(2);
    let r = t.post_form("/authorize", ok(&authreq, &t.auth.csrf("authorize")), LAN).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("expired"));
}

#[tokio::test]
async fn refresh_rotation_and_grace() {
    let t = setup().await;
    let (_, r0) = t.login().await;
    let first = t.refresh(&r0).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    assert_eq!(first.headers[header::CACHE_CONTROL], "no-store");
    let r1 = first.json()["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(r1, r0);
    // A racing refresher with r0 inside the grace period gets a pair too.
    t.advance(30);
    let racer = t.refresh(&r0).await;
    assert_eq!(racer.status, StatusCode::OK, "{}", racer.body);
    let r1b = racer.json()["refresh_token"].as_str().unwrap().to_string();
    let a1b = racer.json()["access_token"].as_str().unwrap().to_string();
    assert_eq!(t.call_mcp(Some(&a1b)).await.status, StatusCode::OK);
    // Both copies of the new refresh token are the current one; using one
    // rotates again and makes the other the previous token.
    let next = t.refresh(&r1b).await;
    assert_eq!(next.status, StatusCode::OK);
    let r2 = next.json()["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(t.refresh(&r1).await.status, StatusCode::OK, "previous token within grace");
    assert_eq!(t.refresh(&r2).await.status, StatusCode::OK);
    assert_eq!(t.grant_count(), 1);
}

#[tokio::test]
async fn old_refresh_token_kills_the_grant() {
    let t = setup().await;
    let (access, r0) = t.login().await;
    let r1 = t.refresh(&r0).await.json()["refresh_token"].as_str().unwrap().to_string();
    // A late retry with the replaced token works for an hour.
    t.advance(PREVIOUS_REFRESH_WINDOW - 1);
    assert_eq!(t.refresh(&r0).await.status, StatusCode::OK);
    t.advance(1);
    assert_invalid_grant(&t.refresh(&r0).await);
    assert_eq!(t.grant_count(), 0);
    assert_invalid_grant(&t.refresh(&r1).await);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refresh_token_older_than_the_previous_kills_the_grant() {
    let t = setup().await;
    let (_, r0) = t.login().await;
    let r1 = t.refresh(&r0).await.json()["refresh_token"].as_str().unwrap().to_string();
    let r2 = t.refresh(&r1).await.json()["refresh_token"].as_str().unwrap().to_string();
    // r1 is the previous token now; r0 is older and revokes at once.
    t.advance(5);
    assert_invalid_grant(&t.refresh(&r0).await);
    assert_eq!(t.grant_count(), 0);
    assert_invalid_grant(&t.refresh(&r2).await);
}

#[tokio::test]
async fn refresh_token_expires_and_kinds_do_not_mix() {
    let t = setup().await;
    let (access, r0) = t.login().await;
    assert_invalid_grant(&t.refresh(&access).await);
    assert_eq!(t.call_mcp(Some(&r0)).await.status, StatusCode::UNAUTHORIZED);
    let r = t.token(&[("grant_type", "refresh_token"), ("refresh_token", &r0), ("client_id", "other")]).await;
    assert_invalid_grant(&r);
    t.advance(90 * 86_400);
    assert_invalid_grant(&t.refresh(&r0).await);
}

#[tokio::test]
async fn revocation() {
    let t = setup().await;
    let (a1, _) = t.login().await;
    let (a2, _) = t.login().await;
    let (a3, _) = t.login().await;
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(page.headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(page.body.matches("<td>Claude</td>").count(), 3);
    let csrf = extract(&page.body, "csrf");
    let id = extract(&page.body, "id");
    // Without the form's CSRF field.
    let r = t.post_form("/tokens/revoke", form(&[("id", &id)]), LAN).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t.post_form("/tokens/revoke", form(&[("csrf", &csrf), ("id", &id)]), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.grant_count(), 2);
    let alive: Vec<StatusCode> = futures_statuses(&t, &[&a1, &a2, &a3]).await;
    assert_eq!(alive.iter().filter(|s| **s == StatusCode::OK).count(), 2);

    let page = t.get("/tokens", LAN).await;
    let all_csrf = {
        let start = page.body.find("/tokens/revoke-all").unwrap();
        extract(&page.body[start..], "csrf")
    };
    // A revoke form's CSRF value is not valid for revoke-all.
    let r = t.post_form("/tokens/revoke-all", form(&[("csrf", &csrf)]), LAN).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = t.post_form("/tokens/revoke-all", form(&[("csrf", &all_csrf)]), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.grant_count(), 0);
    for s in futures_statuses(&t, &[&a1, &a2, &a3]).await {
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
}

async fn futures_statuses(t: &T, tokens: &[&str]) -> Vec<StatusCode> {
    let mut out = Vec::new();
    for tok in tokens {
        out.push(t.call_mcp(Some(tok)).await.status);
    }
    out
}

#[tokio::test]
async fn static_tokens() {
    let t = setup().await;
    let r = t.tokens_login("wrong").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("did not accept") && !r.headers.contains_key(header::SET_COOKIE));
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    // The form asks for a label only; the token carries the session's login.
    assert!(!page.body.contains("name=\"password\""), "{}", page.body);
    let csrf = extract(&page.body, "csrf");
    let r = t.post_form("/tokens/static", form(&[("csrf", &csrf), ("label", "laptop <script>")]), LAN).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("laptop &lt;script&gt;") && !r.body.contains("laptop <script>"));
    let start = r.body.find("<p class=\"token\">").unwrap() + "<p class=\"token\">".len();
    let token = &r.body[start..start + r.body[start..].find('<').unwrap()];
    let ok = t.call_mcp(Some(token)).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert!(ok.body.starts_with("alice "));
    // Static tokens don't expire and are not refresh tokens.
    t.advance(400 * 86_400);
    assert_eq!(t.call_mcp(Some(token)).await.status, StatusCode::OK);
    assert_invalid_grant(&t.refresh(token).await);
    // The list never shows it again. (The session from before has expired.)
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("Static") && !page.body.contains(token));
    let id = extract(&page.body, "id");
    let csrf = extract(&page.body, "csrf");
    t.post_form("/tokens/revoke", form(&[("csrf", &csrf), ("id", &id)]), LAN).await;
    assert_eq!(t.call_mcp(Some(token)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn lan_only_routes() {
    let t = setup().await;
    let ch = URL_SAFE_NO_PAD.encode(Sha256::digest(b"v"));
    let auth_uri = t.authorize_uri(&ch, &[]);
    for uri in [auth_uri.as_str(), "/tokens", "/tokens/anything", "/authorize/x"] {
        assert_eq!(t.get(uri, PUBLIC).await.status, StatusCode::FORBIDDEN, "{uri}");
        assert_eq!(t.get(uri, "10.20.20.1:1").await.status, StatusCode::FORBIDDEN, "gateway {uri}");
        let no_peer = t.send(Request::get(uri).body(Body::empty()).unwrap(), None).await;
        assert_eq!(no_peer.status, StatusCode::FORBIDDEN, "no peer {uri}");
    }
    assert_eq!(t.get("/tokens", LAN).await.status, StatusCode::OK);
    assert_eq!(t.get("/tokens", "[::ffff:10.20.20.5]:1").await.status, StatusCode::OK);
    assert_eq!(t.get("/tokens/anything", LAN).await.status, StatusCode::NOT_FOUND);
    // POSTs are guarded too.
    assert_eq!(t.post_form("/tokens/revoke-all", String::new(), PUBLIC).await.status, StatusCode::FORBIDDEN);
    // The public endpoints don't need the LAN.
    assert_eq!(t.get("/.well-known/oauth-authorization-server", PUBLIC).await.status, StatusCode::OK);
}

#[tokio::test]
async fn failed_save_rolls_back_rotation() {
    let t = setup().await;
    let (access, r0) = t.login().await;
    let path = t.dir.join("tokens.json");
    let on_disk = std::fs::read_to_string(&path).unwrap();
    t.auth.inner.writer.fail.store(true, Ordering::Relaxed);
    let r = t.refresh(&r0).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert_eq!(r.json()["error"], "server_error");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), on_disk);
    // Later, with the disk working again, the same token is still current:
    // it rotates normally instead of counting as an old, reused token.
    t.auth.inner.writer.fail.store(false, Ordering::Relaxed);
    t.advance(120);
    let r = t.refresh(&r0).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let r1 = r.json()["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(t.grant_count(), 1);
    assert_eq!(t.refresh(&r1).await.status, StatusCode::OK);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn failed_save_creates_no_grant() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    t.auth.inner.writer.fail.store(true, Ordering::Relaxed);
    let r = t.exchange(&code, &verifier).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.body);
    assert_eq!(t.grant_count(), 0);
}

#[tokio::test]
async fn overlong_state_and_scope_are_refused() {
    let t = setup().await;
    let ch = URL_SAFE_NO_PAD.encode(Sha256::digest(b"v"));
    let long_state = "s".repeat(MAX_STATE_LEN + 1);
    let r = t.get(&t.authorize_uri(&ch, &[("state", &long_state)]), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let loc = r.location();
    assert_eq!(query_param(&loc, "error").as_deref(), Some("invalid_request"));
    assert!(query_param(&loc, "error_description").unwrap().contains("state"));
    assert!(query_param(&loc, "state").is_none());
    let long_scope = "notes ".repeat(MAX_SCOPE_LEN);
    let r = t.get(&t.authorize_uri(&ch, &[("scope", &long_scope)]), LAN).await;
    let loc = r.location();
    assert_eq!(query_param(&loc, "error").as_deref(), Some("invalid_request"));
    assert!(query_param(&loc, "error_description").unwrap().contains("scope"));
    assert_eq!(query_param(&loc, "state").as_deref(), Some("st&ate"));
    // At the limits, the whole flow still works: the sealed request and the
    // code stay openable.
    let max_state = "s".repeat(MAX_STATE_LEN);
    let max_scope = "n".repeat(MAX_SCOPE_LEN);
    let verifier = format!("{}{}", random_id(), random_id());
    let ch = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let page = t.get(&t.authorize_uri(&ch, &[("state", &max_state), ("scope", &max_scope)]), LAN).await;
    assert_eq!(page.status, StatusCode::OK);
    let r = t.submit_consent(&page, "alice", PW, PP).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let code = query_param(&r.location(), "code").unwrap();
    assert_eq!(t.exchange(&code, &verifier).await.status, StatusCode::OK);
}

#[tokio::test]
async fn failed_save_keeps_revoked_grants() {
    let t = setup().await;
    let (a1, _) = t.login().await;
    let (a2, _) = t.login().await;
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    let csrf = extract(&page.body, "csrf");
    let id = extract(&page.body, "id");
    let all_csrf = {
        let start = page.body.find("/tokens/revoke-all").unwrap();
        extract(&page.body[start..], "csrf")
    };
    let on_disk = std::fs::read_to_string(t.dir.join("tokens.json")).unwrap();
    t.auth.inner.writer.fail.store(true, Ordering::Relaxed);
    let r = t.post_form("/tokens/revoke", form(&[("csrf", &csrf), ("id", &id)]), LAN).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(r.body.contains("nothing was revoked"));
    let r = t.post_form("/tokens/revoke-all", form(&[("csrf", &all_csrf)]), LAN).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(r.body.contains("nothing was revoked"));
    // Memory agrees with the file: both grants are still there and work.
    assert_eq!(t.grant_count(), 2);
    assert_eq!(r.body.matches("<td>Claude</td>").count(), 2);
    assert_eq!(std::fs::read_to_string(t.dir.join("tokens.json")).unwrap(), on_disk);
    assert_eq!(t.call_mcp(Some(&a1)).await.status, StatusCode::OK);
    assert_eq!(t.call_mcp(Some(&a2)).await.status, StatusCode::OK);
    // Once the disk works, the same forms revoke.
    t.auth.inner.writer.fail.store(false, Ordering::Relaxed);
    let r = t.post_form("/tokens/revoke", form(&[("csrf", &csrf), ("id", &id)]), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.grant_count(), 1);
}

#[tokio::test]
async fn failed_save_shows_no_static_token() {
    let t = setup().await;
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    let csrf = extract(&page.body, "csrf");
    t.auth.inner.writer.fail.store(true, Ordering::Relaxed);
    let body = form(&[("csrf", &csrf), ("label", "cli")]);
    let r = t.post_form("/tokens/static", body, LAN).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!r.body.contains("class=\"token\""));
    assert!(r.body.contains("no token was created"));
    assert_eq!(t.grant_count(), 0);
}

#[tokio::test]
async fn parallel_logins_cannot_pass_the_limit() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    let body = form(&[
        ("authreq", &extract(&page.body, "authreq")),
        ("csrf", &extract(&page.body, "csrf")),
        ("username", "slow"),
        ("password", "guess"),
        ("passphrase", PP),
        ("decision", "approve"),
    ]);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let (app, body) = (t.app.clone(), body.clone());
        set.spawn(async move { send_to(app, browser_post("/authorize", body), Some(LAN)).await.status });
    }
    let statuses = set.join_all().await;
    assert_eq!(t.fake.max_active.load(Ordering::SeqCst), 1, "verifications overlapped");
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), RATE_MAX_FAILURES);
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count(), RATE_MAX_FAILURES);
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::TOO_MANY_REQUESTS).count(), 20 - RATE_MAX_FAILURES);
}

#[tokio::test(start_paused = true)]
async fn busy_when_another_verification_hangs() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    let post = |user: &str| {
        form(&[
            ("authreq", &extract(&page.body, "authreq")),
            ("csrf", &extract(&page.body, "csrf")),
            ("username", user),
            ("password", PW),
            ("passphrase", PP),
            ("decision", "approve"),
        ])
    };
    let app = t.app.clone();
    let hang = post("hang");
    let stuck = tokio::spawn(async move { send_to(app, browser_post("/authorize", hang), Some(LAN)).await });
    while t.fake.active.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    // Paused time jumps ahead to the queue wait.
    let r = t.post_form("/authorize", post("alice"), LAN).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Another sign-in is being checked"));
    // Giving up on the request doesn't free the slot: the check owns it
    // until it ends, which a hung check does at VERIFY_TIMEOUT.
    stuck.abort();
    let _ = stuck.await;
    assert_eq!(t.fake.active.load(Ordering::SeqCst), 1);
    tokio::time::sleep(VERIFY_TIMEOUT).await;
    let r = t.post_form("/authorize", post("alice"), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_password_check_runs_to_the_end_when_its_request_goes_away() {
    let t = setup().await;
    let page = t.get("/tokens", LAN).await;
    let slow = form(&[("csrf", &extract(&page.body, "csrf")), ("username", "slow"), ("password", "x"), ("passphrase", PP)]);
    for _ in 0..5 {
        let gone = tokio::time::timeout(std::time::Duration::from_millis(5), t.post_form("/tokens/login", slow.clone(), LAN)).await;
        assert!(gone.is_err(), "the request should still be waiting");
    }
    // Each check finishes and is counted, one at a time.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while (t.fake.calls.load(Ordering::SeqCst) < 5 || t.fake.active.load(Ordering::SeqCst) > 0) && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(t.fake.active.load(Ordering::SeqCst), 0, "a check was cut short");
    assert_eq!(t.fake.max_active.load(Ordering::SeqCst), 1);
    assert_eq!(t.tokens_login(PW).await.status, StatusCode::TOO_MANY_REQUESTS);
}

#[cfg(unix)]
#[tokio::test]
async fn refuses_shared_state_dir_or_file() {
    use std::os::unix::fs::PermissionsExt;
    let t = setup().await;
    t.login().await;
    let file = t.dir.join("tokens.json");
    let set = |p: &std::path::Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let err = |e: Error| e.to_string();

    set(&file, 0o644);
    let e = err(Auth::new(config(&t.dir), t.fake.clone()).await.err().expect("refused"));
    assert!(e.contains(&file.display().to_string()) && e.contains("644"), "{e}");
    set(&file, 0o600);

    set(&t.dir, 0o750);
    let e = err(Auth::new(config(&t.dir), t.fake.clone()).await.err().expect("refused"));
    assert!(e.contains(&t.dir.display().to_string()) && e.contains("750"), "{e}");
    set(&t.dir, 0o700);

    assert!(Auth::new(config(&t.dir), t.fake.clone()).await.is_ok());
}

fn via_proxy(ip: Option<&str>) -> Request<Body> {
    let mut b = Request::get("/tokens");
    if let Some(ip) = ip {
        b = b.header("x-real-ip", ip);
    }
    b.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn lan_only_routes_behind_proxy() {
    let dir = std::env::temp_dir().join(format!("obsidian-auth-test-{}", random_id()));
    let mut cfg = config(&dir);
    cfg.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()];
    let fake = Arc::new(Fake::default());
    let auth = Auth::new(cfg, fake.clone()).await.unwrap();
    let t = T { app: app_for(&auth), auth, fake, dir, cookie: Default::default() };
    assert_eq!(t.send(via_proxy(Some("10.20.20.5")), Some("127.0.0.1:9")).await.status, StatusCode::OK);
    assert_eq!(t.send(via_proxy(Some("10.20.20.5")), Some("[::1]:9")).await.status, StatusCode::OK);
    assert_eq!(t.send(via_proxy(Some("203.0.113.9")), Some("127.0.0.1:9")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.send(via_proxy(Some("10.20.20.1")), Some("127.0.0.1:9")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.send(via_proxy(None), Some("127.0.0.1:9")).await.status, StatusCode::FORBIDDEN);
    // A peer that isn't the proxy is refused even from a LAN address, with or
    // without the header: the proxy moving to an unlisted address fails closed.
    assert_eq!(t.send(via_proxy(None), Some(LAN)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.send(via_proxy(Some("10.20.20.6")), Some(LAN)).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn codes_are_opaque_and_live_in_memory() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    // 32 random bytes, nothing else: no sealed payload, no credentials.
    assert_eq!(code.len(), 43);
    assert_eq!(URL_SAFE_NO_PAD.decode(&code).unwrap().len(), 32);
    // A restarted server (same key, same state directory) doesn't know it.
    let fake = Arc::new(Fake::default());
    let again = Auth::new(config(&t.dir), fake.clone()).await.unwrap();
    let t2 = T { app: app_for(&again), auth: again, fake, dir: t.dir.join("unused"), cookie: Default::default() };
    assert_invalid_grant(&t2.exchange(&code, &verifier).await);
    // The issuing server does, once.
    assert_eq!(t.exchange(&code, &verifier).await.status, StatusCode::OK);
    assert_invalid_grant(&t.exchange(&code, &verifier).await);
}

#[tokio::test]
async fn code_exchange_without_redirect_uri() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    let r = t
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", CLIENT),
            ("code_verifier", &verifier),
        ])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn pending_codes_are_capped() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    for _ in 0..crate::codes::MAX_CODES {
        assert_eq!(t.submit_consent(&page, "alice", PW, PP).await.status, StatusCode::SEE_OTHER);
    }
    let r = t.submit_consent(&page, "alice", PW, PP).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.body.contains("Too many sign-ins"));
    t.advance(CODE_TTL);
    assert_eq!(t.submit_consent(&page, "alice", PW, PP).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn overlong_credentials_are_refused_before_verification() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    let long = "x".repeat(MAX_CREDENTIAL_LEN + 1);
    let r = t.submit_consent(&page, "alice", &long, PP).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("at most 1024 bytes"), "{}", r.body);
    let tokens = t.get("/tokens", LAN).await;
    let body = form(&[("csrf", &extract(&tokens.body, "csrf")), ("username", "alice"), ("password", PW), ("passphrase", &long)]);
    assert_eq!(t.post_form("/tokens/login", body, LAN).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), 0);
    // At the limit, every field full, the tokens still fit.
    let max = "y".repeat(MAX_CREDENTIAL_LEN);
    let creds = VaultCredentials { username: max.clone(), password: max.clone(), passphrase: Some(max) };
    assert!(t.auth.token_fits(&creds, Some(CLIENT), Some(&"s".repeat(MAX_SCOPE_LEN))));
}

#[tokio::test]
async fn server_can_revoke_a_grant() {
    let t = setup().await;
    let (access, refresh) = t.login().await;
    let grant = t.call_mcp(Some(&access)).await.body.split_once(' ').unwrap().1.to_string();
    t.auth.inner.writer.fail.store(true, Ordering::Relaxed);
    assert!(!t.auth.revoke_grant(&grant).await);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::OK, "kept when not saved");
    t.auth.inner.writer.fail.store(false, Ordering::Relaxed);
    assert!(t.auth.revoke_grant(&grant).await);
    let r = t.call_mcp(Some(&access)).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers[header::WWW_AUTHENTICATE].to_str().unwrap().contains("invalid_token"));
    assert_invalid_grant(&t.refresh(&refresh).await);
    assert!(t.auth.revoke_grant(&grant).await, "unknown id");
}

#[tokio::test]
async fn concurrent_refresh_during_a_failed_save_keeps_the_grant() {
    let t = setup().await;
    let (_, r0) = t.login().await;
    // The first refresh's save is slow and fails; the second arrives while
    // it is still in flight.
    t.auth.inner.writer.delay_ms.store(50, Ordering::SeqCst);
    t.auth.inner.writer.fail_once.store(true, Ordering::SeqCst);
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..2 {
        let app = t.app.clone();
        let body = form(&[("grant_type", "refresh_token"), ("refresh_token", &r0), ("client_id", CLIENT)]);
        set.spawn(async move {
            let req = Request::post("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap();
            send_to(app, req, Some(PUBLIC)).await
        });
    }
    let results = set.join_all().await;
    t.auth.inner.writer.delay_ms.store(0, Ordering::SeqCst);
    let ok: Vec<&Resp> = results.iter().filter(|r| r.status == StatusCode::OK).collect();
    assert_eq!(ok.len(), 1, "{:?}", results.iter().map(|r| r.status).collect::<Vec<_>>());
    assert!(results.iter().any(|r| r.status == StatusCode::INTERNAL_SERVER_ERROR));
    // The refresh token that was handed out is the current one.
    let r1 = ok[0].json()["refresh_token"].as_str().unwrap().to_string();
    let next = t.refresh(&r1).await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.body);
    assert_eq!(t.grant_count(), 1);
    // And a plain retry after a failed save works too.
    let r2 = next.json()["refresh_token"].as_str().unwrap().to_string();
    t.auth.inner.writer.fail_once.store(true, Ordering::SeqCst);
    assert_eq!(t.refresh(&r2).await.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(t.refresh(&r2).await.status, StatusCode::OK);
}

#[tokio::test]
async fn empty_client_secret_counts_as_absent() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    let base = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", REDIRECT),
        ("client_id", CLIENT),
        ("code_verifier", verifier.as_str()),
    ];
    let mut with_secret = base.to_vec();
    with_secret.push(("client_secret", "s3cret"));
    let r = t.token(&with_secret).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["error"], "invalid_client");
    let mut empty = base.to_vec();
    empty.push(("client_secret", ""));
    assert_eq!(t.token(&empty).await.status, StatusCode::OK);
}

#[tokio::test]
async fn claude_com_callback_is_accepted() {
    let t = setup().await;
    let verifier = format!("{}{}", random_id(), random_id());
    let ch = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let cb = "https://claude.com/api/mcp/auth_callback";
    let page = t.get(&t.authorize_uri(&ch, &[("redirect_uri", cb)]), LAN).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csp = page.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("form-action 'self' https://claude.com"), "{csp}");
    let r = t.submit_consent(&page, "alice", PW, PP).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let loc = r.location();
    assert!(loc.as_str().starts_with(cb));
    let code = query_param(&loc, "code").unwrap();
    let r = t
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", cb),
            ("client_id", CLIENT),
            ("code_verifier", &verifier),
        ])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

// Second review round: each of these failed before its fix.

#[tokio::test]
async fn failed_revoke_cannot_resurrect_a_concurrent_revoke_all() {
    let t = setup().await;
    let (a1, _) = t.login().await;
    let (a2, _) = t.login().await;
    let g1 = t.call_mcp(Some(&a1)).await.body.split_once(' ').unwrap().1.to_string();
    t.auth.inner.writer.delay_ms.store(30, Ordering::SeqCst);
    t.auth.inner.writer.fail_once.store(true, Ordering::SeqCst);
    let (single, all) = tokio::join!(t.auth.delete_grants(Some(&g1)), t.auth.delete_grants(None));
    t.auth.inner.writer.delay_ms.store(0, Ordering::SeqCst);
    assert!(single.is_err(), "the first save fails");
    assert!(all.is_ok(), "revoke-all reported done");
    // Reported done, so it is done: nothing comes back.
    assert_eq!(t.grant_count(), 0);
    assert_eq!(t.call_mcp(Some(&a1)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(t.call_mcp(Some(&a2)).await.status, StatusCode::UNAUTHORIZED);
    let file = std::fs::read_to_string(t.dir.join("tokens.json")).unwrap();
    assert!(!file.contains(&g1), "{file}");
}

#[tokio::test]
async fn failed_revoke_cannot_resurrect_a_misuse_revocation() {
    let t = setup().await;
    let (a1, _) = t.login().await;
    let g1 = t.call_mcp(Some(&a1)).await.body.split_once(' ').unwrap().1.to_string();
    t.auth.inner.writer.delay_ms.store(30, Ordering::SeqCst);
    t.auth.inner.writer.fail_once.store(true, Ordering::SeqCst);
    let (single, ()) = tokio::join!(t.auth.delete_grants(Some(&g1)), t.auth.revoke_fail_closed(&g1));
    t.auth.inner.writer.delay_ms.store(0, Ordering::SeqCst);
    assert!(single.is_err());
    assert_eq!(t.call_mcp(Some(&a1)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unsaved_misuse_revocation_still_refuses_and_is_saved_later() {
    let t = setup().await;
    let (a1, r1) = t.login().await;
    let g1 = t.call_mcp(Some(&a1)).await.body.split_once(' ').unwrap().1.to_string();
    t.auth.inner.writer.fail_once.store(true, Ordering::SeqCst);
    t.auth.revoke_fail_closed(&g1).await;
    assert_eq!(t.call_mcp(Some(&a1)).await.status, StatusCode::UNAUTHORIZED);
    assert_invalid_grant(&t.refresh(&r1).await);
    // The next successful save carries the revocation to disk.
    t.login().await;
    let file = std::fs::read_to_string(t.dir.join("tokens.json")).unwrap();
    assert!(!file.contains(&g1), "{file}");
    assert_eq!(t.grant_count(), 1);
}

#[tokio::test]
async fn unauthenticated_code_replay_changes_nothing() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    let r = t.exchange(&code, &verifier).await;
    let access = r.json()["access_token"].as_str().unwrap().to_string();
    // Someone holding only the spent code: wrong verifier, wrong client.
    assert_invalid_grant(&t.exchange(&code, "x123456789x123456789x123456789x123456789x123").await);
    let r = t
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("client_id", "https://evil.example/client"),
            ("code_verifier", &verifier),
        ])
        .await;
    assert_invalid_grant(&r);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::OK);
    assert_eq!(t.grant_count(), 1);
    // A replay that proves the binding is misuse and revokes.
    assert_invalid_grant(&t.exchange(&code, &verifier).await);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn one_address_cannot_lock_out_another() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    let post = |user: &str, pw: &str| {
        form(&[
            ("authreq", &extract(&page.body, "authreq")),
            ("csrf", &extract(&page.body, "csrf")),
            ("username", user),
            ("password", pw),
            ("passphrase", PP),
            ("decision", "approve"),
        ])
    };
    let other = "10.20.20.66:1";
    for _ in 0..RATE_MAX_FAILURES {
        assert_eq!(t.post_form("/authorize", post("alice", "bad"), other).await.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(t.post_form("/authorize", post("alice", PW), other).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(t.post_form("/authorize", post("alice", PW), LAN).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn global_ceiling_backs_up_the_per_address_limit() {
    let t = setup().await;
    let (page, _) = t.consent().await;
    let post = |pw: &str| {
        form(&[
            ("authreq", &extract(&page.body, "authreq")),
            ("csrf", &extract(&page.body, "csrf")),
            ("username", "alice"),
            ("password", pw),
            ("passphrase", PP),
            ("decision", "approve"),
        ])
    };
    let mut n = 0;
    'outer: for host in 10..250 {
        let addr = format!("10.20.21.{host}:1");
        for _ in 0..RATE_MAX_FAILURES - 1 {
            if n == RATE_GLOBAL_MAX_FAILURES {
                break 'outer;
            }
            assert_eq!(t.post_form("/authorize", post("bad"), &addr).await.status, StatusCode::UNAUTHORIZED);
            n += 1;
        }
    }
    assert_eq!(t.post_form("/authorize", post(PW), LAN).await.status, StatusCode::TOO_MANY_REQUESTS);
    t.advance(RATE_LOCKOUT);
    let (page, _) = t.consent().await;
    assert_eq!(t.submit_consent(&page, "alice", PW, PP).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test(start_paused = true)]
async fn slow_grant_save_does_not_block_other_codes() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    let (page, _) = t.consent().await;
    t.auth.inner.writer.delay_ms.store(1000, Ordering::SeqCst);
    let app = t.app.clone();
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", REDIRECT),
        ("client_id", CLIENT),
        ("code_verifier", &verifier),
    ]);
    let slow = tokio::spawn(async move {
        let req = Request::post("/token").body(Body::from(body)).unwrap();
        send_to(app, req, Some(PUBLIC)).await.status
    });
    while t.auth.inner.writer.started.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    // Another consent issues its code without waiting for that save.
    let start = tokio::time::Instant::now();
    assert_eq!(t.submit_consent(&page, "alice", PW, PP).await.status, StatusCode::SEE_OTHER);
    assert!(start.elapsed() < std::time::Duration::from_millis(500), "{:?}", start.elapsed());
    assert_eq!(slow.await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn malformed_codes_and_large_bodies_are_refused_early() {
    let t = setup().await;
    let (code, verifier) = t.code().await;
    // Wrong shape: refused without touching the code table.
    let held = t.auth.inner.codes.lock().await;
    for bad in [format!("{code}x"), code[1..].to_string(), format!("{}!", &code[1..]), "a".repeat(10_000)] {
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), t.exchange(&bad, &verifier)).await.expect("didn't wait for the lock");
        assert_invalid_grant(&r);
    }
    drop(held);
    // Bodies over the limit are refused on every route.
    let big = format!("grant_type=authorization_code&code={}", "a".repeat(MAX_FORM_BODY));
    let req = Request::post("/token").body(Body::from(big.clone())).unwrap();
    assert_eq!(t.send(req, Some(PUBLIC)).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    for uri in ["/authorize", "/tokens/static", "/tokens/revoke", "/tokens/revoke-all"] {
        assert_eq!(t.post_form(uri, big.clone(), LAN).await.status, StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
    }
    // The real code still works.
    assert_eq!(t.exchange(&code, &verifier).await.status, StatusCode::OK);
}

const SIGNIN: &str = "http://obsidian.server.home";
const SIGNIN_HOST: &str = "obsidian.server.home";
const PUBLIC_HOST: &str = "obsidian.example";
/// Other spellings of the sign-in host name, which all count as that host.
const SIGNIN_SPELLINGS: [&str; 6] = [
    "obsidian.server.home",
    "Obsidian.Server.HOME",
    "obsidian.server.home.",
    "obsidian.server.home:80",
    "obsidian.server.home:080",
    "obsidian.server.home:8790",
];

/// A server whose sign-in pages live on `SIGNIN`, with the host split over
/// every route, `/mcp` included.
async fn setup_split() -> T {
    let dir = std::env::temp_dir().join(format!("obsidian-auth-test-{}", random_id()));
    let fake = Arc::new(Fake::default());
    let mut cfg = config(&dir);
    cfg.signin_origin = Some(SIGNIN.parse().unwrap());
    let auth = Auth::new(cfg, fake.clone()).await.unwrap();
    T { app: auth.split_hosts(app_for(&auth)), auth, fake, dir, cookie: Default::default() }
}

fn on_host(mut req: Request<Body>, host: &str) -> Request<Body> {
    req.headers_mut().insert(header::HOST, host.parse().unwrap());
    req
}

fn signin_post(uri: &str, body: String) -> Request<Body> {
    let mut req = on_host(browser_post(uri, body), SIGNIN_HOST);
    req.headers_mut().insert(header::ORIGIN, SIGNIN.parse().unwrap());
    req
}

fn approve_form(page: &Resp) -> String {
    form(&[
        ("authreq", &extract(&page.body, "authreq")),
        ("csrf", &extract(&page.body, "csrf")),
        ("username", "alice"),
        ("password", PW),
        ("passphrase", PP),
        ("decision", "approve"),
    ])
}

fn token_request(host: &str) -> Request<Body> {
    on_host(
        Request::post("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("grant_type=refresh_token&refresh_token=x&client_id=x"))
            .unwrap(),
        host,
    )
}

fn mcp_request(host: &str) -> Request<Body> {
    on_host(Request::post("/mcp").header(header::AUTHORIZATION, "Bearer x").body(Body::empty()).unwrap(), host)
}

/// A request body that records whether anything polled it.
struct Untouched(Arc<std::sync::atomic::AtomicBool>);

impl http_body::Body for Untouched {
    type Data = axum::body::Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.0.store(true, Ordering::SeqCst);
        std::task::Poll::Ready(Some(Err(std::io::Error::other("body was read"))))
    }
}

impl T {
    async fn get_on(&self, uri: &str, host: &str, peer: &str) -> Resp {
        self.send(on_host(Request::get(uri).body(Body::empty()).unwrap(), host), Some(peer)).await
    }

    async fn consent_on_signin_host(&self) -> (Resp, String) {
        let verifier = format!("{}{}", random_id(), random_id());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let page = self.get_on(&self.authorize_uri(&challenge, &[]), SIGNIN_HOST, LAN).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        (page, verifier)
    }
}

#[tokio::test]
async fn split_leaves_metadata_on_the_public_url() {
    let t = setup_split().await;
    let r = t.get_on("/.well-known/oauth-authorization-server", PUBLIC_HOST, PUBLIC).await;
    assert_eq!(r.status, StatusCode::OK);
    let j = r.json();
    assert_eq!(j["issuer"], "https://obsidian.example");
    assert_eq!(j["authorization_endpoint"], "https://obsidian.example/authorize");
    assert_eq!(j["token_endpoint"], "https://obsidian.example/token");
    let r = t.get_on("/.well-known/oauth-protected-resource/mcp", PUBLIC_HOST, PUBLIC).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["authorization_servers"], json!(["https://obsidian.example"]));
}

#[tokio::test]
async fn public_host_redirects_sign_in_pages_to_the_signin_origin() {
    let t = setup_split().await;
    let ch = URL_SAFE_NO_PAD.encode(Sha256::digest(b"v"));
    let auth_uri = t.authorize_uri(&ch, &[]);
    for uri in [auth_uri.as_str(), "/tokens", "/tokens/static?x=%2F%2Fevil", "/authorize/x?a=b"] {
        // Before the LAN check: a public client is redirected, not refused.
        // An unknown host is redirected the same way, never to itself.
        for (host, peer) in [(PUBLIC_HOST, PUBLIC), ("obsidian.example.:443", PUBLIC), ("evil.example", LAN)] {
            let r = t.get_on(uri, host, peer).await;
            assert_eq!(r.status, StatusCode::FOUND, "{uri} {host}");
            assert_eq!(r.headers[header::LOCATION], format!("{SIGNIN}{uri}").as_str(), "{uri} {host}");
            assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
        }
        let head = t.send(on_host(Request::head(uri).body(Body::empty()).unwrap(), PUBLIC_HOST), Some(PUBLIC)).await;
        assert_eq!(head.status, StatusCode::FOUND, "HEAD {uri}");
    }
    // Paths that merely start with the same letters are not sign-in pages.
    for uri in ["/authorizex", "/tokensx"] {
        let r = t.get_on(uri, PUBLIC_HOST, PUBLIC).await;
        assert_ne!(r.status, StatusCode::FOUND, "{uri}");
        assert!(!r.headers.contains_key(header::LOCATION), "{uri}");
    }
    // An over-long query is refused rather than copied into a header.
    let long = format!("/authorize?state={}", "s".repeat(MAX_SIGNIN_REDIRECT_LEN));
    assert_eq!(t.get_on(&long, PUBLIC_HOST, PUBLIC).await.status, StatusCode::URI_TOO_LONG);
}

#[tokio::test]
async fn public_host_refuses_sign_in_forms() {
    let t = setup_split().await;
    let (page, _) = t.consent_on_signin_host().await;
    let consent = approve_form(&page);
    // Each of these would be processed, or answer 404, without the split.
    for uri in ["/authorize", "/authorize/x", "/tokens/static", "/tokens/revoke", "/tokens/revoke-all"] {
        // Sent from the public origin, and from the sign-in origin to the
        // wrong host: both are refused.
        for origin in ["https://obsidian.example", SIGNIN] {
            for host in [PUBLIC_HOST, "evil.example"] {
                let mut req = on_host(browser_post(uri, consent.clone()), host);
                req.headers_mut().insert(header::ORIGIN, origin.parse().unwrap());
                let r = t.send(req, Some(LAN)).await;
                assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED, "{uri} {origin} {host}");
                assert_eq!(r.headers[header::ALLOW], "GET, HEAD");
            }
        }
    }
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), 0);
    assert_eq!(t.grant_count(), 0);

    // The refusal never reads the body.
    let polled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let req = Request::post("/authorize")
        .header(header::HOST, PUBLIC_HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::ORIGIN, SIGNIN)
        .body(Body::new(Untouched(polled.clone())))
        .unwrap();
    let r = t.send(req, Some(LAN)).await;
    assert_eq!(r.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(!polled.load(Ordering::SeqCst), "the refused form's body was read");
}

#[tokio::test]
async fn sign_in_on_the_signin_host_gives_a_code_the_public_token_endpoint_accepts() {
    let t = setup_split().await;
    let (page, verifier) = t.consent_on_signin_host().await;
    assert!(page.body.contains("action=\"/authorize\""));
    let r = t.send(signin_post("/authorize", approve_form(&page)), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let loc = r.location();
    assert_eq!(format!("{}://{}{}", loc.scheme(), loc.host_str().unwrap(), loc.path()), REDIRECT);
    assert_eq!(query_param(&loc, "iss").as_deref(), Some("https://obsidian.example"));
    let code = query_param(&loc, "code").unwrap();

    let req = on_host(
        Request::post("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("client_id", CLIENT),
                ("code_verifier", &verifier),
                ("resource", RESOURCE),
            ])))
            .unwrap(),
        PUBLIC_HOST,
    );
    let r = t.send(req, Some(PUBLIC)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let access = r.json()["access_token"].as_str().unwrap().to_string();
    let req = on_host(
        Request::post("/mcp").header(header::AUTHORIZATION, format!("Bearer {access}")).body(Body::empty()).unwrap(),
        PUBLIC_HOST,
    );
    assert_eq!(t.send(req, Some(PUBLIC)).await.status, StatusCode::OK);

    // The token page works on the sign-in host, with its own origin.
    let login = t.get_on("/tokens", SIGNIN_HOST, LAN).await;
    let r = t.send(signin_post("/tokens/login", login_form(&login.body)), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    t.keep_cookie(&r);
    let list = t.get_on("/tokens", SIGNIN_HOST, LAN).await;
    assert_eq!(list.status, StatusCode::OK);
    let r = t.send(signin_post("/tokens/revoke-all", form(&[("csrf", &revoke_all_csrf(&list.body))])), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.headers[header::LOCATION], "/tokens");
    assert_eq!(t.grant_count(), 0);
}

#[tokio::test]
async fn signin_forms_need_exactly_the_signin_origin() {
    let t = setup_split().await;
    let (page, _) = t.consent_on_signin_host().await;
    let body = approve_form(&page);
    // The public origin, no Origin at all, or two of them.
    let wrong: [&[&str]; 4] = [&["https://obsidian.example"], &[], &[SIGNIN, SIGNIN], &[SIGNIN, "https://obsidian.example"]];
    for origins in wrong {
        for site in [None, Some("same-origin")] {
            let mut b = Request::post("/authorize")
                .header(header::HOST, SIGNIN_HOST)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            for o in origins {
                b = b.header(header::ORIGIN, *o);
            }
            if let Some(s) = site {
                b = b.header("sec-fetch-site", s);
            }
            let r = t.send(b.body(Body::from(body.clone())).unwrap(), Some(LAN)).await;
            assert_eq!(r.status, StatusCode::FORBIDDEN, "{origins:?} {site:?}");
        }
    }
    let login = t.get_on("/tokens", SIGNIN_HOST, LAN).await;
    let login_body = login_form(&login.body);
    let r = t.send(on_host(browser_post("/tokens/login", login_body.clone()), SIGNIN_HOST), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    let mut no_origin = on_host(browser_post("/tokens/login", login_body.clone()), SIGNIN_HOST);
    no_origin.headers_mut().remove(header::ORIGIN);
    no_origin.headers_mut().remove("sec-fetch-site");
    assert_eq!(t.send(no_origin, Some(LAN)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), 0);

    // The same forms with the sign-in origin, as a browser on the plain-HTTP
    // page sends them (no Sec-Fetch-Site there).
    let mut ok = signin_post("/tokens/login", login_body);
    ok.headers_mut().remove("sec-fetch-site");
    let r = t.send(ok, Some(LAN)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let mut ok = signin_post("/authorize", body);
    ok.headers_mut().remove("sec-fetch-site");
    assert_eq!(t.send(ok, Some(LAN)).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn signin_host_serves_only_the_sign_in_pages() {
    let t = setup_split().await;
    for host in SIGNIN_SPELLINGS {
        for uri in [
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/mcp",
            "/",
        ] {
            assert_eq!(t.get_on(uri, host, LAN).await.status, StatusCode::NOT_FOUND, "{host} {uri}");
        }
        assert_eq!(t.send(token_request(host), Some(LAN)).await.status, StatusCode::NOT_FOUND, "{host} /token");
        assert_eq!(t.send(mcp_request(host), Some(LAN)).await.status, StatusCode::NOT_FOUND, "{host} /mcp");
        assert_eq!(t.get_on("/tokens", host, LAN).await.status, StatusCode::OK, "{host}");
    }
    let head = t.send(on_host(Request::head("/tokens").body(Body::empty()).unwrap(), SIGNIN_HOST), Some(LAN)).await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    // The sign-in pages keep their LAN check.
    assert_eq!(t.get_on("/tokens", SIGNIN_HOST, PUBLIC).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.get_on("/tokens", SIGNIN_HOST, "10.20.20.1:1").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn hosts_other_than_public_and_signin_get_no_api() {
    let t = setup_split().await;
    for host in ["evil.example", "127.0.0.1:8790", "[::1]:8790", "obsidian.example.evil"] {
        assert_eq!(t.send(token_request(host), Some(LAN)).await.status, StatusCode::NOT_FOUND, "{host} /token");
        assert_eq!(t.send(mcp_request(host), Some(LAN)).await.status, StatusCode::NOT_FOUND, "{host} /mcp");
        let r = t.get_on("/.well-known/oauth-authorization-server", host, LAN).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{host}");
    }
    // The public name in any spelling keeps the API.
    for host in ["obsidian.example", "OBSIDIAN.example.", "obsidian.example:443", "obsidian.example:8790"] {
        let r = t.send(token_request(host), Some(PUBLIC)).await;
        assert!(r.json()["error"].is_string(), "{host} /token: {} {}", r.status, r.body);
        assert_eq!(t.send(mcp_request(host), Some(PUBLIC)).await.status, StatusCode::UNAUTHORIZED, "{host} /mcp");
    }
}

#[tokio::test]
async fn unclear_hosts_are_refused() {
    let t = setup_split().await;
    let bad_hosts: [&[u8]; 9] = [
        b"",
        b"obsidian.server.home:",
        b"obsidian.server.home:x",
        b"obsidian.server.home:99999",
        b"alice@obsidian.server.home",
        b"obsidian.server.home\xff",
        b"[::1",
        b"a:b:c",
        b"obsidian server",
    ];
    for host in bad_hosts {
        for uri in ["/tokens", "/token"] {
            let mut req = Request::get(uri).body(Body::empty()).unwrap();
            req.headers_mut().insert(header::HOST, HeaderValue::from_bytes(host).unwrap());
            assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::BAD_REQUEST, "{host:?} {uri}");
        }
    }
    // No Host at all.
    let r = t.send(Request::get("/tokens").body(Body::empty()).unwrap(), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Two Host headers, in either order.
    for (a, b) in [(PUBLIC_HOST, SIGNIN_HOST), (SIGNIN_HOST, PUBLIC_HOST), (SIGNIN_HOST, SIGNIN_HOST)] {
        let req = Request::post("/token").header(header::HOST, a).header(header::HOST, b).body(Body::empty()).unwrap();
        assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::BAD_REQUEST, "{a} {b}");
    }
    // An absolute-form target whose host differs from Host.
    for (target, host) in [
        ("http://obsidian.server.home/token", PUBLIC_HOST),
        ("https://obsidian.example/tokens", SIGNIN_HOST),
        ("http://alice@obsidian.server.home/tokens", SIGNIN_HOST),
    ] {
        let req = on_host(Request::get(target).body(Body::empty()).unwrap(), host);
        assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::BAD_REQUEST, "{target} {host}");
    }
    // An absolute-form target alone, or agreeing with Host, decides as Host does.
    let r = t.send(Request::get("http://obsidian.server.home/tokens").body(Body::empty()).unwrap(), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::OK);
    let req = on_host(Request::get("http://obsidian.server.home:80/token").body(Body::empty()).unwrap(), SIGNIN_HOST);
    assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn signin_origin_must_not_share_the_public_host() {
    let dir = std::env::temp_dir().join(format!("obsidian-auth-test-{}", random_id()));
    for bad in [
        "http://obsidian.example",
        "http://OBSIDIAN.example.",
        "https://obsidian.example:8443",
        "http://obsidian.server.home/path",
        "http://obsidian.server.home:0",
    ] {
        let mut cfg = config(&dir);
        cfg.signin_origin = Some(bad.parse().unwrap());
        assert!(matches!(Auth::new(cfg, Arc::new(Fake::default())).await, Err(Error::Config(_))), "{bad}");
    }

    // The issuer's own origin means no split at all: the pages are served on
    // any host, a POST on them is processed, and nothing needs a Host.
    let mut cfg = config(&dir);
    cfg.signin_origin = Some("https://obsidian.example".parse().unwrap());
    let auth = Auth::new(cfg, Arc::new(Fake::default())).await.unwrap();
    assert!(auth.inner.signin.is_none());
    let app = auth.split_hosts(auth.router());
    for host in [Some(PUBLIC_HOST), Some(SIGNIN_HOST), None] {
        let mut req = Request::get("/tokens").body(Body::empty()).unwrap();
        if let Some(h) = host {
            req = on_host(req, h);
        }
        assert_eq!(send_to(app.clone(), req, Some(LAN)).await.status, StatusCode::OK, "{host:?}");
        let mut req = token_request(SIGNIN_HOST);
        if host.is_none() {
            req.headers_mut().remove(header::HOST);
        }
        let r = send_to(app.clone(), req, Some(LAN)).await;
        assert!(r.json()["error"].is_string(), "{host:?} /token: {} {}", r.status, r.body);
    }
    let login = send_to(app.clone(), Request::get("/tokens").body(Body::empty()).unwrap(), Some(LAN)).await;
    let r = send_to(app, browser_post("/tokens/login", login_form(&login.body)), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn form_origins_follow_the_signin_origin() {
    // Form origins set before or after the sign-in origin don't widen what
    // the sign-in forms accept.
    let dir = std::env::temp_dir().join(format!("obsidian-auth-test-{}", random_id()));
    let mut cfg = config(&dir);
    cfg.signin_origin = Some(SIGNIN.parse().unwrap());
    cfg.form_origins = vec!["https://obsidian.example".into(), "https://other.example".into()];
    let auth = Auth::new(cfg, Arc::new(Fake::default())).await.unwrap();
    assert_eq!(auth.inner.form_origins, [SIGNIN]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The /tokens login form filled in with alice's login.
fn login_form(login_page: &str) -> String {
    form(&[("csrf", &extract(login_page, "csrf")), ("username", "alice"), ("password", PW), ("passphrase", PP)])
}

fn revoke_all_csrf(tokens_page: &str) -> String {
    let start = tokens_page.find("/tokens/revoke-all").unwrap();
    extract(&tokens_page[start..], "csrf")
}

async fn setup_cfg(edit: impl FnOnce(&mut AuthConfig)) -> T {
    let dir = std::env::temp_dir().join(format!("obsidian-auth-test-{}", random_id()));
    let fake = Arc::new(Fake::default());
    let mut cfg = config(&dir);
    edit(&mut cfg);
    let auth = Auth::new(cfg, fake.clone()).await.unwrap();
    T { app: auth.split_hosts(app_for(&auth)), auth, fake, dir, cookie: Default::default() }
}

/// The CSRF field of the form posting to `action` on `page`.
fn csrf_of(page: &str, action: &str) -> String {
    let start = page.find(&format!("action=\"{action}\"")).unwrap_or_else(|| panic!("no {action} form in {page}"));
    extract(&page[start..], "csrf")
}

const SESSION_POSTS: [&str; 5] = ["/tokens/static", "/tokens/revoke", "/tokens/revoke-all", "/tokens/section", "/tokens/logout"];

#[tokio::test]
async fn without_a_session_tokens_shows_only_the_login_form() {
    let t = setup_cfg(|c| c.tokens_section = Some(Arc::new(FakeSection::default()))).await;
    let (_access, _) = t.login().await;
    let page = t.get("/tokens", LAN).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("action=\"/tokens/login\""));
    for absent in ["Active tokens", "/tokens/revoke", "/tokens/static", "/tokens/section", "Old notes", "/tokens/logout"] {
        assert!(!page.body.contains(absent), "{absent} in {}", page.body);
    }
    // Every action is refused: with no cookie, an unknown one, or one in a
    // malformed form; whatever CSRF field it brings.
    let some_key = "x".repeat(43);
    for cookie in [None, Some(format!("tokens_session={}", "A".repeat(43))), Some("tokens_session=junk".into())] {
        for uri in SESSION_POSTS.into_iter().filter(|u| *u != "/tokens/logout") {
            for csrf in [t.auth.csrf(&uri[8..]), t.auth.csrf_for(&uri[8..], Some(&some_key))] {
                let mut req = browser_post(uri, form(&[("csrf", &csrf), ("id", "x"), ("label", "l"), ("action", "fix"), ("all", "1")]));
                if let Some(c) = &cookie {
                    req.headers_mut().insert(header::COOKIE, c.parse().unwrap());
                }
                let r = t.send(req, Some(LAN)).await;
                assert_eq!(r.status, StatusCode::FORBIDDEN, "{uri} {cookie:?}");
                assert!(r.body.contains("Not signed in"), "{uri}: {}", r.body);
            }
        }
    }
    assert_eq!(t.grant_count(), 1);
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn wrong_logins_start_no_session_and_count_towards_the_limit() {
    let t = setup().await;
    for _ in 0..5 {
        let r = t.tokens_login("wrong").await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert!(!r.headers.contains_key(header::SET_COOKIE));
    }
    assert_eq!(t.tokens_login(PW).await.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(t.cookie.lock().unwrap().is_none());
    assert_eq!(t.auth.inner.sessions.lock().unwrap().len(), 0);
    t.advance(601);
    t.sign_in_tokens().await;
    // A login form sent from elsewhere, or without its CSRF field, is refused
    // before the vault is asked.
    let calls = t.fake.calls.load(Ordering::SeqCst);
    let body = form(&[("username", "alice"), ("password", PW), ("passphrase", PP)]);
    assert_eq!(t.post_form("/tokens/login", body, LAN).await.status, StatusCode::FORBIDDEN);
    let page = t.get("/tokens/x", LAN).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    let mut req = browser_post("/tokens/login", login_form(&t.send(Request::get("/tokens").header(header::COOKIE, "x=y").body(Body::empty()).unwrap(), Some(LAN)).await.body));
    req.headers_mut().insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.post_form("/tokens/login", String::new(), PUBLIC).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), calls);
}

#[tokio::test]
async fn the_session_cookie_has_the_right_attributes() {
    // https sign-in origin (the issuer): Secure.
    let t = setup().await;
    let r = t.tokens_login(PW).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers[header::LOCATION], "/tokens");
    let cookie = r.headers[header::SET_COOKIE].to_str().unwrap().to_string();
    let id = cookie.strip_prefix("tokens_session=").unwrap().split(';').next().unwrap();
    assert_eq!(id.len(), 43);
    assert!(cookie.ends_with("; Path=/tokens; Max-Age=900; HttpOnly; SameSite=Strict; Secure"), "{cookie}");
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("Active tokens") && page.body.contains("action=\"/tokens/logout\""));

    // http sign-in origin: not Secure.
    let t = setup_split().await;
    let login = t.get_on("/tokens", SIGNIN_HOST, LAN).await;
    let r = t.send(signin_post("/tokens/login", login_form(&login.body)), Some(LAN)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let cookie = r.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.ends_with("; Path=/tokens; Max-Age=900; HttpOnly; SameSite=Strict"), "{cookie}");
}

#[tokio::test]
async fn mint_and_revoke_need_no_credentials_in_the_form() {
    let t = setup().await;
    let (access, _) = t.login().await;
    t.sign_in_tokens().await;
    let calls = t.fake.calls.load(Ordering::SeqCst);
    let page = t.get("/tokens", LAN).await;
    let r = t.post_form("/tokens/static", form(&[("csrf", &csrf_of(&page.body, "/tokens/static")), ("label", "cli")]), LAN).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let start = r.body.find("<p class=\"token\">").unwrap() + "<p class=\"token\">".len();
    let token = r.body[start..start + r.body[start..].find('<').unwrap()].to_string();
    let ok = t.call_mcp(Some(&token)).await;
    assert!(ok.body.starts_with("alice "), "{}", ok.body);
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), calls, "minting asked the vault again");
    let page = t.get("/tokens", LAN).await;
    let r = t.post_form("/tokens/revoke-all", form(&[("csrf", &csrf_of(&page.body, "/tokens/revoke-all"))]), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(t.call_mcp(Some(&token)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_lasts_fifteen_minutes_from_login() {
    let t = setup().await;
    t.login().await;
    t.sign_in_tokens().await;
    t.advance(SESSION_TTL - 1);
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("Active tokens"));
    let csrf = csrf_of(&page.body, "/tokens/revoke-all");
    t.advance(1);
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("action=\"/tokens/login\"") && !page.body.contains("Active tokens"));
    assert_eq!(page.headers[header::SET_COOKIE].to_str().unwrap(), "tokens_session=; Path=/tokens; Max-Age=0; HttpOnly; SameSite=Strict; Secure");
    let r = t.post_form("/tokens/revoke-all", form(&[("csrf", &csrf)]), LAN).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(t.grant_count(), 1);
}

#[tokio::test]
async fn sign_out_ends_the_session() {
    let t = setup().await;
    t.login().await;
    t.sign_in_tokens().await;
    let old = t.cookie.lock().unwrap().clone().unwrap();
    let page = t.get("/tokens", LAN).await;
    let revoke_all = csrf_of(&page.body, "/tokens/revoke-all");
    let r = t.post_form("/tokens/logout", form(&[("csrf", &csrf_of(&page.body, "/tokens/logout"))]), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.headers[header::SET_COOKIE].to_str().unwrap().starts_with("tokens_session=; Path=/tokens; Max-Age=0;"));
    assert_eq!(t.auth.inner.sessions.lock().unwrap().len(), 0);
    // The old cookie and the old page's forms are dead.
    let mut req = browser_post("/tokens/revoke-all", form(&[("csrf", &revoke_all)]));
    req.headers_mut().insert(header::COOKIE, old.parse().unwrap());
    assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::FORBIDDEN);
    let page = t.send(Request::get("/tokens").header(header::COOKIE, old).body(Body::empty()).unwrap(), Some(LAN)).await;
    assert!(page.body.contains("action=\"/tokens/login\""));
    assert_eq!(t.grant_count(), 1);
    // Signing out again without a session just clears the cookie.
    let r = t.post_form("/tokens/logout", String::new(), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn at_most_eight_sessions_live_and_the_oldest_goes() {
    let t = setup().await;
    let mut cookies = Vec::new();
    for _ in 0..MAX_SESSIONS + 1 {
        t.sign_in_tokens().await;
        cookies.push(t.cookie.lock().unwrap().take().unwrap());
        t.advance(1);
    }
    assert_eq!(t.auth.inner.sessions.lock().unwrap().len(), MAX_SESSIONS);
    let page = |c: &str| t.send(Request::get("/tokens").header(header::COOKIE, c).body(Body::empty()).unwrap(), Some(LAN));
    assert!(page(&cookies[0]).await.body.contains("action=\"/tokens/login\""));
    for c in &cookies[1..] {
        assert!(page(c).await.body.contains("Active tokens"));
    }
}

#[tokio::test]
async fn the_session_cookie_counts_for_nothing_on_authorize() {
    let t = setup().await;
    t.sign_in_tokens().await;
    let calls = t.fake.calls.load(Ordering::SeqCst);
    // The consent page still asks for the login, and a consent without it
    // gets no code, cookie or not.
    let (page, _) = t.consent().await;
    assert!(page.body.contains("name=\"password\""));
    let body = form(&[
        ("authreq", &extract(&page.body, "authreq")),
        ("csrf", &extract(&page.body, "csrf")),
        ("decision", "approve"),
    ]);
    let r = t.post_form("/authorize", body, LAN).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(!r.headers.contains_key(header::LOCATION));
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), calls);
}

#[tokio::test]
async fn forms_are_bound_to_their_session() {
    let t = setup().await;
    t.login().await;
    t.sign_in_tokens().await;
    let first = t.get("/tokens", LAN).await;
    let first_csrf = csrf_of(&first.body, "/tokens/revoke-all");
    t.sign_in_tokens().await;
    // Another session's field, or one bound to none, is refused.
    for csrf in [first_csrf, t.auth.csrf("revoke-all")] {
        let r = t.post_form("/tokens/revoke-all", form(&[("csrf", &csrf)]), LAN).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN);
    }
    assert_eq!(t.grant_count(), 1);
    // The LAN check still applies with a live session.
    assert_eq!(t.get("/tokens", PUBLIC).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.get("/tokens", "10.20.20.1:1").await.status, StatusCode::FORBIDDEN);
}

/// A section that lists three items (one with markup in it, one blocked)
/// and records what it was asked to do, and for whom.
#[derive(Default)]
struct FakeSection {
    acts: std::sync::Mutex<Vec<(String, String, String)>>,
    hang: bool,
    /// Answer as a vault that refuses the login: in views, or in actions.
    reject_view: AtomicBool,
    reject_act: AtomicBool,
}

#[async_trait::async_trait]
impl TokensSection for FakeSection {
    fn title(&self) -> String {
        "Old notes <b>".into()
    }

    async fn view(&self, creds: &VaultCredentials) -> SectionView {
        if self.hang {
            std::future::pending::<()>().await;
        }
        if self.reject_view.load(Ordering::SeqCst) {
            return SectionView { login_rejected: true, ..Default::default() };
        }
        let item = |id: &str, blocked: Option<&str>| SectionItem {
            id: id.into(),
            cells: vec![id.into(), "10".into()],
            blocked: blocked.map(Into::into),
        };
        SectionView {
            status: vec![format!("2 notes for {}", creds.username), "Second <p>".into()],
            columns: vec!["Path".into(), "Size".into()],
            items: vec![item("a/<script>.md", None), item("b.md", None), item("c.md", Some("resolve <it> first"))],
            item_actions: vec![ItemAction { name: "fix\"".into(), label: "Fix <it>".into() }],
            actions: vec![
                SectionAction {
                    name: "fix\"".into(),
                    label: "Fix all".into(),
                    confirm: Some("Fix <2> notes".into()),
                    carries: Some("a\"<1> b".into()),
                },
                SectionAction { name: "load".into(), label: "Load".into(), confirm: None, carries: None },
            ],
            login_rejected: false,
        }
    }

    async fn act(&self, creds: &VaultCredentials, action: &str, target: Target<'_>) -> ActResult {
        self.acts.lock().unwrap().push((creds.username.clone(), action.into(), format!("{target:?}")));
        let items = match target {
            Target::Item(i) => vec![i.to_string()],
            Target::Section { .. } => vec!["a/<script>.md".into(), "b.md".into()],
        };
        ActResult {
            outcomes: items.into_iter().map(|i| ItemOutcome { ok: i == "b.md", text: format!("done <{action}>"), item: i }).collect(),
            login_rejected: self.reject_act.load(Ordering::SeqCst),
        }
    }
}

#[tokio::test]
async fn the_server_section_is_rendered_escaped_and_dispatches_actions() {
    let section = Arc::new(FakeSection::default());
    let t = setup_cfg(|c| c.tokens_section = Some(section.clone())).await;
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("<h2>Old notes &lt;b&gt;</h2>"), "{}", page.body);
    assert!(page.body.contains("<p>2 notes for alice</p><p>Second &lt;p&gt;</p>"));
    assert!(page.body.contains("<td>a/&lt;script&gt;.md</td>") && !page.body.contains("<script>"));
    assert!(page.body.contains("value=\"a/&lt;script&gt;.md\"") && page.body.contains("value=\"fix&quot;\""));
    // The blocked item has its text and no button.
    assert_eq!(page.body.matches(">Fix &lt;it&gt;</button>").count(), 2);
    assert!(page.body.contains("<td>resolve &lt;it&gt; first</td>") && !page.body.contains("value=\"c.md\""));
    assert!(page.body.contains("name=\"confirm\" value=\"1\" required> Fix &lt;2&gt; notes</label><button type=\"submit\">Fix all</button>"));
    assert_eq!(page.body.matches("name=\"confirm\"").count(), 1);
    assert!(page.body.contains(">Load</button>"));
    // What the action carries goes back in the form, escaped, once.
    assert_eq!(page.body.matches("<input type=\"hidden\" name=\"carried\" value=\"a&quot;&lt;1&gt; b\">").count(), 1);

    let csrf = csrf_of(&page.body, "/tokens/section");
    let r = t.post_form("/tokens/section", form(&[("csrf", &csrf), ("action", "fix\""), ("item", "a/<script>.md")]), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers[header::LOCATION], "/tokens");
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("<li class=\"error\">a/&lt;script&gt;.md: done &lt;fix&quot;&gt;</li>"), "{}", page.body);
    // Shown once.
    assert!(!t.get("/tokens", LAN).await.body.contains("done &lt;"));

    // A carried set bigger than other forms may be.
    let big = "ab ".repeat(MAX_FORM_BODY / 2);
    for (all, confirm, carried) in [("1", Some("1"), Some(big.as_str())), ("1", None, None)] {
        let mut f = vec![("csrf", csrf.as_str()), ("action", "fix\""), ("all", all)];
        f.extend(confirm.map(|c| ("confirm", c)));
        f.extend(carried.map(|c| ("carried", c)));
        let r = t.post_form("/tokens/section", form(&f), LAN).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    // The section keeps the LAN check.
    let r = t.post_form("/tokens/section", form(&[("csrf", &csrf), ("action", "fix"), ("all", "1")]), PUBLIC).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // The carried set has its own limit.
    let huge = "a".repeat(MAX_CARRIED_LEN + MAX_FORM_BODY);
    let r = t.post_form("/tokens/section", form(&[("csrf", &csrf), ("action", "fix"), ("all", "1"), ("carried", &huge)]), LAN).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    // Other forms keep the smaller limit.
    let r = t.post_form("/tokens/static", form(&[("csrf", &csrf), ("label", &big)]), LAN).await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("<li>b.md: done &lt;fix&quot;&gt;</li>"), "{}", page.body);
    assert_eq!(
        *section.acts.lock().unwrap(),
        [
            ("alice".to_string(), "fix\"".to_string(), "Item(\"a/<script>.md\")".to_string()),
            ("alice".to_string(), "fix\"".to_string(), format!("Section {{ confirmed: true, carried: Some({big:?}) }}")),
            ("alice".to_string(), "fix\"".to_string(), "Section { confirmed: false, carried: None }".to_string()),
        ]
    );
    // Neither or both of item and all, a confirmation on an item or of
    // another value, or no action: refused, nothing run.
    for body in [
        form(&[("csrf", &csrf), ("action", "fix")]),
        form(&[("csrf", &csrf), ("action", "fix"), ("item", "b.md"), ("all", "1")]),
        form(&[("csrf", &csrf), ("action", "fix"), ("item", "b.md"), ("confirm", "1")]),
        form(&[("csrf", &csrf), ("action", "fix"), ("all", "1"), ("confirm", "on")]),
        form(&[("csrf", &csrf), ("item", "b.md")]),
        form(&[("csrf", &csrf), ("action", &"f".repeat(65)), ("all", "1")]),
        form(&[("csrf", &csrf), ("action", "fix"), ("item", &"a".repeat(8193))]),
        form(&[("csrf", &csrf), ("action", "fix"), ("item", "b.md"), ("carried", "x")]),
    ] {
        assert_eq!(t.post_form("/tokens/section", body, LAN).await.status, StatusCode::BAD_REQUEST);
    }
    // Without a session, nothing runs.
    *t.cookie.lock().unwrap() = None;
    let r = t.post_form("/tokens/section", form(&[("csrf", &csrf), ("action", "fix"), ("all", "1")]), LAN).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(section.acts.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_login_the_vault_refuses_ends_the_session() {
    let section = Arc::new(FakeSection::default());
    let t = setup_cfg(|c| c.tokens_section = Some(section.clone())).await;
    for in_view in [true, false] {
        t.sign_in_tokens().await;
        let page = t.get("/tokens", LAN).await;
        let csrf = csrf_of(&page.body, "/tokens/section");
        let r = if in_view {
            section.reject_view.store(true, Ordering::SeqCst);
            t.get("/tokens", LAN).await
        } else {
            section.reject_act.store(true, Ordering::SeqCst);
            t.post_form("/tokens/section", form(&[("csrf", &csrf), ("action", "load"), ("all", "1")]), LAN).await
        };
        section.reject_view.store(false, Ordering::SeqCst);
        section.reject_act.store(false, Ordering::SeqCst);
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "in view: {in_view}");
        assert!(r.body.contains("no longer accepts") && r.body.contains("action=\"/tokens/login\""));
        assert!(r.headers[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
        assert_eq!(t.auth.inner.sessions.lock().unwrap().len(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn a_section_that_does_not_answer_leaves_the_page_working() {
    let t = setup_cfg(|c| c.tokens_section = Some(Arc::new(FakeSection { hang: true, ..Default::default() }))).await;
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("did not answer in time") && page.body.contains("Active tokens"));
}

#[tokio::test]
async fn without_a_section_there_is_none() {
    let t = setup().await;
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    assert!(!page.body.contains("/tokens/section"));
    let csrf = t.auth.csrf_for("section", None);
    let r = t.post_form("/tokens/section", form(&[("csrf", &csrf), ("action", "x"), ("all", "1")]), LAN).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn of_several_session_cookies_the_live_one_counts() {
    let t = setup().await;
    t.sign_in_tokens().await;
    let live = t.cookie.lock().unwrap().take().unwrap();
    // A cookie set for a parent domain by a sibling site arrives next to ours.
    for header in [
        format!("tokens_session=junk; {live}"),
        format!("{live}; tokens_session={}", "A".repeat(43)),
    ] {
        let page = t.send(Request::get("/tokens").header(header::COOKIE, header.clone()).body(Body::empty()).unwrap(), Some(LAN)).await;
        assert!(page.body.contains("Active tokens"), "{header}");
    }
}

#[tokio::test]
async fn logging_in_again_ends_the_session_the_cookie_named() {
    let t = setup().await;
    t.sign_in_tokens().await;
    let first = t.cookie.lock().unwrap().clone().unwrap();
    t.sign_in_tokens().await;
    assert_ne!(t.cookie.lock().unwrap().clone().unwrap(), first);
    assert_eq!(t.auth.inner.sessions.lock().unwrap().len(), 1);
    let page = t.send(Request::get("/tokens").header(header::COOKIE, first).body(Body::empty()).unwrap(), Some(LAN)).await;
    assert!(page.body.contains("action=\"/tokens/login\""));
}

#[tokio::test]
async fn tokens_forms_need_exactly_one_origin_in_every_mode() {
    let t = setup().await;
    let page = t.get("/tokens", LAN).await;
    let body = login_form(&page.body);
    // No Origin and no Sec-Fetch-Site, or two Origins: refused before the
    // vault is asked.
    for origins in [&[][..], &["https://obsidian.example", "https://obsidian.example"][..]] {
        let mut b = Request::post("/tokens/login").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        for o in origins {
            b = b.header(header::ORIGIN, *o);
        }
        let r = t.send(b.body(Body::from(body.clone())).unwrap(), Some(LAN)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{origins:?}");
    }
    assert_eq!(t.fake.calls.load(Ordering::SeqCst), 0);
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    let mut req = browser_post("/tokens/static", form(&[("csrf", &csrf_of(&page.body, "/tokens/static")), ("label", "x")]));
    req.headers_mut().remove(header::ORIGIN);
    req.headers_mut().remove("sec-fetch-site");
    assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.grant_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn expired_sessions_are_dropped_without_further_traffic() {
    let t = setup().await;
    t.sign_in_tokens().await;
    assert_eq!(t.auth.inner.sessions.lock().unwrap().len(), 1);
    t.advance(SESSION_TTL);
    tokio::time::sleep(SESSION_SWEEP_INTERVAL * 2).await;
    assert_eq!(t.auth.inner.sessions.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn outcomes_of_several_actions_are_all_shown() {
    let section = Arc::new(FakeSection::default());
    let t = setup_cfg(|c| c.tokens_section = Some(section.clone())).await;
    t.sign_in_tokens().await;
    let page = t.get("/tokens", LAN).await;
    let csrf = csrf_of(&page.body, "/tokens/section");
    for item in ["a/<script>.md", "b.md"] {
        let r = t.post_form("/tokens/section", form(&[("csrf", &csrf), ("action", "fix\""), ("item", item)]), LAN).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    let page = t.get("/tokens", LAN).await;
    assert!(page.body.contains("a/&lt;script&gt;.md: done") && page.body.contains("b.md: done"), "{}", page.body);
}
