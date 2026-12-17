//! End-to-end tests against the router.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::{
    body::Body,
    extract::{ConnectInfo, Extension},
    http::{header, HeaderMap, Request, StatusCode},
    routing::post,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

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
    T { app: app_for(&auth), auth, fake, dir }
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

    async fn send(&self, req: Request<Body>, peer: Option<&str>) -> Resp {
        send_to(self.app.clone(), req, peer).await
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
    let t2 = T { app: app_for(&again), auth: again, fake, dir: t.dir.join("unused") };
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
    // Also on the static-token form, since the limit is global.
    let tokens = t.get("/tokens", LAN).await;
    let body = form(&[
        ("csrf", &extract(&tokens.body, "csrf").to_string()),
        ("label", "x"),
        ("username", "alice"),
        ("password", PW),
        ("passphrase", PP),
    ]);
    // The first csrf on the page belongs to the mint form when no grants exist.
    assert_eq!(t.post_form("/tokens/static", body, LAN).await.status, StatusCode::TOO_MANY_REQUESTS);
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
    let page = t.get("/tokens", LAN).await;
    let mint = |csrf: &str, pw: &str| {
        form(&[("csrf", csrf), ("label", "laptop <script>"), ("username", "alice"), ("password", pw), ("passphrase", PP)])
    };
    let csrf = extract(&page.body, "csrf");
    let r = t.post_form("/tokens/static", mint(&csrf, "wrong"), LAN).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(t.grant_count(), 0);
    let r = t.post_form("/tokens/static", mint(&csrf, PW), LAN).await;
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
    // The list never shows it again.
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
    let page = t.get("/tokens", LAN).await;
    let csrf = extract(&page.body, "csrf");
    t.auth.inner.writer.fail.store(true, Ordering::Relaxed);
    let body = form(&[("csrf", &csrf), ("label", "cli"), ("username", "alice"), ("password", PW), ("passphrase", PP)]);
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
    stuck.abort();
    let _ = stuck.await;
    let r = t.post_form("/authorize", post("alice"), LAN).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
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
    let t = T { app: app_for(&auth), auth, fake, dir };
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
    let t2 = T { app: app_for(&again), auth: again, fake, dir: t.dir.join("unused") };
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
    let body = form(&[
        ("csrf", &extract(&tokens.body, "csrf")),
        ("label", "x"),
        ("username", "alice"),
        ("password", PW),
        ("passphrase", &long),
    ]);
    assert_eq!(t.post_form("/tokens/static", body, LAN).await.status, StatusCode::BAD_REQUEST);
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
