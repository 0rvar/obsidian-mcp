//! End-to-end tests against the router.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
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

struct Fake;

#[async_trait::async_trait]
impl CredentialVerifier for Fake {
    async fn verify(&self, c: &VaultCredentials) -> Result<(), VerifyError> {
        match (c.username.as_str(), c.password.as_str(), c.passphrase.as_deref()) {
            ("down", _, _) => Err(VerifyError::Unavailable),
            ("alice", PW, Some(PP)) => Ok(()),
            _ => Err(VerifyError::Rejected),
        }
    }
}

struct T {
    auth: Auth,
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
    let auth = Auth::new(config(&dir), Arc::new(Fake)).await.unwrap();
    T { app: app_for(&auth), auth, dir }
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

impl T {
    fn advance(&self, secs: u64) {
        self.auth.inner.clock_offset.fetch_add(secs, Ordering::Relaxed);
    }

    async fn send(&self, mut req: Request<Body>, peer: Option<&str>) -> Resp {
        if let Some(p) = peer {
            req.extensions_mut().insert(ConnectInfo::<SocketAddr>(p.parse().unwrap()));
        }
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
        Resp { status, headers, body }
    }

    async fn get(&self, uri: &str, peer: &str) -> Resp {
        self.send(Request::get(uri).body(Body::empty()).unwrap(), Some(peer)).await
    }

    async fn post_form(&self, uri: &str, body: String, peer: &str) -> Resp {
        let req = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        self.send(req, Some(peer)).await
    }

    async fn token(&self, pairs: &[(&str, &str)]) -> Resp {
        self.post_form("/token", form(pairs), PUBLIC).await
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
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        assert_eq!(page.headers[h], v);
    }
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
    let again = Auth::new(config(&t.dir), Arc::new(Fake)).await.unwrap();
    let t2 = T { app: app_for(&again), auth: again, dir: t.dir.join("unused") };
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
    // Cross-site posts.
    for (h, v) in [("origin", "https://evil.example"), ("sec-fetch-site", "cross-site"), ("origin", "null")] {
        let req = Request::post("/authorize").header(h, v).body(Body::from(ok(&authreq, &csrf))).unwrap();
        assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::FORBIDDEN, "{h}: {v}");
    }
    let req = Request::post("/authorize")
        .header("origin", "https://obsidian.example")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from(ok(&authreq, &csrf)))
        .unwrap();
    assert_eq!(t.send(req, Some(LAN)).await.status, StatusCode::SEE_OTHER);
    // The sealed request expires after 10 minutes.
    t.advance(601);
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
    t.advance(61);
    assert_invalid_grant(&t.refresh(&r0).await);
    assert_eq!(t.grant_count(), 0);
    assert_invalid_grant(&t.refresh(&r1).await);
    assert_eq!(t.call_mcp(Some(&access)).await.status, StatusCode::UNAUTHORIZED);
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
    let via_proxy = |ip: Option<&str>| {
        let mut b = Request::get("/tokens");
        if let Some(ip) = ip {
            b = b.header("x-real-ip", ip);
        }
        b.body(Body::empty()).unwrap()
    };
    assert_eq!(t.send(via_proxy(Some("10.20.20.5")), Some("127.0.0.1:9")).await.status, StatusCode::OK);
    assert_eq!(t.send(via_proxy(Some("203.0.113.9")), Some("127.0.0.1:9")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.send(via_proxy(Some("10.20.20.1")), Some("127.0.0.1:9")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(t.send(via_proxy(None), Some("127.0.0.1:9")).await.status, StatusCode::FORBIDDEN);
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
