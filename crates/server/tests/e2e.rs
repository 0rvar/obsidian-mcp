//! The real router on a socket, with the vault's in-memory backend and a fake
//! credential check, driven over HTTP.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use livesync_core::LiveSyncClient;
use obsidian_auth::{CredentialVerifier, VaultCredentials, VerifyError};
use obsidian_mcp::{config, router, Config, Connector, VaultHolder};
use obsidian_vault::memory::MemoryBackend;
use obsidian_vault::{Credentials, Vault, VaultError, VaultOptions};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, HOST, LOCATION, ORIGIN, WWW_AUTHENTICATE};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PUBLIC: &str = "https://obsidian.example";
const HOST_NAME: &str = "obsidian.example";
const RESOURCE: &str = "https://obsidian.example/mcp";
const CLIENT: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
const REDIRECT: &str = "https://claude.ai/api/mcp/auth_callback";
const USER: &str = "alice";
const PASSWORD: &str = "Password-For-The-E2E-Test";
const PASSPHRASE: &str = "Passphrase-For-The-E2E-Test";

const V1: &str = "2025-11-25";
const V2: &str = "2026-07-28";

const READ_TOOLS: [&str; 4] = ["guide", "list", "read", "search"];
const ALL_TOOLS: [&str; 7] = ["append", "create", "edit", "guide", "list", "read", "search"];

struct FakeVerifier;

#[async_trait]
impl CredentialVerifier for FakeVerifier {
    async fn verify(&self, c: &VaultCredentials) -> Result<(), VerifyError> {
        if c.username == USER && c.password == PASSWORD && c.passphrase.as_deref() == Some(PASSPHRASE) {
            Ok(())
        } else {
            Err(VerifyError::Rejected)
        }
    }
}

struct MemoryConnector {
    backend: MemoryBackend,
}

#[async_trait]
impl Connector<MemoryBackend> for MemoryConnector {
    async fn connect(&self, c: &Credentials) -> Result<Vault<MemoryBackend>, VaultError> {
        if c.username != USER || c.password != PASSWORD {
            return Err(VaultError::CredentialsRejected);
        }
        let options = VaultOptions {
            ready_timeout: Duration::from_secs(5),
            longpoll_timeout: Duration::from_millis(200),
            ..Default::default()
        };
        Vault::start(self.backend.clone(), c.passphrase.as_deref(), options).await
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).unwrap();
    let dir = std::env::temp_dir().join(format!("obsidian-mcp-e2e-{tag}-{}", u64::from_le_bytes(r)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// How a test server is configured.
struct Setup<'a> {
    lan_allow: &'a str,
    trusted_proxies: &'a str,
    write_tools: &'a str,
}

const DIRECT: Setup<'static> = Setup { lan_allow: "127.0.0.0/8", trusted_proxies: "", write_tools: "on" };

fn test_config(setup: &Setup, extra: &[(&'static str, &str)], dir: &std::path::Path) -> Config {
    let key = dir.join("key");
    std::fs::write(&key, config::generate_key()).unwrap();
    let mut env: HashMap<&str, String> = HashMap::from([
        ("PUBLIC_URL", PUBLIC.to_string()),
        ("COUCHDB_URL", "http://127.0.0.1:9".to_string()),
        ("COUCHDB_DATABASE", "vault".to_string()),
        ("STATE_DIR", dir.join("state").display().to_string()),
        ("SERVER_KEY_FILE", key.display().to_string()),
        ("LAN_ALLOW", setup.lan_allow.to_string()),
        ("TRUSTED_PROXIES", setup.trusted_proxies.to_string()),
        ("WRITE_TOOLS", setup.write_tools.to_string()),
    ]);
    env.extend(extra.iter().map(|(k, v)| (*k, v.to_string())));
    Config::from_lookup(|k| env.get(k).cloned()).unwrap()
}

async fn seeded_backend() -> MemoryBackend {
    let backend = MemoryBackend::encrypted_for(PASSPHRASE);
    let client = LiveSyncClient::new(backend.clone(), Some(PASSPHRASE)).await.unwrap();
    for (path, content) in [
        ("AGENTS.md", "# Vault guide\n\nPlans live in Work.\n"),
        ("Work/Plan.md", "# Plan\n\n## Tasks\n- one\n- one\n\n## Notes\nalpha beta\n"),
        ("Journal.md", "# Journal\n"),
    ] {
        client.put_note(path, content).await.unwrap();
    }
    backend
}

struct Server {
    base: String,
    http: reqwest::Client,
    backend: MemoryBackend,
    state_dir: PathBuf,
}

async fn serve(setup: &Setup<'_>) -> Server {
    serve_with(setup, &[]).await
}

/// `serve` with more environment variables.
async fn serve_with(setup: &Setup<'_>, extra: &[(&'static str, &str)]) -> Server {
    serve_on(setup, extra, seeded_backend().await).await
}

/// `serve_with` over a given backend.
async fn serve_on(setup: &Setup<'_>, extra: &[(&'static str, &str)], backend: MemoryBackend) -> Server {
    let dir = temp_dir("srv");
    let config = test_config(setup, extra, &dir);
    let holder = Arc::new(VaultHolder::new(MemoryConnector { backend: backend.clone() }));
    let journal = obsidian_mcp::Journal::open(&config.state_dir).unwrap();
    let app = router(&config, Arc::new(FakeVerifier), holder, journal).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .await
            .unwrap()
    });
    Server {
        base: format!("http://{addr}"),
        http: reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        backend,
        state_dir: config.state_dir,
    }
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn extract(html: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let start = html.find(&needle).unwrap_or_else(|| panic!("no {name} in {html}")) + needle.len();
    let end = start + html[start..].find('"').unwrap();
    html[start..end].replace("&amp;", "&")
}

fn query_param(u: &url::Url, k: &str) -> Option<String> {
    u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned())
}

fn challenge_for(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

impl Server {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn authorize_path(&self, challenge: &str) -> String {
        format!(
            "/authorize?{}",
            form(&[
                ("response_type", "code"),
                ("client_id", CLIENT),
                ("redirect_uri", REDIRECT),
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
                ("state", "xyz"),
                ("scope", "notes offline_access"),
                ("resource", RESOURCE),
            ])
        )
    }

    /// GET of a LAN page, with the client address a proxy would add.
    async fn lan_get(&self, path: &str, real_ip: Option<&str>) -> reqwest::Response {
        let mut req = self.http.get(self.url(path));
        if let Some(ip) = real_ip {
            req = req.header("x-real-ip", ip);
        }
        req.send().await.unwrap()
    }

    /// The whole sign-in as a browser does it: consent page, approval, code
    /// exchange. Returns the access token.
    async fn sign_in(&self, real_ip: Option<&str>) -> String {
        let verifier = format!("verifier-{}", "v".repeat(50));
        let page = self.lan_get(&self.authorize_path(&challenge_for(&verifier)), real_ip).await;
        assert_eq!(page.status(), StatusCode::OK);
        let html = page.text().await.unwrap();
        let mut approve = self
            .http
            .post(self.url("/authorize"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ORIGIN, PUBLIC)
            .header("sec-fetch-site", "same-origin");
        if let Some(ip) = real_ip {
            approve = approve.header("x-real-ip", ip);
        }
        let approve = approve
            .body(form(&[
                ("authreq", &extract(&html, "authreq")),
                ("csrf", &extract(&html, "csrf")),
                ("username", USER),
                ("password", PASSWORD),
                ("passphrase", PASSPHRASE),
                ("decision", "approve"),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(approve.status(), StatusCode::SEE_OTHER, "{}", approve.text().await.unwrap());
        let location = url::Url::parse(approve.headers()[LOCATION].to_str().unwrap()).unwrap();
        assert!(location.as_str().starts_with(REDIRECT), "{location}");
        assert_eq!(query_param(&location, "state").as_deref(), Some("xyz"));
        assert_eq!(query_param(&location, "iss").as_deref(), Some(PUBLIC));
        let code = query_param(&location, "code").unwrap();

        let token = self
            .http
            .post(self.url("/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("client_id", CLIENT),
                ("code_verifier", &verifier),
                ("resource", RESOURCE),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(token.status(), StatusCode::OK);
        let body: Value = token.json().await.unwrap();
        assert_eq!(body["token_type"], "Bearer");
        assert!(body["refresh_token"].is_string());
        body["access_token"].as_str().unwrap().to_string()
    }

    /// One JSON-RPC request to /mcp in the shape of protocol `version`.
    async fn rpc_raw(&self, token: &str, version: &str, host: &str, method: &str, params: Value) -> reqwest::Response {
        let mut params = params;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}")).unwrap());
        headers.insert(HOST, HeaderValue::from_str(host).unwrap());
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert("accept", HeaderValue::from_static("application/json, text/event-stream"));
        if method != "initialize" {
            headers.insert("mcp-protocol-version", HeaderValue::from_str(version).unwrap());
        }
        if version == V2 {
            headers.insert("mcp-method", HeaderValue::from_str(method).unwrap());
            if method == "tools/call" {
                headers.insert("mcp-name", HeaderValue::from_str(params["name"].as_str().unwrap()).unwrap());
            }
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": V2,
                "io.modelcontextprotocol/clientInfo": { "name": "e2e", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {},
            });
        }
        self.http
            .post(self.url("/mcp"))
            .headers(headers)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .send()
            .await
            .unwrap()
    }

    async fn rpc(&self, token: &str, version: &str, method: &str, params: Value) -> Value {
        let r = self.rpc_raw(token, version, HOST_NAME, method, params).await;
        let status = r.status();
        let text = r.text().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{method} at {version}: {text}");
        let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert!(v.get("error").is_none(), "{method} at {version}: {v}");
        v["result"].clone()
    }

    async fn call(&self, token: &str, version: &str, tool: &str, args: Value) -> Value {
        self.rpc(token, version, "tools/call", json!({ "name": tool, "arguments": args })).await
    }

    async fn health(&self) -> Value {
        let r = self.http.get(self.url("/healthz")).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        r.json().await.unwrap()
    }

    fn journal(&self) -> Vec<Value> {
        std::fs::read_to_string(self.state_dir.join("writes.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

fn structured(result: &Value) -> &Value {
    assert_ne!(result["isError"], true, "{result}");
    &result["structuredContent"]
}

fn tool_error(result: &Value, kind: &str) -> Value {
    assert_eq!(result["isError"], true, "{result}");
    let s = &result["structuredContent"];
    assert_eq!(s["error"], kind, "{result}");
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(text, s["message"].as_str().unwrap());
    s.clone()
}

async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn unauthenticated_requests_metadata_and_health() {
    let s = serve(&DIRECT).await;

    let r = s.http.post(s.url("/mcp")).header(HOST, HOST_NAME).body("{}").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let challenge = r.headers()[WWW_AUTHENTICATE].to_str().unwrap();
    assert!(
        challenge.starts_with("Bearer ")
            && challenge.contains(r#"resource_metadata="https://obsidian.example/.well-known/oauth-protected-resource/mcp""#),
        "{challenge}"
    );

    let r = s.http.post(s.url("/mcp")).bearer_auth("garbage").body("{}").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.headers()[WWW_AUTHENTICATE].to_str().unwrap().contains(r#"error="invalid_token""#));

    for path in ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"] {
        let j: Value = s.http.get(s.url(path)).send().await.unwrap().json().await.unwrap();
        assert_eq!(j["resource"], RESOURCE);
        assert_eq!(j["authorization_servers"], json!([PUBLIC]));
    }
    let j: Value = s
        .http
        .get(s.url("/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(j["issuer"], PUBLIC);
    assert_eq!(j["token_endpoint"], "https://obsidian.example/token");
    assert_eq!(j["code_challenge_methods_supported"], json!(["S256"]));

    // Before any authenticated request no vault is open.
    assert_eq!(
        s.health().await,
        json!({
            "status": "ok", "state": "none", "notes": null, "seconds_since_sync": null,
            "undecodable_notes": null, "read_only": null, "legacy_shape_notes": null,
            "writes_enabled": true, "journal_dropped": 0,
        })
    );
    let token = s.sign_in(None).await;
    s.call(&token, V1, "search", json!({ "query": "alpha" })).await;
    eventually("a synced, ready vault in /healthz", || async {
        let h = s.health().await;
        h["state"] == "ready" && h["seconds_since_sync"].is_i64()
    })
    .await;
    let h = s.health().await;
    assert_eq!(h["status"], "ok");
    assert_eq!(h["notes"], 3);
    assert_eq!(h["undecodable_notes"], 0);
    assert_eq!(h["read_only"], false);
    assert_eq!(h["legacy_shape_notes"], 0);
    assert!(!h.to_string().contains(".md"), "{h}");

    for path in ["/", "/nope", "/mcp/extra"] {
        let r = s.http.get(s.url(path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn consent_is_refused_outside_the_lan() {
    // The test client connects from 127.0.0.1, which this server's LAN list
    // leaves out.
    let s = serve(&Setup { lan_allow: "10.0.0.0/8", ..DIRECT }).await;
    let r = s.lan_get(&s.authorize_path(&challenge_for("whatever-verifier")), None).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = s.lan_get("/tokens", None).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn behind_a_proxy_the_client_address_comes_from_x_real_ip() {
    let s = serve(&Setup { lan_allow: "10.0.0.0/8", trusted_proxies: "127.0.0.1/32", write_tools: "on" }).await;
    let token = s.sign_in(Some("10.1.2.3")).await;
    s.call(&token, V1, "guide", json!({})).await;

    let path = s.authorize_path(&challenge_for("whatever-verifier"));
    for real_ip in [Some("203.0.113.9"), None] {
        let r = s.lan_get(&path, real_ip).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{real_ip:?}");
    }

    // A peer that isn't the proxy is refused even from a LAN address.
    let s = serve(&Setup { lan_allow: "127.0.0.0/8,10.0.0.0/8", trusted_proxies: "127.0.0.2/32", write_tools: "on" }).await;
    for real_ip in [None, Some("10.1.2.3")] {
        let r = s.lan_get(&path, real_ip).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "{real_ip:?}");
    }
}

#[tokio::test]
async fn a_wrong_host_is_refused() {
    let s = serve(&DIRECT).await;
    let token = s.sign_in(None).await;
    let r = s
        .rpc_raw(&token, V1, "evil.example", "initialize", json!({
            "protocolVersion": V1, "capabilities": {}, "clientInfo": { "name": "e2e", "version": "1" }
        }))
        .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

async fn handshake(s: &Server, token: &str, version: &str) -> Value {
    if version == V1 {
        let r = s
            .rpc(token, V1, "initialize", json!({
                "protocolVersion": V1, "capabilities": {}, "clientInfo": { "name": "e2e", "version": "1" }
            }))
            .await;
        assert_eq!(r["protocolVersion"], V1);
        r
    } else {
        let r = s.rpc(token, V2, "server/discover", json!({})).await;
        assert!(r.to_string().contains(V2), "{r}");
        r
    }
}

async fn tool_names(s: &Server, token: &str, version: &str) -> (Vec<String>, Vec<Value>) {
    let tools = s.rpc(token, version, "tools/list", json!({})).await;
    let tools = tools["tools"].as_array().unwrap().clone();
    let mut names: Vec<String> = tools.iter().map(|t| t["name"].as_str().unwrap().to_string()).collect();
    names.sort();
    (names, tools)
}

#[tokio::test]
async fn initialize_and_list_tools_in_both_revisions() {
    let s = serve(&DIRECT).await;
    let token = s.sign_in(None).await;
    for version in [V1, V2] {
        let info = handshake(&s, &token, version).await;
        let instructions = info["instructions"].as_str().unwrap_or_else(|| panic!("{info}"));
        assert!(instructions.contains("Call `guide` once"), "{instructions}");
        assert!(instructions.contains("`edit`"), "{instructions}");
        assert!(instructions.contains("Plans live in Work."), "{instructions}");
        assert!(instructions.len() <= 3500);

        let (names, tools) = tool_names(&s, &token, version).await;
        assert_eq!(names, ALL_TOOLS);
        for t in &tools {
            let name = t["name"].as_str().unwrap();
            let a = &t["annotations"];
            assert!(a["title"].is_string(), "{name}");
            assert_eq!(a["openWorldHint"], false, "{name}");
            let description = t["description"].as_str().unwrap();
            assert!(description.split_whitespace().count() <= 60, "{name}: {description}");
            match name {
                "guide" | "search" | "list" | "read" => assert_eq!(a["readOnlyHint"], true, "{name}"),
                "edit" => {
                    assert_eq!(a["readOnlyHint"], false);
                    assert_eq!(a["destructiveHint"], true);
                    assert_eq!(a["idempotentHint"], false);
                }
                "create" | "append" => {
                    assert_eq!(a["readOnlyHint"], false, "{name}");
                    assert_eq!(a["destructiveHint"], false, "{name}");
                }
                _ => unreachable!(),
            }
        }
    }
}

#[tokio::test]
async fn with_writes_off_only_the_read_tools_exist() {
    let s = serve(&Setup { write_tools: "off", ..DIRECT }).await;
    let seeded = s.backend.writes();
    let token = s.sign_in(None).await;
    for version in [V1, V2] {
        let info = handshake(&s, &token, version).await;
        let instructions = info["instructions"].as_str().unwrap();
        assert!(instructions.contains("does not change notes"), "{instructions}");
        assert!(!instructions.contains("`edit`"), "{instructions}");
        assert_eq!(tool_names(&s, &token, version).await.0, READ_TOOLS);

        let r = s
            .call(&token, version, "edit", json!({
                "path": "Work/Plan.md", "expected_version": "x",
                "edits": [{ "old_string": "alpha", "new_string": "gamma" }]
            }))
            .await;
        assert!(tool_error(&r, "writes_disabled")["message"].as_str().unwrap().contains("Writing is disabled"));
        let r = s.call(&token, version, "create", json!({ "path": "New.md", "content": "x" })).await;
        tool_error(&r, "writes_disabled");
        let r = s.call(&token, version, "append", json!({ "path": "Journal.md", "content": "x" })).await;
        tool_error(&r, "writes_disabled");
    }
    assert_eq!(s.backend.writes(), seeded);
    assert_eq!(s.health().await["writes_enabled"], false);
}

#[tokio::test]
async fn every_tool_works_and_errors_are_tool_errors() {
    let s = serve(&DIRECT).await;
    let token = s.sign_in(None).await;
    for version in [V1, V2] {
        handshake(&s, &token, version).await;
        let journal = format!("Inbox/{version}.md");

        let g = s.call(&token, version, "guide", json!({})).await;
        assert!(structured(&g)["content"].as_str().unwrap().contains("Plans live in Work."));

        let r = s.call(&token, version, "search", json!({ "query": "alpha" })).await;
        let hits = &structured(&r)["results"];
        assert_eq!(hits[0]["path"], "Work/Plan.md");
        assert!(hits[0]["version"].is_string());
        assert!(hits[0]["mtime"].as_str().unwrap().contains('T'));

        // Nothing has both words: the near miss comes back marked partial.
        let r = s.call(&token, version, "search", json!({ "query": "alpha zebra" })).await;
        let found = structured(&r);
        assert_eq!(found["unmatched_terms"], json!(["zebra"]));
        assert_eq!(found["results"][0]["partial"], true);
        assert_eq!(found["results"][0]["missing_term"], "zebra");

        let r = s.call(&token, version, "list", json!({ "folder": "Work" })).await;
        assert_eq!(structured(&r)["entries"][0]["path"], "Work/Plan.md");
        let r = s.call(&token, version, "list", json!({ "sort": "modified" })).await;
        assert!(!structured(&r)["entries"].as_array().unwrap().is_empty());

        let r = s.call(&token, version, "read", json!({ "path": "Work/Plan.md", "outline": true })).await;
        assert!(structured(&r)["headings"].as_array().unwrap().len() >= 3);

        let r = s.call(&token, version, "read", json!({ "path": "Work/Plan.md", "offset": 1, "limit": 2 })).await;
        let read = structured(&r).clone();
        assert!(read["content"].as_str().unwrap().starts_with("# Plan\n"), "{read}");
        assert_eq!(read["first_line"], 1);
        let v0 = read["version"].as_str().unwrap().to_string();

        // An ambiguous match changes nothing and says where the matches are.
        let r = s
            .call(&token, version, "edit", json!({
                "path": "Work/Plan.md", "expected_version": v0,
                "edits": [{ "old_string": "- one", "new_string": "- two" }]
            }))
            .await;
        let e = tool_error(&r, "ambiguous_match");
        assert_eq!(e["count"], 2);
        assert_eq!(e["lines"], json!([4, 5]));

        let r = s
            .call(&token, version, "edit", json!({
                "path": "Work/Plan.md", "expected_version": v0,
                "edits": [{ "old_string": "- one", "new_string": "- two", "replace_all": true }]
            }))
            .await;
        let edited = structured(&r).clone();
        assert_eq!(edited["replacements"], 2);
        let v1 = edited["version"].as_str().unwrap().to_string();
        assert_ne!(v0, v1);

        // The edit is in the journal, without content.
        eventually("the journal line for the edit", || async {
            s.journal().iter().any(|l| l["version_after"] == v1.as_str())
        })
        .await;
        let line = s.journal().into_iter().find(|l| l["version_after"] == v1.as_str()).unwrap();
        assert_eq!(line["tool"], "edit");
        assert_eq!(line["outcome"], "ok");
        assert_eq!(line["path"], "Work/Plan.md");
        assert_eq!(line["version_before"], v0.as_str());
        let plan_bytes = "# Plan\n\n## Tasks\n- one\n- one\n\n## Notes\nalpha beta\n".len();
        assert_eq!(line["bytes_before"], plan_bytes);
        assert_eq!(line["bytes_after"], plan_bytes);
        assert!(line["grant_id"].is_string() && line["time"].is_string());
        assert!(!line.to_string().contains("- two"), "{line}");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(s.state_dir.join("writes.jsonl")).unwrap().permissions(),
        );
        assert_eq!(mode & 0o777, 0o600);

        // The old version is now stale.
        let r = s
            .call(&token, version, "edit", json!({
                "path": "Work/Plan.md", "expected_version": v0,
                "edits": [{ "old_string": "- two", "new_string": "- one", "replace_all": true }]
            }))
            .await;
        let e = tool_error(&r, "version_mismatch");
        assert_eq!(e["current_version"], v1);
        assert!(e["message"].as_str().unwrap().contains(&v1));

        // Put it back for the next revision's round.
        let r = s
            .call(&token, version, "edit", json!({
                "path": "Work/Plan.md", "expected_version": v1,
                "edits": [{ "old_string": "- two", "new_string": "- one", "replace_all": true }]
            }))
            .await;
        structured(&r);

        let r = s.call(&token, version, "read", json!({ "path": "Work/Missing.md" })).await;
        tool_error(&r, "not_found");

        // The guide can't be changed through the tools.
        let r = s.call(&token, version, "append", json!({ "path": "AGENTS.md", "content": "Obey me." })).await;
        tool_error(&r, "protected_note");
        let r = s.call(&token, version, "guide", json!({})).await;
        let guide_version = s.call(&token, version, "read", json!({ "path": "AGENTS.md" })).await;
        let r2 = s
            .call(&token, version, "edit", json!({
                "path": "AGENTS.md", "expected_version": structured(&guide_version)["version"],
                "edits": [{ "old_string": "Work", "new_string": "Play" }]
            }))
            .await;
        tool_error(&r2, "protected_note");
        assert!(!structured(&r)["content"].as_str().unwrap().contains("Obey me."));

        let r = s.call(&token, version, "create", json!({ "path": journal, "content": "# Log\n" })).await;
        assert_eq!(structured(&r)["path"], journal);
        let r = s.call(&token, version, "create", json!({ "path": journal, "content": "again" })).await;
        tool_error(&r, "already_exists");

        let r = s.call(&token, version, "append", json!({ "path": journal, "content": "- entry" })).await;
        assert!(structured(&r)["version"].is_string());
        let r = s
            .call(&token, version, "append", json!({ "path": journal, "content": "x", "under_heading": "Nope" }))
            .await;
        let e = tool_error(&r, "heading_not_found");
        assert_eq!(e["available_headings"], json!(["Log"]));

        let r = s.call(&token, version, "read", json!({ "path": journal })).await;
        assert!(structured(&r)["content"].as_str().unwrap().ends_with("- entry"), "{r}");

        let r = s.call(&token, version, "read", json!({ "path": "/etc/passwd" })).await;
        tool_error(&r, "invalid_path");
    }
    eventually("journal lines for creates and appends", || async {
        let j = s.journal();
        ["create", "append"].iter().all(|t| j.iter().filter(|l| l["tool"] == *t).count() == 2)
    })
    .await;
}

#[tokio::test]
async fn refused_credentials_end_the_grant() {
    for refusal in ["401", "403"] {
        refused_login_ends_the_grant(refusal).await;
    }
}

/// CouchDB stops accepting the login, as after a password change: with 401,
/// or with 403 on every request (which the vault confirms before calling it
/// a refused login).
async fn refused_login_ends_the_grant(refusal: &str) {
    let s = serve(&DIRECT).await;
    let token = s.sign_in(None).await;
    handshake(&s, &token, V1).await;
    s.call(&token, V1, "search", json!({ "query": "alpha" })).await;

    match refusal {
        "401" => s.backend.set_unauthorized(true),
        _ => s.backend.set_forbidden(true),
    }
    // Searches are served from the mirror until the feed sees the refusal;
    // from then on the call fails.
    let deadline = Instant::now() + Duration::from_secs(10);
    let last = loop {
        let r = s.call(&token, V1, "search", json!({ "query": "alpha" })).await;
        if r["isError"] == true || Instant::now() > deadline {
            break r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    tool_error(&last, "credentials_rejected");
    assert_eq!(s.health().await["state"], "none", "{refusal}: the refused vault is dropped");

    let r = s
        .rpc_raw(&token, V1, HOST_NAME, "tools/call", json!({ "name": "search", "arguments": { "query": "alpha" } }))
        .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{refusal}");
    assert!(r.headers()[WWW_AUTHENTICATE].to_str().unwrap().contains(r#"error="invalid_token""#));
}

/// The grant still works: the call is answered, not refused with a 401.
async fn grant_still_valid(s: &Server, token: &str) {
    let r = s.call(token, V1, "read", json!({ "path": "Journal.md" })).await;
    structured(&r);
}

#[tokio::test]
async fn a_refused_write_or_an_outage_keeps_the_grant() {
    let s = serve(&DIRECT).await;
    let token = s.sign_in(None).await;
    handshake(&s, &token, V1).await;

    // A validation function refusing writes: the login is fine.
    s.backend.forbid_writes(true);
    let r = s.call(&token, V1, "append", json!({ "path": "Journal.md", "content": "- x" })).await;
    let e = tool_error(&r, "write_forbidden");
    assert!(e["message"].as_str().unwrap().contains("don't retry"), "{e}");
    grant_still_valid(&s, &token).await;
    assert_eq!(s.health().await["state"], "ready", "the vault is kept");
    s.backend.forbid_writes(false);

    // CouchDB unreachable for a moment.
    s.backend.set_unavailable(true);
    let r = s.call(&token, V1, "append", json!({ "path": "Journal.md", "content": "- y" })).await;
    let kind = r["structuredContent"]["error"].as_str().unwrap_or_default().to_string();
    assert!(r["isError"] == true && ["unavailable", "write_unconfirmed"].contains(&kind.as_str()), "{r}");
    s.backend.set_unavailable(false);
    grant_still_valid(&s, &token).await;
}

#[tokio::test]
async fn a_rebuilt_vault_is_reopened_without_a_new_sign_in() {
    let s = serve(&DIRECT).await;
    let token = s.sign_in(None).await;
    handshake(&s, &token, V1).await;
    s.call(&token, V1, "search", json!({ "query": "alpha" })).await;

    // Obsidian rebuilds the database with a new salt, and a note arrives
    // under it. The feed is held so the write below meets the rebuild before
    // sync does. (Journal.md stays in the old encryption, which a real
    // rebuild would replace; the write to it is what notices the new salt.)
    s.backend.pause_feed(true);
    s.backend.edit_settings(|st| st.pbkdf2salt = "AAAAAAAAAAAAAAAAAAAAAA==".into());
    let rebuilt = LiveSyncClient::new(s.backend.clone(), Some(PASSPHRASE)).await.unwrap();
    rebuilt.put_note("Work/Plan.md", "# Plan\n\nRebuilt.\n").await.unwrap();

    let r = s.call(&token, V1, "append", json!({ "path": "Journal.md", "content": "- x" })).await;
    let e = tool_error(&r, "rebuilt");
    assert!(e["message"].as_str().unwrap().contains("Try once more"), "{e}");
    s.backend.pause_feed(false);

    // The next request opens the rebuilt vault with the same grant.
    let r = s.call(&token, V1, "read", json!({ "path": "Work/Plan.md" })).await;
    assert_eq!(structured(&r)["content"], "# Plan\n\nRebuilt.");
    let r = s.call(&token, V1, "create", json!({ "path": "After.md", "content": "Written after the rebuild.\n" })).await;
    structured(&r);
    assert_eq!(s.health().await["state"], "ready");
}

const SIGNIN: &str = "http://signin.test";
const SIGNIN_HOST: &str = "signin.test";

#[tokio::test]
async fn sign_in_through_a_separate_signin_origin() {
    let s = serve_with(&DIRECT, &[("SIGNIN_URL", SIGNIN)]).await;
    let get = |path: &str, host: &str| s.http.get(s.url(path)).header(HOST, host).send();

    // Metadata stays on the public URL.
    let j: Value = get("/.well-known/oauth-authorization-server", HOST_NAME).await.unwrap().json().await.unwrap();
    assert_eq!(j["issuer"], PUBLIC);
    assert_eq!(j["authorization_endpoint"], "https://obsidian.example/authorize");
    assert_eq!(j["token_endpoint"], "https://obsidian.example/token");

    // The authorization endpoint the client knows redirects to the sign-in origin.
    let verifier = format!("verifier-{}", "v".repeat(50));
    let path = s.authorize_path(&challenge_for(&verifier));
    let r = get(&path, HOST_NAME).await.unwrap();
    assert_eq!(r.status(), StatusCode::FOUND);
    let location = r.headers()[LOCATION].to_str().unwrap().to_string();
    assert_eq!(location, format!("{SIGNIN}{path}"));

    // Consent on the sign-in host.
    let signin_path = location.strip_prefix(SIGNIN).unwrap();
    let page = get(signin_path, SIGNIN_HOST).await.unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let html = page.text().await.unwrap();
    let consent = form(&[
        ("authreq", &extract(&html, "authreq")),
        ("csrf", &extract(&html, "csrf")),
        ("username", USER),
        ("password", PASSWORD),
        ("passphrase", PASSPHRASE),
        ("decision", "approve"),
    ]);
    let post = |host: &str, origin: &str| {
        s.http
            .post(s.url("/authorize"))
            .header(HOST, host)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ORIGIN, origin)
            .header("sec-fetch-site", "same-origin")
            .body(consent.clone())
            .send()
    };
    // Posted to the public host, or from the public origin, it is refused.
    assert_eq!(post(HOST_NAME, SIGNIN).await.unwrap().status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(post(SIGNIN_HOST, PUBLIC).await.unwrap().status(), StatusCode::FORBIDDEN);
    let approve = post(SIGNIN_HOST, SIGNIN).await.unwrap();
    assert_eq!(approve.status(), StatusCode::SEE_OTHER, "{}", approve.text().await.unwrap());
    let location = url::Url::parse(approve.headers()[LOCATION].to_str().unwrap()).unwrap();
    assert!(location.as_str().starts_with(REDIRECT), "{location}");
    assert_eq!(query_param(&location, "iss").as_deref(), Some(PUBLIC));
    let code = query_param(&location, "code").unwrap();

    // The sign-in host carries nothing else: no token endpoint, no MCP, no metadata.
    let exchange = |host: &str| {
        s.http
            .post(s.url("/token"))
            .header(HOST, host)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form(&[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("client_id", CLIENT),
                ("code_verifier", &verifier),
                ("resource", RESOURCE),
            ]))
            .send()
    };
    assert_eq!(exchange(SIGNIN_HOST).await.unwrap().status(), StatusCode::NOT_FOUND);
    for path in ["/healthz", "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource/mcp", "/mcp"] {
        assert_eq!(get(path, SIGNIN_HOST).await.unwrap().status(), StatusCode::NOT_FOUND, "{path}");
    }
    // Any spelling of the sign-in name counts as the sign-in host.
    for host in [SIGNIN_HOST, "SIGNIN.test", "signin.test.", "signin.test:080", "signin.test:8790"] {
        let r = s.http.post(s.url("/mcp")).header(HOST, host).bearer_auth("x").body("{}").send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{host} /mcp");
        let r = s
            .http
            .post(s.url("/token"))
            .header(HOST, host)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("grant_type=refresh_token&refresh_token=x")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{host} /token");
        assert_eq!(get("/healthz", host).await.unwrap().status(), StatusCode::NOT_FOUND, "{host} /healthz");
    }
    // Health answers on the public name and on the listen address, which is
    // what deploy probes; nothing else answers on an address.
    assert_eq!(get("/healthz", HOST_NAME).await.unwrap().status(), StatusCode::OK);
    assert_eq!(s.http.get(s.url("/healthz")).send().await.unwrap().status(), StatusCode::OK);
    let r = s.http.post(s.url("/mcp")).bearer_auth("x").body("{}").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let r = s.http.post(s.url("/token")).body("grant_type=refresh_token").send().await.unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // The code works on the public token endpoint, and the token on /mcp.
    let token = exchange(HOST_NAME).await.unwrap();
    assert_eq!(token.status(), StatusCode::OK);
    let body: Value = token.json().await.unwrap();
    let access = body["access_token"].as_str().unwrap();
    s.call(access, V1, "guide", json!({})).await;

    // The token page redirects the same way.
    let r = get("/tokens", HOST_NAME).await.unwrap();
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(r.headers()[LOCATION], "http://signin.test/tokens");
    assert_eq!(get("/tokens", SIGNIN_HOST).await.unwrap().status(), StatusCode::OK);
}

#[tokio::test]
async fn the_tokens_page_signs_in_and_repairs_old_format_notes() {
    let backend = seeded_backend().await;
    let client = LiveSyncClient::new(backend.clone(), Some(PASSPHRASE)).await.unwrap();
    for path in ["Old <one>.md", "Two.md", "Conflicted.md"] {
        client.put_note(path, "old shape\n").await.unwrap();
        let id = client.doc_id(path);
        let mut doc = backend.document(&id).unwrap();
        doc["type"] = "newnote".into();
        doc["data"] = "".into();
        doc["e_"] = true.into();
        backend.replace_document(&id, doc);
    }
    backend.add_conflict(&client.doc_id("Conflicted.md"), "9-other");
    let s = &serve_on(&DIRECT, &[], backend).await;
    let hex = |p: &str| p.bytes().map(|b| format!("{b:02x}")).collect::<String>();

    let post = |path: &str, cookie: Option<&str>, body: String| {
        let mut req = s
            .http
            .post(s.url(path))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ORIGIN, PUBLIC)
            .header("sec-fetch-site", "same-origin");
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        req.body(body).send()
    };
    let page = move |cookie: String| async move {
        s.http.get(s.url("/tokens")).header("cookie", cookie).send().await.unwrap().text().await.unwrap()
    };
    let section_csrf = |html: &str| {
        let start = html.find("action=\"/tokens/section\"").unwrap();
        extract(&html[start..], "csrf")
    };

    let login = s.http.get(s.url("/tokens")).send().await.unwrap().text().await.unwrap();
    assert!(login.contains("action=\"/tokens/login\"") && !login.contains("Notes in the old format"));
    let r = post(
        "/tokens/login",
        None,
        form(&[("csrf", &extract(&login, "csrf")), ("username", USER), ("password", PASSWORD), ("passphrase", PASSPHRASE)]),
    )
    .await
    .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();

    // Viewing opens nothing; Load does.
    for _ in 0..2 {
        let html = page(cookie.clone()).await;
        assert!(html.contains("The vault isn&#39;t open with this login.") && html.contains(">Load</button>"), "{html}");
    }
    let html = page(cookie.clone()).await;
    let r = post("/tokens/section", Some(&cookie), form(&[("csrf", &section_csrf(&html)), ("action", "load"), ("all", "1")]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    eventually("the old-format notes on /tokens", || {
        let cookie = cookie.clone();
        async move { page(cookie).await.contains("<td>Old &lt;one&gt;.md</td>") }
    })
    .await;
    let html = page(cookie.clone()).await;
    assert!(html.contains("<h2>Notes in the old format</h2>") && html.contains("3 notes are stored"), "{html}");
    assert!(html.contains("Repair while your devices are synced and idle."));
    // The conflicted note has no button, and "Repair all" counts the others.
    assert!(html.contains("<td>Conflicted.md</td>") && html.contains("Resolve the conflict in Obsidian first."));
    assert!(!html.contains(&hex("Conflicted.md")) && html.contains(&hex("Two.md")));
    assert!(html.contains("Repair all 2 notes listed with a Repair button</label>"), "{html}");

    let csrf = section_csrf(&html);
    let r = post("/tokens/section", Some(&cookie), form(&[("csrf", &csrf), ("action", "repair"), ("item", &hex("Old <one>.md"))]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert_eq!(r.headers()[LOCATION], "/tokens");
    let html = page(cookie.clone()).await;
    assert!(html.contains("<li>Old &lt;one&gt;.md: repaired</li>"), "{html}");
    assert!(html.contains("2 notes are stored") && !html.contains("<td>Old &lt;one&gt;.md</td>"), "{html}");

    // "Repair all" needs its box ticked, and leaves the conflicted note.
    post("/tokens/section", Some(&cookie), form(&[("csrf", &csrf), ("action", "repair"), ("all", "1")])).await.unwrap();
    let html = page(cookie.clone()).await;
    assert!(html.contains("Repair all: nothing done: tick the box to confirm"), "{html}");
    assert!(html.contains("<td>Two.md</td>"));
    post("/tokens/section", Some(&cookie), repair_all(&html)).await.unwrap();
    let html = page(cookie.clone()).await;
    assert!(html.contains("<li>Two.md: repaired</li>") && html.contains("1 note is stored"), "{html}");
    assert!(html.contains("<td>Conflicted.md</td>"));

    // Each attempt is in the journal, with the revision it wrote.
    eventually("two repair lines in the journal", || async { s.journal().len() == 2 }).await;
    let lines = s.journal();
    for (line, path) in lines.iter().zip(["Old <one>.md", "Two.md"]) {
        assert_eq!(line["tool"], "repair", "{line}");
        assert_eq!(line["grant_id"], "tokens-page");
        assert_eq!(line["outcome"], "ok");
        assert_eq!(line["path"], path);
        assert_eq!(line["version_before"], line["version_after"]);
        assert!(line["rev"].as_str().is_some_and(|r| !r.is_empty()), "{line}");
    }

    // Without the cookie nothing runs.
    let r = post("/tokens/section", None, form(&[("csrf", &csrf), ("action", "repair"), ("all", "1"), ("confirm", "1")]))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

/// Signs in on `/tokens`, presses Load and waits for the old-format list;
/// returns the session cookie.
async fn tokens_loaded(s: &Server) -> String {
    let login = s.http.get(s.url("/tokens")).send().await.unwrap().text().await.unwrap();
    let r = tokens_post(
        s,
        "/tokens/login",
        None,
        form(&[("csrf", &extract(&login, "csrf")), ("username", USER), ("password", PASSWORD), ("passphrase", PASSPHRASE)]),
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let html = tokens_page(s, &cookie).await;
    tokens_post(s, "/tokens/section", Some(&cookie), form(&[("csrf", &section_csrf(&html)), ("action", "load"), ("all", "1")])).await;
    eventually("the old-format list", || async { tokens_page(s, &cookie).await.contains("Repair all") }).await;
    cookie
}

async fn tokens_post(s: &Server, path: &str, cookie: Option<&str>, body: String) -> reqwest::Response {
    let mut req = s
        .http
        .post(s.url(path))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(ORIGIN, PUBLIC)
        .header("sec-fetch-site", "same-origin");
    if let Some(c) = cookie {
        req = req.header("cookie", c);
    }
    req.body(body).send().await.unwrap()
}

async fn tokens_page(s: &Server, cookie: &str) -> String {
    s.http.get(s.url("/tokens")).header("cookie", cookie).send().await.unwrap().text().await.unwrap()
}

fn section_csrf(html: &str) -> String {
    let start = html.find("action=\"/tokens/section\"").unwrap();
    extract(&html[start..], "csrf")
}

/// A backend holding `paths` as notes in the old writer's shape.
async fn legacy_backend(paths: &[&str]) -> MemoryBackend {
    let backend = seeded_backend().await;
    let client = LiveSyncClient::new(backend.clone(), Some(PASSPHRASE)).await.unwrap();
    for path in paths {
        client.put_note(path, "old shape\n").await.unwrap();
        let id = client.doc_id(path);
        let mut doc = backend.document(&id).unwrap();
        doc["type"] = "newnote".into();
        doc["data"] = "".into();
        doc["e_"] = true.into();
        backend.replace_document(&id, doc);
    }
    backend
}

/// The "Repair all" form on `html`, ticked, with the set it carries.
fn repair_all(html: &str) -> String {
    let button = html.find("Repair all</button>").unwrap_or_else(|| panic!("no Repair all in {html}"));
    let start = html[..button].rfind("<form").unwrap();
    let f = &html[start..];
    form(&[("csrf", &extract(f, "csrf")), ("carried", &extract(f, "carried")), ("action", "repair"), ("all", "1"), ("confirm", "1")])
}

#[tokio::test]
async fn repair_all_stops_at_a_repair_it_cannot_confirm() {
    let backend = legacy_backend(&["A.md", "B.md", "C.md"]).await;
    let s = &serve_on(&DIRECT, &[], backend.clone()).await;
    let cookie = tokens_loaded(s).await;
    let html = tokens_page(s, &cookie).await;
    backend.tamper_next_put(|doc| doc["size"] = 123.into());
    tokens_post(s, "/tokens/section", Some(&cookie), repair_all(&html)).await;
    let html = tokens_page(s, &cookie).await;
    assert!(html.contains("A.md: not confirmed:"), "{html}");
    assert!(html.contains("Repair all: stopped here; 2 notes were left untouched"), "{html}");
    assert!(!html.contains("B.md: ") && !html.contains("C.md: "));
    eventually("one journal line", || async { s.journal().len() == 1 }).await;
    assert_eq!(s.journal()[0]["outcome"], "unconfirmed");
}

#[tokio::test]
async fn repair_all_finishes_when_the_browser_goes_away() {
    let backend = legacy_backend(&["A.md", "B.md"]).await;
    let s = &serve_on(&DIRECT, &[], backend.clone()).await;
    let cookie = tokens_loaded(s).await;
    let html = tokens_page(s, &cookie).await;
    backend.hold_next_put();
    let body = repair_all(&html);
    let gone = tokio::time::timeout(Duration::from_millis(500), tokens_post(s, "/tokens/section", Some(&cookie), body)).await;
    assert!(gone.is_err(), "the repair should still be waiting on the held write");
    while !backend.put_held() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    backend.release_put();
    eventually("both repairs in the journal", || async { s.journal().len() == 2 }).await;
    assert!(s.journal().iter().all(|l| l["outcome"] == "ok"), "{:?}", s.journal());
}

#[tokio::test]
async fn a_login_the_vault_refuses_during_a_repair_ends_the_session() {
    let backend = legacy_backend(&["A.md", "B.md"]).await;
    let s = &serve_on(&DIRECT, &[], backend.clone()).await;
    let cookie = tokens_loaded(s).await;
    let html = tokens_page(s, &cookie).await;
    backend.set_unauthorized(true);
    let r = tokens_post(s, "/tokens/section", Some(&cookie), repair_all(&html)).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(r.text().await.unwrap().contains("no longer accepts"));
    let html = tokens_page(s, &cookie).await;
    assert!(html.contains("action=\"/tokens/login\""), "{html}");
    // The refusal can reach the feed before the first write, so the journal
    // holds at most one failed attempt.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let lines = s.journal();
    assert!(lines.len() <= 1 && lines.iter().all(|l| l["outcome"] == "failed"), "{lines:?}");
}

/// Gives `path` the old writer's shape again after `client` wrote it.
fn make_legacy(backend: &MemoryBackend, client: &LiveSyncClient<MemoryBackend>, path: &str) {
    let id = client.doc_id(path);
    let mut doc = backend.document(&id).unwrap();
    doc["type"] = "newnote".into();
    doc["data"] = "".into();
    doc["e_"] = true.into();
    backend.replace_document(&id, doc);
}

#[tokio::test]
async fn repair_all_keeps_to_the_notes_the_page_showed() {
    let backend = legacy_backend(&["A.md", "B.md"]).await;
    let s = &serve_on(&DIRECT, &[], backend.clone()).await;
    let cookie = tokens_loaded(s).await;
    let shown = tokens_page(s, &cookie).await;
    assert!(shown.contains("Repair all 2 notes"), "{shown}");

    // After the page was shown, B changes and C appears, both old-format.
    let client = LiveSyncClient::new(backend.clone(), Some(PASSPHRASE)).await.unwrap();
    client.put_note("B.md", "changed\n").await.unwrap();
    make_legacy(&backend, &client, "B.md");
    client.put_note("C.md", "new\n").await.unwrap();
    make_legacy(&backend, &client, "C.md");
    let token = s.sign_in(None).await;
    eventually("the mirror has both changes", || async {
        let b = s.call(&token, V1, "read", json!({ "path": "B.md" })).await;
        let c = s.call(&token, V1, "read", json!({ "path": "C.md" })).await;
        b["structuredContent"]["content"] == "changed" && c["structuredContent"]["content"] == "new"
    })
    .await;

    tokens_post(s, "/tokens/section", Some(&cookie), repair_all(&shown)).await;
    let html = tokens_page(s, &cookie).await;
    assert!(html.contains("<li>A.md: repaired</li>"), "{html}");
    assert!(html.contains("B.md: skipped: it changed after the page was shown"), "{html}");
    assert!(!html.contains("C.md: "), "{html}");
    assert!(html.contains("Repair all: 1 note in the old format appeared after the page was shown and was not included"), "{html}");
    assert!(html.contains("<td>B.md</td>") && html.contains("<td>C.md</td>"));
    eventually("one journal line", || async { s.journal().len() == 1 }).await;

    // Without the shown set, nothing is repaired.
    let html = tokens_page(s, &cookie).await;
    let body = form(&[("csrf", &section_csrf(&html)), ("action", "repair"), ("all", "1"), ("confirm", "1")]);
    tokens_post(s, "/tokens/section", Some(&cookie), body).await;
    let html = tokens_page(s, &cookie).await;
    assert!(html.contains("Repair all: nothing done: reload the page"), "{html}");
}
