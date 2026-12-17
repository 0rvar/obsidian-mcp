//! The real router on a socket, with the vault's in-memory backend and a fake
//! credential check, driven over HTTP.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use livesync_core::LiveSyncClient;
use obsidian_auth::{CredentialVerifier, VaultCredentials, VerifyError};
use obsidian_mcp::{config, router, Config, Connector, VaultHolder};
use obsidian_vault::memory::MemoryBackend;
use obsidian_vault::{Credentials, Vault, VaultError, VaultOptions};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, HOST, LOCATION, WWW_AUTHENTICATE};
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

const V1: &str = "2025-11-25";
const V2: &str = "2026-07-28";

const TOOLS: [&str; 7] = ["guide", "search", "list", "read", "edit", "create", "append"];

struct FakeVerifier;

#[async_trait]
impl CredentialVerifier for FakeVerifier {
    async fn verify(&self, c: &VaultCredentials) -> Result<(), VerifyError> {
        if c.username == USER && c.password == PASSWORD && c.passphrase.is_none() {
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

fn test_config(lan_allow: &str) -> Config {
    let dir = temp_dir("cfg");
    let key = dir.join("key");
    std::fs::write(&key, config::generate_key()).unwrap();
    let env: HashMap<&str, String> = HashMap::from([
        ("PUBLIC_URL", PUBLIC.to_string()),
        ("COUCHDB_URL", "http://127.0.0.1:9".to_string()),
        ("COUCHDB_DATABASE", "vault".to_string()),
        ("STATE_DIR", dir.join("state").display().to_string()),
        ("SERVER_KEY_FILE", key.display().to_string()),
        ("LAN_ALLOW", lan_allow.to_string()),
        ("LAN_DENY", "".to_string()),
        ("TRUSTED_PROXIES", "".to_string()),
    ]);
    Config::from_lookup(|k| env.get(k).cloned()).unwrap()
}

async fn seeded_backend() -> MemoryBackend {
    let backend = MemoryBackend::plaintext();
    let client = LiveSyncClient::new(backend.clone(), None).await.unwrap();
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
}

async fn serve(lan_allow: &str, backend: MemoryBackend) -> Server {
    let config = test_config(lan_allow);
    let holder = Arc::new(VaultHolder::new(MemoryConnector { backend }));
    let app = router(&config, Arc::new(FakeVerifier), holder).await.unwrap();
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

    /// The whole sign-in: consent page, approval, code exchange. Returns the
    /// access token.
    async fn sign_in(&self) -> String {
        let verifier = format!("verifier-{}", "v".repeat(50));
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let page = self.http.get(self.url(&self.authorize_path(&challenge))).send().await.unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let html = page.text().await.unwrap();
        let approve = self
            .http
            .post(self.url("/authorize"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form(&[
                ("authreq", &extract(&html, "authreq")),
                ("csrf", &extract(&html, "csrf")),
                ("username", USER),
                ("password", PASSWORD),
                ("passphrase", ""),
                ("decision", "approve"),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(approve.status(), StatusCode::SEE_OTHER);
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

#[tokio::test]
async fn unauthenticated_requests_and_metadata() {
    let s = serve("127.0.0.0/8", seeded_backend().await).await;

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

    let r = s.http.get(s.url("/healthz")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.text().await.unwrap(), "ok");

    for path in ["/", "/nope", "/mcp/extra"] {
        let r = s.http.get(s.url(path)).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn consent_is_refused_outside_the_lan() {
    // The test client connects from 127.0.0.1, which this server's LAN list
    // leaves out.
    let s = serve("10.0.0.0/8", seeded_backend().await).await;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(b"whatever-verifier"));
    let r = s.http.get(s.url(&s.authorize_path(&challenge))).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = s.http.get(s.url("/tokens")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_wrong_host_is_refused() {
    let s = serve("127.0.0.0/8", seeded_backend().await).await;
    let token = s.sign_in().await;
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

#[tokio::test]
async fn initialize_and_list_tools_in_both_revisions() {
    let s = serve("127.0.0.0/8", seeded_backend().await).await;
    let token = s.sign_in().await;
    for version in [V1, V2] {
        let info = handshake(&s, &token, version).await;
        let instructions = info["instructions"].as_str().unwrap_or_else(|| panic!("{info}"));
        assert!(instructions.contains("Call `guide` once"), "{instructions}");
        assert!(instructions.contains("Plans live in Work."), "{instructions}");
        assert!(instructions.len() <= 3500);

        let tools = s.rpc(&token, version, "tools/list", json!({})).await;
        let tools = tools["tools"].as_array().unwrap();
        let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        names.sort();
        let mut expected = TOOLS.to_vec();
        expected.sort();
        assert_eq!(names, expected);
        for t in tools {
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
async fn every_tool_works_and_errors_are_tool_errors() {
    let s = serve("127.0.0.0/8", seeded_backend().await).await;
    let token = s.sign_in().await;
    for version in [V1, V2] {
        handshake(&s, &token, version).await;
        let journal = format!("Inbox/{version}.md");

        let g = s.call(&token, version, "guide", json!({})).await;
        assert!(structured(&g)["content"].as_str().unwrap().contains("Plans live in Work."));
        assert!(g["content"][0]["text"].as_str().unwrap().contains("Plans live in Work."));

        let r = s.call(&token, version, "search", json!({ "query": "alpha" })).await;
        let hits = &structured(&r)["results"];
        assert_eq!(hits[0]["path"], "Work/Plan.md");
        assert!(hits[0]["version"].is_string());

        let r = s.call(&token, version, "list", json!({ "folder": "Work" })).await;
        assert_eq!(structured(&r)["entries"][0]["path"], "Work/Plan.md");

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
        assert_eq!(structured(&r)["content"], "# Log\n- entry");

        let r = s.call(&token, version, "read", json!({ "path": "/etc/passwd" })).await;
        tool_error(&r, "invalid_path");
    }
}
