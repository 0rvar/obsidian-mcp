//! The obsidian-mcp server: OAuth from `obsidian-auth` in front of MCP tools
//! over an `obsidian-vault` mirror.

pub mod config;
pub mod holder;
pub mod journal;
pub mod tools;

use std::sync::Arc;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use livesync_core::SyncBackend;
use obsidian_auth::{Auth, CredentialVerifier};
use obsidian_vault::VaultState;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{json, Value};

pub use config::Config;
pub use holder::{Connector, CouchDbConnector, CouchDbVerifier, VaultHolder};
pub use journal::Journal;
pub use tools::{ObsidianMcp, Shared};

/// Every route the server answers: the auth crate's OAuth and LAN pages,
/// `/mcp` behind a bearer token, and `/healthz`. Anything else is 404.
pub async fn router<B: SyncBackend + 'static>(
    config: &Config,
    verifier: Arc<dyn CredentialVerifier>,
    holder: Arc<VaultHolder<B>>,
) -> anyhow::Result<Router> {
    let auth = Auth::new(config.auth_config(), verifier).await?;
    let shared = Arc::new(Shared {
        holder,
        auth: auth.clone(),
        journal: Journal::open(&config.state_dir),
        writes: config.write_tools,
    });

    let mcp_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_allowed_hosts([config.public_host()])
        .with_allowed_origins(["https://claude.ai:443", "https://claude.com:443"]);
    let for_mcp = shared.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(ObsidianMcp::new(for_mcp.clone())),
        Arc::new(NeverSessionManager::default()),
        mcp_config,
    );

    Ok(auth
        .router()
        .merge(Router::new().route_service("/mcp", mcp).route_layer(auth.require_bearer()))
        .route("/healthz", get(healthz::<B>).with_state(shared)))
}

/// Health without secrets or paths. Always 200 while the process serves,
/// so an outage of CouchDB doesn't get the container restarted.
async fn healthz<B: SyncBackend + 'static>(State(shared): State<Arc<Shared<B>>>) -> Json<Value> {
    let writes = shared.writes;
    let Some(vault) = shared.holder.current() else {
        return Json(json!({
            "status": "ok",
            "state": "none",
            "notes": null,
            "seconds_since_sync": null,
            "undecodable_notes": null,
            "read_only": null,
            "legacy_shape_notes": null,
            "writes_enabled": writes,
        }));
    };
    let status = vault.status();
    let seconds_since_sync = status
        .last_sync
        .as_deref()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds().max(0));
    let read_only = status.read_only.is_some();
    let degraded = read_only
        || matches!(status.state, VaultState::Stalled | VaultState::CredentialsRejected);
    Json(json!({
        "status": if degraded { "degraded" } else { "ok" },
        "state": status.state,
        "notes": status.notes,
        "seconds_since_sync": seconds_since_sync,
        "undecodable_notes": status.undecodable_notes,
        "read_only": read_only,
        "legacy_shape_notes": vault.legacy_shape_paths().len(),
        "writes_enabled": writes,
    }))
}
