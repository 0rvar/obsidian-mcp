//! The obsidian-mcp server: OAuth from `obsidian-auth` in front of MCP tools
//! over an `obsidian-vault` mirror.

pub mod config;
pub mod holder;
pub mod tools;

use std::sync::Arc;

use axum::routing::get;
use axum::Router;
use livesync_core::SyncBackend;
use obsidian_auth::{Auth, CredentialVerifier};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};

pub use config::Config;
pub use holder::{Connector, CouchDbConnector, CouchDbVerifier, VaultHolder};
pub use tools::ObsidianMcp;

/// Every route the server answers: the auth crate's OAuth and LAN pages,
/// `/mcp` behind a bearer token, and `/healthz`. Anything else is 404.
pub async fn router<B: SyncBackend + 'static>(
    config: &Config,
    verifier: Arc<dyn CredentialVerifier>,
    holder: Arc<VaultHolder<B>>,
) -> anyhow::Result<Router> {
    let auth = Auth::new(config.auth_config(), verifier).await?;

    let mcp_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_allowed_hosts([config.public_host()])
        .with_allowed_origins(["https://claude.ai:443"]);
    let mcp = StreamableHttpService::new(
        move || Ok(ObsidianMcp::new(holder.clone())),
        Arc::new(NeverSessionManager::default()),
        mcp_config,
    );

    Ok(auth
        .router()
        .merge(Router::new().route_service("/mcp", mcp).route_layer(auth.require_bearer()))
        .route("/healthz", get(healthz)))
}

async fn healthz() -> &'static str {
    "ok"
}
