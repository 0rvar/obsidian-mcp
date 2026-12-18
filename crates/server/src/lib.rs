//! The obsidian-mcp server: OAuth from `obsidian-auth` in front of MCP tools
//! over an `obsidian-vault` mirror.

pub mod config;
pub mod holder;
pub mod journal;
pub mod repair_section;
pub mod tools;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

/// How long `/healthz` reuses its count of legacy-shape notes, which takes a
/// pass over the whole mirror.
pub const LEGACY_COUNT_TTL: Duration = Duration::from_secs(60);

/// Every route the server answers: the auth crate's OAuth and LAN pages,
/// `/mcp` behind a bearer token, and `/healthz`. Anything else is 404. With
/// `SIGNIN_URL` set, the sign-in host answers the LAN pages and nothing else
/// (see `Auth::split_hosts`).
/// `journal` is the caller's, so it can be drained at shutdown.
pub async fn router<B: SyncBackend + 'static>(
    config: &Config,
    verifier: Arc<dyn CredentialVerifier>,
    holder: Arc<VaultHolder<B>>,
    journal: Journal,
) -> anyhow::Result<Router> {
    let mut auth_config = config.auth_config();
    auth_config.tokens_section = Some(Arc::new(repair_section::RepairSection::new(holder.clone(), journal.clone())));
    let auth = Auth::new(auth_config, verifier).await?;
    let shared = Arc::new(Shared {
        holder,
        auth: auth.clone(),
        journal,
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

    let health = Arc::new(Health { shared, legacy: Mutex::new(None) });
    let app = auth
        .router()
        .merge(Router::new().route_service("/mcp", mcp).route_layer(auth.require_bearer()))
        .route("/healthz", get(healthz::<B>).with_state(health));
    Ok(auth.split_hosts(app))
}

struct Health<B: SyncBackend + 'static> {
    shared: Arc<Shared<B>>,
    /// When the legacy-shape count was taken, and the count.
    legacy: Mutex<Option<(Instant, usize)>>,
}

impl<B: SyncBackend + 'static> Health<B> {
    fn legacy_count(&self, vault: &obsidian_vault::Vault<B>) -> usize {
        let mut cached = self.legacy.lock().unwrap_or_else(|e| e.into_inner());
        match *cached {
            Some((at, n)) if at.elapsed() < LEGACY_COUNT_TTL => n,
            _ => {
                let n = vault.legacy_shape_paths().len();
                *cached = Some((Instant::now(), n));
                n
            }
        }
    }
}

/// Health without secrets or paths. Always 200 while the process serves,
/// so an outage of CouchDB doesn't get the container restarted.
async fn healthz<B: SyncBackend + 'static>(State(health): State<Arc<Health<B>>>) -> Json<Value> {
    let shared = &health.shared;
    let writes = shared.writes;
    let journal_dropped = shared.journal.dropped();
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
            "journal_dropped": journal_dropped,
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
        || matches!(
            status.state,
            VaultState::Stalled | VaultState::CredentialsRejected | VaultState::Rebuilt
        );
    Json(json!({
        "status": if degraded { "degraded" } else { "ok" },
        "state": status.state,
        "notes": status.notes,
        "seconds_since_sync": seconds_since_sync,
        "undecodable_notes": status.undecodable_notes,
        "read_only": read_only,
        "legacy_shape_notes": health.legacy_count(&vault),
        "writes_enabled": writes,
        "journal_dropped": journal_dropped,
    }))
}
