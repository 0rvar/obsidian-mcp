use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use obsidian_mcp::{config, router, Config, CouchDbConnector, CouchDbVerifier, Journal, VaultHolder};
use tokio::signal::unix::{signal, SignalKind};
use tracing_subscriber::EnvFilter;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const USAGE: &str = "usage: obsidian-mcp [gen-key]

Without arguments, runs the server, configured from the environment (see AGENTS.md).
gen-key prints a new random server key (32 bytes, base64) for SERVER_KEY_FILE.";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => {}
        ["gen-key"] => {
            println!("{}", config::generate_key());
            return Ok(());
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprint!("{e}");
            std::process::exit(2);
        }
    };

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if config.log_json {
        tracing_subscriber::fmt().json().with_env_filter(filter).init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    let verifier = Arc::new(CouchDbVerifier::new(config.vault_config()));
    let holder = Arc::new(VaultHolder::new(CouchDbConnector(config.vault_config())));
    let journal = Journal::open(&config.state_dir).context("opening the write journal")?;
    let app = router(&config, verifier, holder, journal.clone()).await.context("starting")?;

    let listener = tokio::net::TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("binding {}", config.listen_addr))?;
    tracing::info!(listen_addr = %config.listen_addr, public_url = %config.public_url, write_tools = config.write_tools, "listening");

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")?;

    journal.shutdown();
    tracing::info!("stopped");
    Ok(())
}

async fn shutdown_signal() {
    let mut sigterm = signal(SignalKind::terminate()).expect("installing SIGTERM handler");
    tokio::select! {
        _ = sigterm.recv() => tracing::info!("SIGTERM received, shutting down"),
        _ = tokio::signal::ctrl_c() => tracing::info!("SIGINT received, shutting down"),
    }
}
