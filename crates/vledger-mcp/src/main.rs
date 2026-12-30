//! Standalone `vledger-mcp` binary.
//!
//! Starts a Model Context Protocol server backed by a VectorLedger data
//! directory. The process stays alive on every license tier; the MCP HTTP
//! listener starts only while the signed license grants `agentic_ai`.
//!
//! ## Usage
//! ```text
//! vledger-mcp [OPTIONS]
//!
//! Options:
//!   --data-dir  <PATH>      VectorLedger data directory [default: ./vledger-data]
//!   --bind      <ADDR>      Listen address [default: 127.0.0.1:3000]
//!   --log-level <LEVEL>     Tracing filter [default: info]
//! ```
//!
//! The server holds no credentials of its own. Each MCP client logs in as a
//! VectorLedger user with an `Authorization: Basic` header on `initialize`,
//! and every tool call runs as that user.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use tokio_util::sync::CancellationToken;
use tracing::info;

use vledger_license::{Feature, LicenseMonitor, LicenseStore};
use vledger_mcp::{McpConfig, McpServer};

#[derive(clap::Parser, Debug)]
#[command(
    name        = "vledger-mcp",
    version     = env!("CARGO_PKG_VERSION"),
    about       = "Model Context Protocol server for VectorLedger",
    long_about  = None,
)]
struct Cli {
    /// VectorLedger data directory.
    #[arg(long, default_value = "./vledger-data")]
    data_dir: PathBuf,

    /// Address the MCP server will bind to.
    #[arg(long, default_value = "127.0.0.1:3000")]
    bind: String,

    /// Tracing log level filter (e.g. "info", "debug", "vledger_mcp=debug").
    #[arg(long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    use clap::Parser;
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| cli.log_level.parse().unwrap_or_default()),
        )
        .init();

    if !cli.data_dir.is_dir() {
        anyhow::bail!(
            "Data directory {:?} does not exist.\n\
             Initialise first with `vledger init`.",
            cli.data_dir
        );
    }

    let shutdown = shutdown_token();
    let initial_license = LicenseStore::load_or_free(&cli.data_dir);
    let monitor = LicenseMonitor::start(&cli.data_dir, initial_license, shutdown.clone());
    let licenses = monitor.subscribe();

    let task_data_dir = cli.data_dir.clone();
    let task_bind = cli.bind.clone();

    vledger_license::supervise_licensed_service(
        licenses,
        Feature::AgenticAi,
        "mcp",
        true,
        shutdown,
        move |token, license| {
            let data_dir = task_data_dir.clone();
            let bind = task_bind.clone();
            async move {
                let catalog_dir = data_dir.join("catalog");
                let user_store = Arc::new(
                    vledger_server::UserStore::open(&catalog_dir)
                        .context("Failed to open user store")?,
                );
                let ledger = Arc::new(RwLock::new(
                    vledger_ledger::LedgerStore::open(&data_dir)
                        .context("Failed to open ledger")?,
                ));
                let config = McpConfig {
                    bind: bind.clone(),
                    license: license.clone(),
                    data_dir,
                    session_timeout_secs: vledger_mcp::SESSION_IDLE_TIMEOUT_SECS,
                    session_max_age_secs: vledger_mcp::SESSION_MAX_AGE_SECS,
                };

                info!(
                    bind = %bind,
                    tier = %license.tier,
                    "Starting licensed vledger-mcp"
                );

                McpServer::new(config, ledger, user_store).run(token).await
            }
        },
    )
    .await;

    Ok(())
}

/// Create a cancellation token that fires on Ctrl-C or, on Unix, SIGTERM.
fn shutdown_token() -> CancellationToken {
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();

    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            match signal(SignalKind::terminate()) {
                Ok(mut sigterm) => {
                    tokio::select! {
                        _ = ctrl_c => info!("CTRL-C received — shutting down"),
                        _ = sigterm.recv() => {
                            info!("SIGTERM received — shutting down");
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(
                        "Failed to install SIGTERM handler: {e}. \
                         Only CTRL-C will trigger graceful shutdown."
                    );
                    let _ = ctrl_c.await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = ctrl_c.await;
        }
        token.cancel();
    });

    shutdown
}
