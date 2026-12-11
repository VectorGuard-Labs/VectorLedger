//! Small process-lifecycle helpers shared by vledger subcommands.

use tokio_util::sync::CancellationToken;

/// Create a cancellation token that fires on Ctrl-C or, on Unix, SIGTERM.
///
/// `systemd` sends SIGTERM when stopping a unit, so handling it here is what
/// makes `systemctl stop` and `systemctl restart` graceful.
pub fn shutdown_token(component: &'static str) -> CancellationToken {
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
                        _ = ctrl_c => tracing::info!(component, "CTRL-C received — shutting down"),
                        _ = sigterm.recv() => {
                            tracing::info!(component, "SIGTERM received — shutting down");
                        }
                    }
                }
                Err(e) => {
                    tracing::error!(
                        "Failed to install SIGTERM handler for {component}: {e}. \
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

/// Map a license tier to MCP's monthly query limit.
pub fn mcp_limit_for_tier(tier: &vledger_license::LicenseTier) -> u64 {
    match tier {
        vledger_license::LicenseTier::Starter => vledger_mcp::LIMIT_STARTER,
        vledger_license::LicenseTier::Growth => vledger_mcp::LIMIT_GROWTH,
        vledger_license::LicenseTier::Enterprise => vledger_mcp::LIMIT_UNLIMITED,
        vledger_license::LicenseTier::Free => vledger_mcp::LIMIT_STARTER,
    }
}
