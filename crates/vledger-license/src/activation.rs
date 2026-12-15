//! License-aware activation for long-running listeners.
//!
//! A process can stay alive while an entitlement is unavailable and start the
//! corresponding listener as soon as the signed license grants it. The same
//! supervisor stops the listener when the entitlement is revoked.

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{Feature, LicenseStore};

const LISTENER_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
const RESTART_DELAY: Duration = Duration::from_secs(2);

struct RunningListener {
    token: CancellationToken,
    handle: JoinHandle<()>,
}

/// Run a listener only while `feature` is present in the current license.
///
/// `restart_on_entitlement_change` should be true when the listener's
/// configuration depends on the license tier (for example MCP query limits).
/// A metadata-only renewal never restarts the listener.
///
/// Losing the feature gracefully cancels the listener; the enclosing process
/// remains alive so a later upgrade can re-enable it without operator action.
pub async fn supervise_licensed_service<F, Fut, E>(
    mut licenses: watch::Receiver<LicenseStore>,
    feature: Feature,
    name: &'static str,
    restart_on_entitlement_change: bool,
    shutdown: CancellationToken,
    mut start: F,
) where
    F: FnMut(CancellationToken, LicenseStore) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    let mut running: Option<RunningListener> = None;
    let mut running_license: Option<LicenseStore> = None;

    #[allow(unused_assignments)]
    loop {
        let license = licenses.borrow_and_update().clone();
        let entitled = license.has_feature(&feature);
        let entitlements_changed = running_license
            .as_ref()
            .is_some_and(|current| !current.has_same_entitlements(&license));
        let should_restart = running.is_some()
            && (!entitled || (entitlements_changed && restart_on_entitlement_change));

        if should_restart {
            stop_listener(&mut running, name).await;
            running_license = None;
        }

        if entitled && running.is_none() {
            running = Some(start_listener(name, &shutdown, &mut start, license.clone()));
            running_license = Some(license);
        } else if !entitled {
            running_license = None;
            tracing::debug!(
                service = name,
                tier = %license.tier,
                "Waiting for license entitlement"
            );
        } else {
            // A renewal can change metadata without changing entitlements.
            // Keep the comparison baseline current without dropping service.
            running_license = Some(license);
        }

        if shutdown.is_cancelled() {
            stop_listener(&mut running, name).await;
            return;
        }

        tokio::select! {
            changed = licenses.changed() => {
                if changed.is_err() {
                    stop_listener(&mut running, name).await;
                    return;
                }
            }
            _ = wait_for_exit(&mut running), if running.is_some() => {
                running = None;
                running_license = None;
                if wait_or_shutdown(&shutdown, RESTART_DELAY).await {
                    return;
                }
            }
            _ = shutdown.cancelled() => {
                stop_listener(&mut running, name).await;
                return;
            }
        }
    }
}

fn start_listener<F, Fut, E>(
    name: &'static str,
    shutdown: &CancellationToken,
    start: &mut F,
    license: LicenseStore,
) -> RunningListener
where
    F: FnMut(CancellationToken, LicenseStore) -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: std::fmt::Display + Send + 'static,
{
    let token = shutdown.child_token();
    let task_name = name;
    let fut = start(token.clone(), license.clone());
    let handle = tokio::spawn(async move {
        if let Err(e) = fut.await {
            tracing::error!(service = task_name, "Listener stopped with error: {e}");
        }
    });
    tracing::info!(
        service = name,
        tier = %license.tier,
        "Licensed listener enabled"
    );
    RunningListener { token, handle }
}

async fn wait_or_shutdown(shutdown: &CancellationToken, delay: Duration) -> bool {
    if shutdown.is_cancelled() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(delay) => false,
        _ = shutdown.cancelled() => true,
    }
}

async fn stop_listener(running: &mut Option<RunningListener>, name: &'static str) {
    let Some(mut listener) = running.take() else {
        return;
    };

    let was_running = !listener.handle.is_finished();
    listener.token.cancel();
    if was_running
        && tokio::time::timeout(LISTENER_SHUTDOWN_GRACE, &mut listener.handle)
            .await
            .is_err()
    {
        tracing::warn!(
            service = name,
            "Listener did not stop within {}s; aborting it",
            LISTENER_SHUTDOWN_GRACE.as_secs()
        );
        listener.handle.abort();
        let _ = listener.handle.await;
    }
    if was_running {
        tracing::info!(service = name, "Licensed listener disabled");
    }
}

async fn wait_for_exit(running: &mut Option<RunningListener>) {
    if let Some(listener) = running.as_mut() {
        let _ = (&mut listener.handle).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LicenseStore, LicenseTier};

    fn license_with(tier: LicenseTier) -> LicenseStore {
        let mut license = LicenseStore::free();
        license.tier = tier;
        license.is_signed = true;
        license
    }

    #[tokio::test]
    async fn starts_and_stops_with_entitlement() {
        let shutdown = CancellationToken::new();
        let (license_tx, license_rx) = watch::channel(LicenseStore::free());
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let (stopped_tx, mut stopped_rx) = tokio::sync::mpsc::unbounded_channel();

        let task = tokio::spawn(supervise_licensed_service(
            license_rx,
            Feature::PgWire,
            "test-pgwire",
            false,
            shutdown.clone(),
            move |token, _license| {
                let started_tx = started_tx.clone();
                let stopped_tx = stopped_tx.clone();
                async move {
                    let _ = started_tx.send(());
                    token.cancelled().await;
                    let _ = stopped_tx.send(());
                    Ok::<(), std::io::Error>(())
                }
            },
        ));

        license_tx
            .send(license_with(LicenseTier::Enterprise))
            .unwrap();
        started_rx.recv().await.unwrap();
        license_tx.send(LicenseStore::free()).unwrap();
        stopped_rx.recv().await.unwrap();

        shutdown.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn metadata_only_renewal_does_not_restart_listener() {
        let shutdown = CancellationToken::new();
        let initial = license_with(LicenseTier::Growth);
        let (license_tx, license_rx) = watch::channel(initial.clone());
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();

        let task = tokio::spawn(supervise_licensed_service(
            license_rx,
            Feature::PgWire,
            "test-renewal",
            true,
            shutdown.clone(),
            move |token, _license| {
                let started_tx = started_tx.clone();
                async move {
                    let _ = started_tx.send(());
                    token.cancelled().await;
                    Ok::<(), std::io::Error>(())
                }
            },
        ));

        started_rx.recv().await.unwrap();
        let mut renewed = initial;
        renewed.licensee = "renewed".into();
        renewed.expires_at = renewed.expires_at.succ_opt().unwrap();
        license_tx.send(renewed).unwrap();

        assert!(
            tokio::time::timeout(Duration::from_millis(250), started_rx.recv())
                .await
                .is_err(),
            "metadata-only renewal must not restart the listener"
        );

        shutdown.cancel();
        task.await.unwrap();
    }

    #[test]
    fn free_tier_has_no_paid_entitlements() {
        let license = LicenseStore::free();
        assert!(!license.has_feature(&Feature::PgWire));
        assert!(!license.has_feature(&Feature::AgenticAi));
    }
}
