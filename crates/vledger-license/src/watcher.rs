//! Background license watcher.
//!
//! The active license is held in memory so a long-running server does not need
//! to touch disk for every feature check. A background task reloads and
//! re-verifies `<data_dir>/license.json` frequently enough for an automated
//! billing agent to install a license without restarting the service.
//!
//! `LicenseMonitor` exposes both a shared snapshot and an entitlement-change
//! stream. Metadata-only renewals update the shared snapshot without waking
//! listener supervisors.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{watch, RwLock};
use tokio_util::sync::CancellationToken;

use crate::store::LicenseStore;

/// How often a running process re-reads the license file.
pub const LICENSE_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Shared, live license handle.
pub type SharedLicense = Arc<RwLock<LicenseStore>>;

/// A running license monitor with both a shared snapshot and an
/// entitlement-change stream.
#[derive(Clone)]
pub struct LicenseMonitor {
    shared: SharedLicense,
    entitlements: watch::Sender<LicenseStore>,
}

impl LicenseMonitor {
    /// Start watching `<data_dir>/license.json`.
    pub fn start(data_dir: &Path, initial: LicenseStore, shutdown: CancellationToken) -> Self {
        Self::start_with_interval(data_dir, initial, shutdown, LICENSE_POLL_INTERVAL)
    }

    /// Start with an explicit poll interval. Exposed for deterministic tests.
    pub fn start_with_interval(
        data_dir: &Path,
        initial: LicenseStore,
        shutdown: CancellationToken,
        poll_interval: Duration,
    ) -> Self {
        let (entitlements, _) = watch::channel(initial.clone());
        let monitor = Self {
            shared: Arc::new(RwLock::new(initial)),
            entitlements,
        };

        let task_monitor = monitor.clone();
        let dir = data_dir.to_path_buf();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick; the initial value is already in
            // the watch channel.
            interval.tick().await;

            loop {
                tokio::select! {
                    _ = interval.tick() => task_monitor.refresh(&dir).await,
                    _ = shutdown.cancelled() => {
                        tracing::debug!("License watcher shutting down.");
                        break;
                    }
                }
            }
        });

        monitor
    }

    /// Return the shared, read-mostly license handle.
    pub fn shared(&self) -> SharedLicense {
        Arc::clone(&self.shared)
    }

    /// Subscribe to entitlement changes. The current value is immediately
    /// available via `borrow()`. Renewals with identical entitlements do not
    /// notify this receiver.
    pub fn subscribe(&self) -> watch::Receiver<LicenseStore> {
        self.entitlements.subscribe()
    }

    async fn refresh(&self, data_dir: &Path) {
        // The watcher polls continuously, so an invalid file must not print the
        // same fallback warning every interval. `vledger license` remains the
        // diagnostic command for inspecting a bad file.
        self.apply(LicenseStore::load_or_free_quiet(data_dir)).await;
    }

    async fn apply(&self, new_license: LicenseStore) {
        let mut shared = self.shared.write().await;
        if *shared == new_license {
            return;
        }

        let old_tier = shared.tier.clone();
        let new_tier = new_license.tier.clone();
        let entitlements_changed = !shared.has_same_entitlements(&new_license);
        *shared = new_license.clone();
        drop(shared);

        if entitlements_changed {
            // `send_replace` also updates the retained value when there are
            // no receivers, so a listener created after an upgrade observes
            // the latest entitlement immediately.
            self.entitlements.send_replace(new_license);
        } else {
            // Keep subscribers' snapshot current without marking the watch
            // value as changed; a metadata-only renewal must not restart a
            // listener or interrupt an in-flight query.
            self.entitlements.send_if_modified(|current| {
                *current = new_license;
                false
            });
        }

        if old_tier != new_tier {
            tracing::warn!(
                old = %old_tier,
                new = %new_tier,
                "License tier changed. New entitlements are now in effect."
            );
        } else if entitlements_changed {
            tracing::info!(
                tier = %new_tier,
                "License entitlements changed."
            );
        } else {
            tracing::info!(
                tier = %new_tier,
                "License renewed; entitlements unchanged."
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LicenseTier;

    fn signed(tier: LicenseTier) -> LicenseStore {
        let mut license = LicenseStore::free();
        license.tier = tier;
        license.is_signed = true;
        license
    }

    #[tokio::test]
    async fn detects_license_changes_without_restart() {
        let dir = tempfile::tempdir().unwrap();
        let shutdown = CancellationToken::new();
        let monitor = LicenseMonitor::start_with_interval(
            dir.path(),
            signed(LicenseTier::Starter),
            shutdown.clone(),
            Duration::from_millis(20),
        );
        let mut updates = monitor.subscribe();
        let _ = updates.borrow_and_update();

        // The loader falls back to Free for an invalid file. Losing the paid
        // entitlements must wake listener supervisors without a restart.
        std::fs::write(dir.path().join("license.json"), "not-json").unwrap();
        updates.changed().await.unwrap();
        assert_eq!(updates.borrow().tier, LicenseTier::Free);
        assert_eq!(updates.borrow().licensee, "unlicensed");

        shutdown.cancel();
    }

    #[tokio::test]
    async fn renewal_updates_snapshot_without_notifying() {
        let dir = tempfile::tempdir().unwrap();
        let shutdown = CancellationToken::new();
        let initial = signed(LicenseTier::Growth);
        let monitor = LicenseMonitor::start_with_interval(
            dir.path(),
            initial,
            shutdown.clone(),
            Duration::from_secs(3600),
        );
        let mut updates = monitor.subscribe();
        let _ = updates.borrow_and_update();

        let mut renewed = updates.borrow().clone();
        renewed.licensee = "renewed-customer".into();
        renewed.expires_at = renewed.expires_at.succ_opt().unwrap();
        monitor.apply(renewed.clone()).await;

        assert!(!updates.has_changed().unwrap());
        assert_eq!(monitor.shared.read().await.licensee, "renewed-customer");
        assert_eq!(monitor.shared.read().await.expires_at, renewed.expires_at);
        assert_eq!(updates.borrow().licensee, "renewed-customer");

        shutdown.cancel();
    }

    #[tokio::test]
    async fn entitlement_changes_notify_subscribers() {
        let dir = tempfile::tempdir().unwrap();
        let shutdown = CancellationToken::new();
        let monitor = LicenseMonitor::start_with_interval(
            dir.path(),
            signed(LicenseTier::Starter),
            shutdown.clone(),
            Duration::from_secs(3600),
        );
        let mut updates = monitor.subscribe();
        let _ = updates.borrow_and_update();

        monitor.apply(LicenseStore::free()).await;

        assert!(updates.has_changed().unwrap());
        assert_eq!(updates.borrow_and_update().tier, LicenseTier::Free);

        shutdown.cancel();
    }
}
