//! Monthly Agent Query counter.
//!
//! Persists the current month's Agent Query count to
//! `<data_dir>/mcp_queries.json`, signed with a key bound to the licensee.
//! The count resets at the start of each calendar month (UTC).
//!
//! ## What counts as one Agent Query
//!
//! - One MCP `initialize` request. Each `initialize` opens a new session;
//!   every `tools/call` inside that session is part of the same query.
//! - One successful `vledger sql --ask` translation.
//!
//! ## Tamper handling
//!
//! The file carries a BLAKE3 keyed MAC over the licensee, month, and count.
//! On a metered tier (Growth), a missing file, a file that fails
//! verification, or a file written for another licensee means the limit is
//! reached until `vledger license install` writes a fresh counter. Unlimited
//! tiers start a fresh counter instead, since they have nothing to meter.
//!
//! The signing key is derived from a constant in this binary plus the
//! licensee, so it stops casual edits; someone who extracts the constant
//! from the binary can still forge a file.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use vledger_license::LicenseStore;

// ── Limit constants ───────────────────────────────────────────────────────────

/// Monthly Agent Query limit for the Growth tier.
pub const LIMIT_GROWTH: u64 = 100;

/// Sentinel value meaning "no limit" (Enterprise and Enterprise Plus tiers).
pub const LIMIT_UNLIMITED: u64 = 0;

/// Monthly Agent Query limit for a license tier.
///
/// Free does not include AgenticAI by default. A signed Free license that
/// grants `agentic_ai` explicitly gets the smallest paid allowance (Growth)
/// rather than [`LIMIT_UNLIMITED`].
pub fn monthly_limit_for_tier(tier: &vledger_license::LicenseTier) -> u64 {
    match tier {
        vledger_license::LicenseTier::Free | vledger_license::LicenseTier::Growth => LIMIT_GROWTH,
        vledger_license::LicenseTier::Enterprise | vledger_license::LicenseTier::EnterprisePlus => {
            LIMIT_UNLIMITED
        }
    }
}

const COUNTER_FILE: &str = "mcp_queries.json";
const KEY_CONTEXT: &str = "VectorLedger agent query counter v2";
const MAC_DOMAIN: &str = "vledger-agent-queries-v2";
const KEY_SECRET: [u8; 32] = [
    0x0b, 0xfb, 0xe8, 0xf1, 0xfc, 0xa5, 0x91, 0x84, 0x77, 0x4f, 0x07, 0x08, 0x3c, 0x77, 0x5e, 0x70,
    0x51, 0x11, 0x38, 0x05, 0x98, 0x23, 0xd6, 0x25, 0x8f, 0x6a, 0xb0, 0x37, 0x80, 0x31, 0x5f, 0xb3,
];

// ── Signing key ───────────────────────────────────────────────────────────────

/// Key that signs and verifies one licensee's counter file.
///
/// Bound to the licensee and email rather than the license signature, so a
/// renewal for the same customer keeps the current month's count.
#[derive(Clone)]
pub struct CounterKey {
    licensee: String,
    key: [u8; 32],
}

impl CounterKey {
    /// Derive the counter key for `license`.
    pub fn for_license(license: &LicenseStore) -> Self {
        let mut material = KEY_SECRET.to_vec();
        material.extend_from_slice(license.licensee.as_bytes());
        material.push(0);
        material.extend_from_slice(license.email.as_bytes());
        Self {
            licensee: license.licensee.clone(),
            key: blake3::derive_key(KEY_CONTEXT, &material),
        }
    }

    fn mac(&self, month: &str, count: u64) -> String {
        let message = format!("{MAC_DOMAIN}\n{}\n{month}\n{count}", self.licensee);
        blake3::keyed_hash(&self.key, message.as_bytes())
            .to_hex()
            .to_string()
    }
}

// ── On-disk state ─────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Deserialize)]
struct CounterFile {
    licensee: String,
    /// Calendar month this counter covers, formatted as `"YYYY-MM"`.
    month: String,
    /// Number of Agent Queries consumed this month.
    count: u64,
    /// Hex BLAKE3 keyed MAC over licensee, month, and count.
    mac: String,
}

/// Why the counter file could not be trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CounterProblem {
    /// No counter file exists.
    Missing,
    /// The file exists but is unreadable, malformed, signed for another
    /// licensee, or its MAC does not verify.
    FailedVerification(String),
}

impl std::fmt::Display for CounterProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CounterProblem::Missing => write!(f, "the Agent Query counter file is missing"),
            CounterProblem::FailedVerification(reason) => {
                write!(
                    f,
                    "the Agent Query counter file failed verification ({reason})"
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CounterState {
    month: String,
    count: u64,
}

fn counter_path(data_dir: &Path) -> PathBuf {
    data_dir.join(COUNTER_FILE)
}

fn read_verified(path: &Path, key: &CounterKey) -> Result<CounterState, CounterProblem> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(CounterProblem::Missing),
        Err(e) => {
            return Err(CounterProblem::FailedVerification(format!(
                "read error: {e}"
            )))
        }
    };
    let file: CounterFile = serde_json::from_str(&text)
        .map_err(|e| CounterProblem::FailedVerification(format!("malformed: {e}")))?;
    if file.licensee != key.licensee {
        return Err(CounterProblem::FailedVerification(format!(
            "written for licensee '{}'",
            file.licensee
        )));
    }
    if file.mac != key.mac(&file.month, file.count) {
        return Err(CounterProblem::FailedVerification(
            "signature mismatch".into(),
        ));
    }
    Ok(CounterState {
        month: file.month,
        count: file.count,
    })
}

fn write_signed(path: &Path, key: &CounterKey, state: &CounterState) -> std::io::Result<()> {
    let file = CounterFile {
        licensee: key.licensee.clone(),
        month: state.month.clone(),
        count: state.count,
        mac: key.mac(&state.month, state.count),
    };
    let text = serde_json::to_string_pretty(&file).map_err(std::io::Error::other)?;
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// Roll a verified state into `current_month`. A state dated after the
/// current month (clock moved back) keeps its count rather than resetting.
fn roll_month(state: CounterState, current_month: &str) -> CounterState {
    if state.month.as_str() < current_month {
        CounterState {
            month: current_month.to_string(),
            count: 0,
        }
    } else {
        state
    }
}

// ── Install-time reset ────────────────────────────────────────────────────────

/// Result of [`prepare_for_install`].
#[derive(Debug, PartialEq, Eq)]
pub enum InstallOutcome {
    /// A valid counter for this licensee was kept with its current count.
    Kept { count: u64 },
    /// A fresh counter starting at zero was written.
    Created { previous: CounterProblem },
}

/// Ensure a signed counter exists for `license` when it is installed.
///
/// A valid counter for the same licensee keeps its count, so renewals and
/// re-installs within a month do not reset usage. Otherwise a fresh counter
/// starting at zero is written.
///
/// # Errors
/// Returns an I/O error if the counter file cannot be written.
pub fn prepare_for_install(
    data_dir: &Path,
    license: &LicenseStore,
) -> std::io::Result<InstallOutcome> {
    let path = counter_path(data_dir);
    let key = CounterKey::for_license(license);
    let current_month = current_month_str();
    match read_verified(&path, &key) {
        Ok(state) => {
            let state = roll_month(state, &current_month);
            write_signed(&path, &key, &state)?;
            Ok(InstallOutcome::Kept { count: state.count })
        }
        Err(previous) => {
            let state = CounterState {
                month: current_month,
                count: 0,
            };
            write_signed(&path, &key, &state)?;
            warn!(%previous, "Agent Query counter created at license install");
            Ok(InstallOutcome::Created { previous })
        }
    }
}

// ── AgentQueryCounter ─────────────────────────────────────────────────────────

/// Persistent, signed monthly Agent Query counter.
///
/// Every [`consume`](Self::consume) re-reads and re-verifies the file, so the
/// MCP server and `vledger sql --ask` share one count.
pub struct AgentQueryCounter {
    path: PathBuf,
    key: CounterKey,
    /// Monthly limit. 0 = unlimited.
    limit: u64,
    state: Result<CounterState, CounterProblem>,
}

impl AgentQueryCounter {
    /// Open the counter at `data_dir/mcp_queries.json` for `license`.
    ///
    /// `limit` — monthly cap. Pass [`LIMIT_UNLIMITED`] (0) for no cap.
    pub fn open(data_dir: &Path, license: &LicenseStore, limit: u64) -> Self {
        let mut counter = Self {
            path: counter_path(data_dir),
            key: CounterKey::for_license(license),
            limit,
            state: Err(CounterProblem::Missing),
        };
        counter.reload();
        match &counter.state {
            Ok(state) => {
                info!(
                    count = state.count,
                    month = %state.month,
                    limit,
                    "Agent Query counter loaded"
                )
            }
            Err(problem) => warn!(%problem, "Agent Query counter unavailable; queries are blocked"),
        }
        counter
    }

    fn reload(&mut self) {
        let current_month = current_month_str();
        self.state = match read_verified(&self.path, &self.key) {
            Ok(state) => Ok(roll_month(state, &current_month)),
            Err(_) if self.limit == LIMIT_UNLIMITED => Ok(CounterState {
                month: current_month,
                count: 0,
            }),
            Err(problem) => Err(problem),
        };
    }

    /// Agent Queries used this month, or `None` when the counter file is
    /// missing or failed verification.
    pub fn count(&self) -> Option<u64> {
        self.state.as_ref().ok().map(|s| s.count)
    }

    /// Monthly limit (0 = unlimited).
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Remaining Agent Queries this month. `None` for unlimited; `Some(0)`
    /// when the counter cannot be verified.
    pub fn remaining(&self) -> Option<u64> {
        if self.limit == LIMIT_UNLIMITED {
            return None;
        }
        Some(self.count().map_or(0, |c| self.limit.saturating_sub(c)))
    }

    /// Re-read the counter and fail if no query can be consumed right now.
    ///
    /// # Errors
    /// Returns [`QueryLimitError`] when the limit is reached or the counter
    /// file cannot be verified.
    pub fn check(&mut self) -> Result<(), QueryLimitError> {
        self.reload();
        let state = self
            .state
            .as_ref()
            .map_err(|p| QueryLimitError::Unverified { problem: p.clone() })?;
        if self.limit != LIMIT_UNLIMITED && state.count >= self.limit {
            warn!(
                count = state.count,
                limit = self.limit,
                "Agent Query monthly limit reached"
            );
            return Err(QueryLimitError::LimitReached {
                limit: self.limit,
                used: state.count,
                month: state.month.clone(),
            });
        }
        Ok(())
    }

    /// Consume one Agent Query and persist the signed count.
    ///
    /// # Errors
    /// Returns [`QueryLimitError`] when the limit is reached, the counter
    /// cannot be verified, or the new count cannot be written. A query is
    /// never allowed without its count being saved.
    pub fn consume(&mut self) -> Result<(), QueryLimitError> {
        self.check()?;
        let state = self
            .state
            .as_ref()
            .map_err(|p| QueryLimitError::Unverified { problem: p.clone() })?;
        let next = CounterState {
            month: state.month.clone(),
            count: state.count + 1,
        };
        write_signed(&self.path, &self.key, &next).map_err(|e| QueryLimitError::Persist {
            path: self.path.display().to_string(),
            reason: e.to_string(),
        })?;
        info!(count = next.count, limit = self.limit, month = %next.month, "Agent Query consumed");
        self.state = Ok(next);
        Ok(())
    }
}

// ── Error type ────────────────────────────────────────────────────────────────

/// Why an Agent Query was refused.
#[derive(Debug)]
pub enum QueryLimitError {
    /// The monthly limit has been reached.
    LimitReached {
        limit: u64,
        used: u64,
        month: String,
    },
    /// The counter file is missing or failed verification.
    Unverified { problem: CounterProblem },
    /// The updated count could not be saved.
    Persist { path: String, reason: String },
}

impl std::fmt::Display for QueryLimitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryLimitError::LimitReached { limit, used, month } => write!(
                f,
                "Monthly Agent Query limit reached: {used}/{limit} queries used in {month}.\n\n\
                 Upgrade your VectorLedger license to continue:\n\
                   Growth:          100 Agent Queries/month  — $2,499/mo\n\
                   Enterprise:      Unlimited Agent Queries  — $9,999/mo\n\
                   Enterprise Plus: Unlimited Agent Queries  — $14,999/mo\n\n\
                 Contact: pavon@vectorguardlabs.com"
            ),
            QueryLimitError::Unverified { problem } => write!(
                f,
                "Agent Queries are blocked because {problem}.\n\
                 Run `vledger license install <license.json>` to create a new counter, \
                 or contact pavon@vectorguardlabs.com."
            ),
            QueryLimitError::Persist { path, reason } => write!(
                f,
                "Cannot save the Agent Query count to {path}: {reason}. \
                 Check that the data directory is writable."
            ),
        }
    }
}

impl std::error::Error for QueryLimitError {}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn current_month_str() -> String {
    chrono::Utc::now().format("%Y-%m").to_string()
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn license(name: &str) -> LicenseStore {
        let mut license = LicenseStore::free();
        license.licensee = name.into();
        license.email = format!("ops@{name}.example");
        license.is_signed = true;
        license
    }

    fn installed(dir: &Path, name: &str, limit: u64) -> AgentQueryCounter {
        prepare_for_install(dir, &license(name)).unwrap();
        AgentQueryCounter::open(dir, &license(name), limit)
    }

    fn write_raw(dir: &Path, text: &str) {
        std::fs::write(dir.join(COUNTER_FILE), text).unwrap();
    }

    fn read_raw(dir: &Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(dir.join(COUNTER_FILE)).unwrap()).unwrap()
    }

    #[test]
    fn tiers_map_to_published_query_limits() {
        use vledger_license::LicenseTier;
        assert_eq!(monthly_limit_for_tier(&LicenseTier::Growth), 100);
        assert_eq!(monthly_limit_for_tier(&LicenseTier::Free), LIMIT_GROWTH);
        assert_eq!(
            monthly_limit_for_tier(&LicenseTier::Enterprise),
            LIMIT_UNLIMITED
        );
        assert_eq!(
            monthly_limit_for_tier(&LicenseTier::EnterprisePlus),
            LIMIT_UNLIMITED
        );
    }

    #[test]
    fn an_installed_counter_starts_at_zero() {
        let dir = tempfile::TempDir::new().unwrap();
        let counter = installed(dir.path(), "acme", LIMIT_GROWTH);
        assert_eq!(counter.count(), Some(0));
        assert_eq!(counter.remaining(), Some(LIMIT_GROWTH));
    }

    #[test]
    fn consume_increments_and_persists_the_count() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut counter = installed(dir.path(), "acme", LIMIT_GROWTH);
        counter.consume().unwrap();
        counter.consume().unwrap();
        assert_eq!(counter.count(), Some(2));

        let reloaded = AgentQueryCounter::open(dir.path(), &license("acme"), LIMIT_GROWTH);
        assert_eq!(reloaded.count(), Some(2), "count must survive a restart");
    }

    #[test]
    fn two_counters_on_one_file_share_the_count() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut server = installed(dir.path(), "acme", 3);
        let mut cli = AgentQueryCounter::open(dir.path(), &license("acme"), 3);
        server.consume().unwrap();
        cli.consume().unwrap();
        server.consume().unwrap();
        assert!(matches!(
            cli.consume(),
            Err(QueryLimitError::LimitReached { used: 3, .. })
        ));
    }

    #[test]
    fn the_limit_is_enforced_and_reports_usage() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut counter = installed(dir.path(), "acme", 2);
        counter.consume().unwrap();
        counter.consume().unwrap();
        assert_eq!(counter.remaining(), Some(0));

        let err = counter.consume().unwrap_err();
        assert!(err.to_string().contains("2/2"), "{err}");
        assert_eq!(
            counter.count(),
            Some(2),
            "a rejected consume must not increment"
        );
    }

    #[test]
    fn a_missing_file_blocks_metered_tiers() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut counter = AgentQueryCounter::open(dir.path(), &license("acme"), LIMIT_GROWTH);
        assert_eq!(counter.count(), None);
        assert_eq!(counter.remaining(), Some(0));
        let err = counter.consume().unwrap_err();
        assert!(
            matches!(
                &err,
                QueryLimitError::Unverified {
                    problem: CounterProblem::Missing
                }
            ),
            "{err:?}"
        );
        assert!(err.to_string().contains("vledger license install"), "{err}");
    }

    #[test]
    fn deleting_the_file_after_use_blocks_queries() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut counter = installed(dir.path(), "acme", LIMIT_GROWTH);
        counter.consume().unwrap();
        std::fs::remove_file(dir.path().join(COUNTER_FILE)).unwrap();
        assert!(matches!(
            counter.consume(),
            Err(QueryLimitError::Unverified { .. })
        ));
    }

    #[test]
    fn an_edited_count_fails_verification() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut counter = installed(dir.path(), "acme", LIMIT_GROWTH);
        counter.consume().unwrap();
        let mut file = read_raw(dir.path());
        file["count"] = serde_json::json!(0);
        write_raw(dir.path(), &file.to_string());

        let err = counter.consume().unwrap_err();
        assert!(err.to_string().contains("signature mismatch"), "{err}");
    }

    #[test]
    fn a_counter_from_another_licensee_fails_verification() {
        let dir = tempfile::TempDir::new().unwrap();
        prepare_for_install(dir.path(), &license("other")).unwrap();
        let mut counter = AgentQueryCounter::open(dir.path(), &license("acme"), LIMIT_GROWTH);
        let err = counter.consume().unwrap_err();
        assert!(err.to_string().contains("licensee 'other'"), "{err}");
    }

    #[test]
    fn corrupt_and_legacy_files_fail_verification() {
        let dir = tempfile::TempDir::new().unwrap();
        for text in ["{not json", r#"{"month":"2026-12","count":0}"#] {
            write_raw(dir.path(), text);
            let mut counter = AgentQueryCounter::open(dir.path(), &license("acme"), LIMIT_GROWTH);
            assert!(
                matches!(counter.consume(), Err(QueryLimitError::Unverified { .. })),
                "{text}"
            );
        }
    }

    #[test]
    fn unlimited_tiers_ignore_a_missing_or_tampered_file() {
        let dir = tempfile::TempDir::new().unwrap();
        write_raw(dir.path(), "{not json");
        let mut counter = AgentQueryCounter::open(dir.path(), &license("acme"), LIMIT_UNLIMITED);
        for _ in 0..5 {
            counter.consume().unwrap();
        }
        assert_eq!(counter.count(), Some(5));
        assert_eq!(counter.remaining(), None);
    }

    #[test]
    fn install_keeps_a_valid_count_and_resets_an_invalid_one() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut counter = installed(dir.path(), "acme", LIMIT_GROWTH);
        counter.consume().unwrap();
        assert_eq!(
            prepare_for_install(dir.path(), &license("acme")).unwrap(),
            InstallOutcome::Kept { count: 1 }
        );

        write_raw(dir.path(), "{not json");
        let outcome = prepare_for_install(dir.path(), &license("acme")).unwrap();
        assert!(
            matches!(outcome, InstallOutcome::Created { .. }),
            "{outcome:?}"
        );
        assert_eq!(
            AgentQueryCounter::open(dir.path(), &license("acme"), LIMIT_GROWTH).count(),
            Some(0)
        );
    }

    #[test]
    fn renewal_for_the_same_customer_keeps_the_count() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut counter = installed(dir.path(), "acme", LIMIT_GROWTH);
        counter.consume().unwrap();
        let mut renewed = license("acme");
        renewed.expires_at = renewed.expires_at.pred_opt().unwrap();
        assert_eq!(
            AgentQueryCounter::open(dir.path(), &renewed, LIMIT_GROWTH).count(),
            Some(1)
        );
    }

    #[test]
    fn a_past_month_resets_and_a_future_month_does_not() {
        let past = CounterState {
            month: "1999-01".into(),
            count: 99,
        };
        assert_eq!(roll_month(past, "2026-12").count, 0);
        let future = CounterState {
            month: "2999-01".into(),
            count: 7,
        };
        assert_eq!(roll_month(future, "2026-12").count, 7);
    }

    #[test]
    fn a_signed_stale_month_resets_on_open() {
        let dir = tempfile::TempDir::new().unwrap();
        let key = CounterKey::for_license(&license("acme"));
        let stale = CounterState {
            month: "1999-01".into(),
            count: 99,
        };
        write_signed(&dir.path().join(COUNTER_FILE), &key, &stale).unwrap();
        let counter = AgentQueryCounter::open(dir.path(), &license("acme"), LIMIT_GROWTH);
        assert_eq!(counter.count(), Some(0));
    }
}
