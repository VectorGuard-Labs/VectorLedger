//! Evidence operations: Merkle inclusion proofs, account reconciliation,
//! period summaries, policy scans, compliance checks, and audit-log reads.
//!
//! The server runs these itself so it stays the single authority over ledger
//! state, cryptographic verification, audit history, and compliance. The TLS
//! listener serves them to network clients (including the MCP server in
//! network mode), and the MCP server in direct mode calls the same functions,
//! so both modes return identical results under identical access rules.
//!
//! Access rules:
//! - `inclusion_proof`, `reconcile_account`, `period_summary`, and
//!   `policy_scan` follow the caller's tenant scope.
//! - `compliance_check` and `audit_log` cover every tenant, so only
//!   unrestricted admins and auditors may run them. Operators are excluded
//!   because their actions are what the audit trail records.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use vledger_audit::AuditEvent;
use vledger_compliance::{ComplianceEngine, ComplianceReport, ComplianceStandard, ReportDateRange};
use vledger_crypto::merkle::{merkle_proof, merkle_root};
use vledger_ledger::{JournalEntry, LedgerStore};
use vledger_license::{Feature, LicenseStore};
use vledger_sql::scope::AccessScope;

use crate::approvals::Actor;
use crate::auth::Role;

/// Default number of audit events returned by [`audit_log`].
pub const AUDIT_DEFAULT_LIMIT: usize = 100;

/// Maximum number of audit events returned by [`audit_log`].
pub const AUDIT_MAX_LIMIT: usize = 1000;

/// Event type names accepted by [`AuditQuery::event_type`].
pub const AUDIT_EVENT_TYPES: [&str; 15] = [
    "query_executed",
    "entry_posted",
    "account_created",
    "account_closed",
    "key_rotated",
    "replication_event",
    "auth_event",
    "approval_requested",
    "approval_granted",
    "approval_rejected",
    "approved_entry_posted",
    "backup_created",
    "ledger_exported",
    "key_rotation_started",
    "server_started",
];

// ── Inclusion proofs ──────────────────────────────────────────────────────────

/// One step of a Merkle path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathStep {
    /// Hex sibling hash.
    pub sibling: String,
    pub sibling_is_left: bool,
}

/// A Merkle inclusion proof for one entry within a sequence range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub sequence: u64,
    pub from_seq: u64,
    pub to_seq: u64,
    pub leaf_count: usize,
    /// Hex content hash of the entry (the proof's leaf input).
    pub content_hash: String,
    pub leaf_index: usize,
    pub leaf_hash: String,
    pub path: Vec<PathStep>,
    /// Hex root; equals `MERKLE_ROOT(from_seq, to_seq)`.
    pub merkle_root: String,
    /// Whether the path resolved to the root when the server built it.
    pub verified: bool,
}

/// Build a Merkle inclusion proof for entry `sequence` within
/// `[from_seq, to_seq]`. The leaves are each entry's content hash, the same
/// leaves `MERKLE_ROOT(from_seq, to_seq)` uses.
///
/// # Errors
/// Fails when the sequence lies outside the range, the entry does not exist
/// or is outside `scope`, or no proof can be built.
pub fn inclusion_proof(
    ledger: &LedgerStore,
    scope: &AccessScope,
    sequence: u64,
    from_seq: u64,
    to_seq: u64,
) -> Result<InclusionProof> {
    if !(from_seq <= sequence && sequence <= to_seq) {
        anyhow::bail!(
            "sequence {sequence} must lie within [from_seq, to_seq] = [{from_seq}, {to_seq}]"
        );
    }
    let entries = ledger.entries_in_range(from_seq, to_seq);
    let index = entries
        .iter()
        .position(|e| e.sequence == sequence && scope.allows_domain(&e.domain))
        .with_context(|| format!("Entry #{sequence} not found in range [{from_seq}, {to_seq}]."))?;
    let leaves: Vec<Vec<u8>> = entries.iter().map(|e| e.content_hash.to_vec()).collect();
    let proof = merkle_proof(&leaves, index)
        .with_context(|| format!("Could not build a proof for entry #{sequence}."))?;
    Ok(InclusionProof {
        sequence,
        from_seq,
        to_seq,
        leaf_count: leaves.len(),
        content_hash: hex::encode(entries[index].content_hash),
        leaf_index: proof.leaf_index,
        leaf_hash: hex::encode(proof.leaf_hash),
        path: proof
            .path
            .iter()
            .map(|step| PathStep {
                sibling: hex::encode(step.sibling),
                sibling_is_left: step.sibling_is_left,
            })
            .collect(),
        merkle_root: hex::encode(proof.root),
        verified: proof.verify().is_ok(),
    })
}

// ── Account reconciliation ────────────────────────────────────────────────────

/// One account's reconciliation, recomputed by the ledger from every journal
/// entry with the same rules as `vledger reconcile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountReconciliationReport {
    pub account_id: String,
    pub code: String,
    pub name: String,
    pub account_type: String,
    pub currency: String,
    pub total_debits: i128,
    pub total_credits: i128,
    pub recomputed_balance: i128,
    pub cached_balance: i128,
    pub entries_scanned: u64,
    pub lines_counted: u64,
    /// The account's most recent lines (any status), oldest first.
    pub recent_lines: Vec<AccountLineReport>,
}

/// One journal line on an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountLineReport {
    pub sequence: u64,
    pub effective_at: DateTime<Utc>,
    pub description: String,
    /// `Debit` or `Credit`.
    pub dr_cr: String,
    pub amount: i128,
    pub status: String,
}

/// Most recent lines [`reconcile_account`] will return.
pub const RECENT_LINES_MAX: usize = 100;

impl AccountReconciliationReport {
    /// `recomputed_balance - cached_balance`; zero when the account reconciles.
    pub fn discrepancy(&self) -> i128 {
        self.recomputed_balance - self.cached_balance
    }
}

/// Reconcile the account whose code or UUID is `account`, returning up to
/// `recent` of its latest lines (at most [`RECENT_LINES_MAX`]).
///
/// # Errors
/// Fails when no account in `scope` has that code or id, or when the ledger
/// cannot scan its entries.
pub fn reconcile_account(
    ledger: &LedgerStore,
    scope: &AccessScope,
    account: &str,
    recent: usize,
) -> Result<AccountReconciliationReport> {
    let found = ledger
        .all_accounts()
        .find(|a| {
            (a.code == account || a.id.to_string() == account) && scope.allows_domain(&a.domain)
        })
        .with_context(|| format!("Account '{account}' not found."))?;
    let rec = ledger
        .reconcile_account(&found.id, recent.min(RECENT_LINES_MAX))
        .with_context(|| format!("Could not reconcile account '{account}'."))?;
    Ok(AccountReconciliationReport {
        account_id: found.id.to_string(),
        code: found.code.clone(),
        name: found.name.clone(),
        account_type: format!("{:?}", found.account_type),
        currency: found.currency_code.clone(),
        total_debits: rec.total_debits,
        total_credits: rec.total_credits,
        recomputed_balance: rec.recomputed_balance,
        cached_balance: rec.cached_balance,
        entries_scanned: rec.entries_scanned,
        lines_counted: rec.lines_counted,
        recent_lines: rec
            .recent_lines
            .into_iter()
            .map(|line| AccountLineReport {
                sequence: line.sequence,
                effective_at: line.effective_at,
                description: line.description,
                dr_cr: format!("{:?}", line.dr_cr),
                amount: line.amount,
                status: format!("{:?}", line.status),
            })
            .collect(),
    })
}

// ── Period summary ────────────────────────────────────────────────────────────

/// Entries shown as a sample in a [`PeriodSummary`].
const PERIOD_SAMPLE_SIZE: usize = 5;

/// Which entries a [`period_summary`] covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodQuery {
    /// Inclusive lower bound on `effective_at`.
    pub from: DateTime<Utc>,
    /// Inclusive upper bound on `effective_at`.
    pub to: DateTime<Utc>,
    pub domain: String,
    /// Also verify the whole ledger's hash chain (slower).
    #[serde(default)]
    pub verify_full_chain: bool,
}

/// One entry in a period sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySample {
    pub sequence: u64,
    pub id: String,
    pub status: String,
    pub description: String,
    pub effective_at: DateTime<Utc>,
    pub content_hash: String,
}

/// The outcome of a hash-chain check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainCheck {
    pub verified: bool,
    /// Entries checked when verified; the failure otherwise.
    pub detail: String,
}

/// Counts, volumes, and integrity evidence for one domain over a period,
/// computed from a single scan of every journal entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodSummary {
    pub query: PeriodQuery,
    /// Journal entries scanned (all domains and dates).
    pub entries_scanned: u64,
    /// Entries in the period, by recorded status.
    pub status_counts: BTreeMap<String, u64>,
    /// Sum of debit lines in the period, per currency, in minor units.
    pub debit_volume: BTreeMap<String, i128>,
    pub first_sequence: Option<u64>,
    pub last_sequence: Option<u64>,
    /// Chain check over `first_sequence..=last_sequence`.
    pub range_chain: Option<ChainCheck>,
    /// Merkle root over every entry in `first_sequence..=last_sequence`
    /// (other domains in that range included), as `MERKLE_ROOT` computes it.
    pub merkle_root: Option<String>,
    /// Entries in that sequence range, which the Merkle root commits to.
    pub merkle_leaves: usize,
    pub sample: Vec<EntrySample>,
    /// Whole-ledger chain check, when requested.
    pub full_chain: Option<ChainCheck>,
}

impl PeriodSummary {
    /// Entries in the period across all statuses.
    pub fn entry_count(&self) -> u64 {
        self.status_counts.values().sum()
    }
}

fn chain_check(result: Result<usize, vledger_ledger::LedgerError>) -> ChainCheck {
    match result {
        Ok(count) => ChainCheck {
            verified: true,
            detail: format!("{count} entries verified"),
        },
        Err(e) => ChainCheck {
            verified: false,
            detail: e.to_string(),
        },
    }
}

/// Summarise one domain's entries with `effective_at` in `[from, to]`.
///
/// # Errors
/// Fails when the period is inverted, the domain is outside `scope`, or the
/// ledger cannot scan its entries.
pub fn period_summary(
    ledger: &LedgerStore,
    scope: &AccessScope,
    query: &PeriodQuery,
) -> Result<PeriodSummary> {
    if query.from > query.to {
        anyhow::bail!("'from' ({}) is after 'to' ({}).", query.from, query.to);
    }
    if !scope.allows_domain(&query.domain) {
        anyhow::bail!(
            "Domain '{}' is outside this session's access.",
            query.domain
        );
    }
    let mut summary = PeriodSummary {
        query: query.clone(),
        entries_scanned: 0,
        status_counts: BTreeMap::new(),
        debit_volume: BTreeMap::new(),
        first_sequence: None,
        last_sequence: None,
        range_chain: None,
        merkle_root: None,
        merkle_leaves: 0,
        sample: Vec::new(),
        full_chain: None,
    };
    ledger
        .stream_entries(|entry| {
            summary.entries_scanned += 1;
            if entry.domain == query.domain
                && entry.effective_at >= query.from
                && entry.effective_at <= query.to
            {
                add_to_summary(&mut summary, &entry);
            }
            Ok(())
        })
        .context("Could not scan the ledger's entries.")?;
    if let (Some(first), Some(last)) = (summary.first_sequence, summary.last_sequence) {
        summary.range_chain = Some(chain_check(
            ledger
                .verify_chain_range(Some(first), Some(last))
                .map(|(count, _)| count),
        ));
        let leaves: Vec<Vec<u8>> = ledger
            .entries_in_range(first, last)
            .iter()
            .map(|e| e.content_hash.to_vec())
            .collect();
        summary.merkle_leaves = leaves.len();
        summary.merkle_root = Some(hex::encode(merkle_root(&leaves)));
    }
    if query.verify_full_chain {
        summary.full_chain = Some(chain_check(
            ledger
                .verify_chain_integrity()
                .map(|()| ledger.entry_count()),
        ));
    }
    Ok(summary)
}

fn add_to_summary(summary: &mut PeriodSummary, entry: &JournalEntry) {
    *summary
        .status_counts
        .entry(format!("{:?}", entry.status))
        .or_insert(0) += 1;
    for line in &entry.lines {
        if line.dr_cr == vledger_ledger::entry::DrCr::Debit {
            *summary
                .debit_volume
                .entry(line.currency_code.clone())
                .or_insert(0) += line.amount.as_i128();
        }
    }
    summary.first_sequence = Some(
        summary
            .first_sequence
            .map_or(entry.sequence, |s| s.min(entry.sequence)),
    );
    summary.last_sequence = Some(
        summary
            .last_sequence
            .map_or(entry.sequence, |s| s.max(entry.sequence)),
    );
    if summary.sample.len() < PERIOD_SAMPLE_SIZE {
        summary.sample.push(EntrySample {
            sequence: entry.sequence,
            id: entry.id.to_string(),
            status: format!("{:?}", entry.status),
            description: entry.description.clone(),
            effective_at: entry.effective_at,
            content_hash: hex::encode(entry.content_hash),
        });
    }
}

// ── Policy scan ───────────────────────────────────────────────────────────────

/// Entries listed per policy in a [`PolicyScan`]; the totals count them all.
pub const POLICY_LIST_LIMIT: usize = 50;

/// Which policies [`policy_scan`] checks, and their thresholds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyQuery {
    /// Flag entries with a line above this many minor units.
    pub large_amount_threshold: i64,
    /// Flag Pending entries posted more than this many days ago.
    pub pending_days: u64,
    pub check_large: bool,
    pub check_pending: bool,
    pub check_missing_ref: bool,
    pub check_failed: bool,
}

/// One entry that breaks a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHit {
    pub sequence: u64,
    pub id: String,
    pub status: String,
    pub description: String,
    pub domain: String,
    pub posted_at: DateTime<Utc>,
    /// The entry's largest line, in minor units, with its currency.
    pub largest_line: i128,
    pub currency: String,
}

/// Entries breaking one policy: the first [`POLICY_LIST_LIMIT`] and a total.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFindings {
    pub total: u64,
    pub entries: Vec<PolicyHit>,
}

impl PolicyFindings {
    fn add(&mut self, hit: PolicyHit) {
        self.total += 1;
        if self.entries.len() < POLICY_LIST_LIMIT {
            self.entries.push(hit);
        }
    }
}

/// The result of checking every entry in scope against the policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyScan {
    pub query: PolicyQuery,
    /// Entries in scope that were checked.
    pub entries_checked: u64,
    /// `None` when that policy was not checked.
    pub large: Option<PolicyFindings>,
    pub pending: Option<PolicyFindings>,
    pub missing_ref: Option<PolicyFindings>,
    pub failed: Option<PolicyFindings>,
}

/// Check every entry in `scope` against the enabled policies.
///
/// # Errors
/// Fails for a negative threshold or when the ledger cannot scan its entries.
pub fn policy_scan(
    ledger: &LedgerStore,
    scope: &AccessScope,
    query: &PolicyQuery,
    now: DateTime<Utc>,
) -> Result<PolicyScan> {
    if query.large_amount_threshold < 0 {
        anyhow::bail!("'large_amount_threshold_minor_units' must not be negative.");
    }
    let enabled = |on: bool| on.then(PolicyFindings::default);
    let mut scan = PolicyScan {
        query: query.clone(),
        entries_checked: 0,
        large: enabled(query.check_large),
        pending: enabled(query.check_pending),
        missing_ref: enabled(query.check_missing_ref),
        failed: enabled(query.check_failed),
    };
    let pending_cutoff = now - chrono::Duration::days(i64::try_from(query.pending_days)?);
    ledger
        .stream_entries(|entry| {
            if scope.allows_domain(&entry.domain) {
                scan.entries_checked += 1;
                check_policies(&mut scan, &entry, pending_cutoff);
            }
            Ok(())
        })
        .context("Could not scan the ledger's entries.")?;
    Ok(scan)
}

fn check_policies(scan: &mut PolicyScan, entry: &JournalEntry, pending_cutoff: DateTime<Utc>) {
    use vledger_ledger::EntryStatus;
    let largest = entry.lines.iter().max_by_key(|l| l.amount.as_i128());
    let hit = || PolicyHit {
        sequence: entry.sequence,
        id: entry.id.to_string(),
        status: format!("{:?}", entry.status),
        description: entry.description.clone(),
        domain: entry.domain.clone(),
        posted_at: entry.posted_at,
        largest_line: largest.map_or(0, |l| l.amount.as_i128()),
        currency: largest.map_or_else(String::new, |l| l.currency_code.clone()),
    };
    let threshold = i128::from(scan.query.large_amount_threshold);
    if let Some(found) = scan.large.as_mut() {
        if largest.is_some_and(|l| l.amount.as_i128() > threshold) {
            found.add(hit());
        }
    }
    if let Some(found) = scan.pending.as_mut() {
        if entry.status == EntryStatus::Pending && entry.posted_at < pending_cutoff {
            found.add(hit());
        }
    }
    if let Some(found) = scan.missing_ref.as_mut() {
        let has_ref = entry.external_ref.as_deref().is_some_and(|r| !r.is_empty());
        if entry.status == EntryStatus::Posted && !has_ref {
            found.add(hit());
        }
    }
    if let Some(found) = scan.failed.as_mut() {
        if entry.status == EntryStatus::Failed {
            found.add(hit());
        }
    }
}

// ── Shared access rule ────────────────────────────────────────────────────────

pub(crate) fn require_evidence_access(actor: &Actor, operation: &str) -> Result<()> {
    if !matches!(actor.role, Role::Admin | Role::Auditor) {
        anyhow::bail!(
            "Permission denied: {operation} requires the admin or auditor role (current role: {}).",
            actor.role
        );
    }
    if let Some(domain) = actor.scope.domain_name() {
        anyhow::bail!(
            "Permission denied: {operation} covers every domain, but this session is restricted \
             to domain '{domain}'. Use an unrestricted admin or auditor account."
        );
    }
    Ok(())
}

// ── Compliance check ──────────────────────────────────────────────────────────

/// Evaluate SOC 2 or PCI-DSS controls over `[from, to]` (default: the last
/// 90 days) using the evidence in `data_dir`.
///
/// # Errors
/// Fails for callers who are not unrestricted admins or auditors, when the
/// license lacks `compliance_report`, for an unknown standard or an inverted
/// range, and when evaluation fails.
pub fn compliance_check(
    data_dir: &Path,
    actor: &Actor,
    standard: &str,
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
) -> Result<ComplianceReport> {
    require_evidence_access(actor, "run_compliance_check")?;
    LicenseStore::load_or_free(data_dir)
        .require_feature(Feature::ComplianceReport)
        .map_err(|e| anyhow::anyhow!("run_compliance_check is not licensed: {e}"))?;
    let standard = match standard.to_lowercase().as_str() {
        "soc2" | "soc-2" => ComplianceStandard::Soc2,
        "pci" | "pci-dss" | "pcidss" => ComplianceStandard::PciDss,
        other => anyhow::bail!("Unknown standard '{other}' — use soc2 or pci-dss."),
    };
    let default_range = ReportDateRange::last_90_days();
    let from = from.unwrap_or(default_range.from);
    let to = to.unwrap_or(default_range.to);
    if from > to {
        anyhow::bail!("'from' must not be later than 'to'.");
    }
    ComplianceEngine::new(data_dir.to_path_buf())
        .generate_report(standard, ReportDateRange::new(from, to))
        .map_err(|e| anyhow::anyhow!("Compliance evaluation failed: {e}"))
}

// ── Audit log ─────────────────────────────────────────────────────────────────

/// Filters for [`audit_log`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditQuery {
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    /// One of [`AUDIT_EVENT_TYPES`].
    pub event_type: Option<String>,
    /// Events to return, most recent last (default 100, maximum 1000).
    pub limit: Option<u64>,
}

impl AuditQuery {
    fn matches(&self, event: &AuditEvent) -> bool {
        let too_early = self.from.is_some_and(|from| event.ts < from);
        let too_late = self.to.is_some_and(|to| event.ts > to);
        let other_type = self
            .event_type
            .as_deref()
            .is_some_and(|kind| event.event.name() != kind);
        !(too_early || too_late || other_type)
    }
}

/// The result of one pass over the audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditScan {
    pub total_events: u64,
    pub matched: u64,
    /// The most recent matching events, oldest first.
    pub recent: Vec<AuditEvent>,
    /// First hash or link failure found, if the chain is broken.
    pub chain_error: Option<String>,
    /// Notes for the reader, such as a license lookback limit.
    pub notes: Vec<String>,
}

/// Read the most recent audit events matching `query`, verifying every
/// event's hashes and links on the way.
///
/// # Errors
/// Fails for callers who are not unrestricted admins or auditors, for an
/// unknown event type or zero limit, and when the log cannot be read.
pub fn audit_log(data_dir: &Path, actor: &Actor, query: &AuditQuery) -> Result<AuditScan> {
    require_evidence_access(actor, "query_audit_log")?;
    if let Some(kind) = &query.event_type {
        if !AUDIT_EVENT_TYPES.contains(&kind.as_str()) {
            anyhow::bail!(
                "Unknown event_type '{kind}'. Use one of: {}",
                AUDIT_EVENT_TYPES.join(", ")
            );
        }
    }
    let limit = match query.limit {
        None => AUDIT_DEFAULT_LIMIT,
        Some(0) => anyhow::bail!("'limit' must be at least 1."),
        Some(n) => usize::try_from(n)
            .unwrap_or(AUDIT_MAX_LIMIT)
            .min(AUDIT_MAX_LIMIT),
    };

    let mut query = query.clone();
    let mut notes = Vec::new();
    let license = LicenseStore::load_or_free(data_dir);
    if let Some(days) = license.audit_lookback_days() {
        let earliest = Utc::now() - chrono::Duration::days(days);
        let within_window = match query.from {
            Some(requested) => requested >= earliest,
            None => false,
        };
        if !within_window {
            query.from = Some(earliest);
            notes.push(format!(
                "Your {} license limits audit log access to the last {days} days; \
                 results start at {}.",
                license.tier,
                earliest.format("%Y-%m-%dT%H:%M:%SZ")
            ));
        }
    }

    let log_path = data_dir.join("audit").join("audit.log");
    if !log_path.exists() {
        anyhow::bail!(
            "Audit log not found at {}. It is created when `vledger start` first runs.",
            log_path.display()
        );
    }
    let mut scan = scan_audit_log(&log_path, &query, limit)?;
    scan.notes = notes;
    Ok(scan)
}

/// Stream the whole log once: verify every event's hashes and links, and keep
/// the most recent `limit` events that match the filters.
fn scan_audit_log(log_path: &Path, query: &AuditQuery, limit: usize) -> Result<AuditScan> {
    let file =
        File::open(log_path).with_context(|| format!("open audit log {}", log_path.display()))?;
    let mut recent = VecDeque::with_capacity(limit);
    let mut scan = AuditScan {
        total_events: 0,
        matched: 0,
        recent: Vec::new(),
        chain_error: None,
        notes: Vec::new(),
    };
    let mut prev_hash = AuditEvent::ZERO_HASH.to_string();
    for (line_no, line) in BufReader::new(file).lines().enumerate() {
        let line = line.with_context(|| format!("read audit log line {}", line_no + 1))?;
        if line.trim().is_empty() {
            continue;
        }
        let event: AuditEvent = serde_json::from_str(&line)
            .with_context(|| format!("parse audit log line {}", line_no + 1))?;
        scan.total_events += 1;
        if scan.chain_error.is_none() {
            if !event.verify() {
                scan.chain_error = Some(format!("event #{} hash mismatch", event.sequence));
            } else if event.prev_hash != prev_hash {
                scan.chain_error = Some(format!(
                    "event #{} is not linked to its predecessor",
                    event.sequence
                ));
            }
        }
        prev_hash.clone_from(&event.chain_hash);
        if query.matches(&event) {
            scan.matched += 1;
            if recent.len() == limit {
                recent.pop_front();
            }
            recent.push_back(event);
        }
    }
    scan.recent = recent.into();
    Ok(scan)
}

#[cfg(test)]
mod scan_tests {
    use chrono::{Duration, TimeZone};
    use tempfile::TempDir;
    use vledger_ledger::{Account, AccountType, Amount, EntryStatus, JournalEntryBuilder};

    use super::*;

    /// CASH/REV in `main` (USD) and FX in `fx` (EUR), with: three main
    /// entries on 2026-09-10 (one Pending, one with an external_ref, one of
    /// 9,000,000) and one fx entry on 2026-09-10.
    fn ledger() -> (TempDir, LedgerStore) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        std::fs::create_dir_all(dir.path().join("pages")).unwrap();
        let mut store = LedgerStore::open(dir.path()).unwrap();
        let mut create = |code: &str, kind, currency: &str, domain: &str| {
            store
                .create_account(Account::new(code, code, kind, currency, domain))
                .unwrap()
        };
        let cash = create("CASH", AccountType::Asset, "USD", "main");
        let rev = create("REV", AccountType::Income, "USD", "main");
        let fx_cash = create("FXC", AccountType::Asset, "EUR", "fx");
        let fx_rev = create("FXR", AccountType::Income, "EUR", "fx");
        let day = Utc.with_ymd_and_hms(2026, 9, 10, 12, 0, 0).unwrap();
        let post = |store: &mut LedgerStore,
                    (dr, cr, currency, domain): (_, _, &str, &str),
                    amount: i64,
                    status: EntryStatus,
                    reference: Option<&str>| {
            let mut builder = JournalEntryBuilder::new("test", domain)
                .debit(dr, Amount::new(amount).unwrap(), currency)
                .credit(cr, Amount::new(amount).unwrap(), currency)
                .effective_at(day);
            if let Some(r) = reference {
                builder = builder.external_ref(r);
            }
            let mut entry = builder.build();
            entry.status = status;
            store.post_entry(entry).unwrap();
        };
        let main = (cash, rev, "USD", "main");
        post(&mut store, main, 100, EntryStatus::Pending, None);
        post(&mut store, main, 200, EntryStatus::Posted, Some("pay-1"));
        post(&mut store, main, 9_000_000, EntryStatus::Posted, None);
        post(
            &mut store,
            (fx_cash, fx_rev, "EUR", "fx"),
            700,
            EntryStatus::Posted,
            None,
        );
        (dir, store)
    }

    fn september(domain: &str) -> PeriodQuery {
        PeriodQuery {
            from: Utc.with_ymd_and_hms(2026, 9, 1, 0, 0, 0).unwrap(),
            to: Utc.with_ymd_and_hms(2026, 9, 30, 23, 59, 59).unwrap(),
            domain: domain.into(),
            verify_full_chain: true,
        }
    }

    #[test]
    fn period_summary_counts_one_domain_and_period() {
        let (_dir, store) = ledger();
        let summary =
            period_summary(&store, &AccessScope::unrestricted(), &september("main")).unwrap();
        assert_eq!(summary.entries_scanned, 4);
        assert_eq!(summary.entry_count(), 3);
        assert_eq!(summary.status_counts.get("Posted"), Some(&2));
        assert_eq!(summary.status_counts.get("Pending"), Some(&1));
        assert_eq!(summary.debit_volume.get("USD"), Some(&9_000_300));
        assert!(!summary.debit_volume.contains_key("EUR"));
        assert_eq!(
            (summary.first_sequence, summary.last_sequence),
            (Some(1), Some(3))
        );
        assert!(summary.range_chain.as_ref().is_some_and(|c| c.verified));
        assert!(summary.full_chain.as_ref().is_some_and(|c| c.verified));
        assert_eq!(summary.merkle_leaves, 3);
        assert_eq!(summary.sample.len(), 3);
    }

    #[test]
    fn period_summary_outside_the_period_is_empty() {
        let (_dir, store) = ledger();
        let mut query = september("main");
        query.from = Utc.with_ymd_and_hms(2026, 10, 1, 0, 0, 0).unwrap();
        query.to = Utc.with_ymd_and_hms(2026, 10, 31, 0, 0, 0).unwrap();
        let summary = period_summary(&store, &AccessScope::unrestricted(), &query).unwrap();
        assert_eq!(summary.entry_count(), 0);
        assert!(summary.merkle_root.is_none() && summary.range_chain.is_none());
    }

    #[test]
    fn period_summary_rejects_inverted_period_and_foreign_domain() {
        let (_dir, store) = ledger();
        let mut inverted = september("main");
        std::mem::swap(&mut inverted.from, &mut inverted.to);
        assert!(period_summary(&store, &AccessScope::unrestricted(), &inverted).is_err());
        let fx_only = AccessScope::from_option(Some("fx".into()));
        assert!(period_summary(&store, &fx_only, &september("main")).is_err());
    }

    fn all_policies() -> PolicyQuery {
        PolicyQuery {
            large_amount_threshold: 5_000_000,
            pending_days: 3,
            check_large: true,
            check_pending: true,
            check_missing_ref: true,
            check_failed: true,
        }
    }

    #[test]
    fn policy_scan_finds_each_rule_and_honours_pending_age() {
        let (_dir, store) = ledger();
        let scope = AccessScope::unrestricted();
        let scan = policy_scan(&store, &scope, &all_policies(), Utc::now()).unwrap();
        assert_eq!(scan.entries_checked, 4);
        let total = |f: &Option<PolicyFindings>| f.as_ref().map(|f| f.total);
        assert_eq!(total(&scan.large), Some(1));
        assert_eq!(
            scan.large.as_ref().unwrap().entries[0].largest_line,
            9_000_000
        );
        // Posted entries 3 (main) and 4 (fx) have no external_ref; entry 2 does.
        assert_eq!(total(&scan.missing_ref), Some(2));
        assert_eq!(total(&scan.failed), Some(0));
        // The Pending entry was posted moments ago, so it is not yet stale…
        assert_eq!(total(&scan.pending), Some(0));
        // …but it is once more than three days have passed.
        let later = Utc::now() + Duration::days(10);
        let scan = policy_scan(&store, &scope, &all_policies(), later).unwrap();
        assert_eq!(total(&scan.pending), Some(1));
    }

    #[test]
    fn policy_scan_follows_scope_and_disabled_checks() {
        let (_dir, store) = ledger();
        let mut query = all_policies();
        query.check_large = false;
        let fx_only = AccessScope::from_option(Some("fx".into()));
        let scan = policy_scan(&store, &fx_only, &query, Utc::now()).unwrap();
        assert_eq!(scan.entries_checked, 1);
        assert!(scan.large.is_none());
        assert_eq!(scan.missing_ref.as_ref().map(|f| f.total), Some(1));
        query.large_amount_threshold = -1;
        assert!(policy_scan(&store, &fx_only, &query, Utc::now()).is_err());
    }
}
