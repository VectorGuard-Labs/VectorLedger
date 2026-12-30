//! Evidence operations: Merkle inclusion proofs, compliance checks, and
//! audit-log reads.
//!
//! The server runs these itself so it stays the single authority over ledger
//! state, cryptographic verification, audit history, and compliance. The TLS
//! listener serves them to network clients (including the MCP server in
//! network mode), and the MCP server in direct mode calls the same functions,
//! so both modes return identical results under identical access rules.
//!
//! Access rules:
//! - `inclusion_proof` follows the caller's tenant scope.
//! - `compliance_check` and `audit_log` cover every tenant, so only
//!   unrestricted admins and auditors may run them. Operators are excluded
//!   because their actions are what the audit trail records.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use vledger_audit::AuditEvent;
use vledger_compliance::{ComplianceEngine, ComplianceReport, ComplianceStandard, ReportDateRange};
use vledger_crypto::merkle::merkle_proof;
use vledger_ledger::LedgerStore;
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

// ── Shared access rule ────────────────────────────────────────────────────────

fn require_evidence_access(actor: &Actor, operation: &str) -> Result<()> {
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
