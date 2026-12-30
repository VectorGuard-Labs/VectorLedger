//! Direct-mode evidence tools: Merkle inclusion proofs, compliance checks,
//! and audit log queries.
//!
//! These read the ledger store, the compliance evidence, or the audit log
//! directly instead of going through SQL, so each one enforces its own access
//! rules. Network mode cannot serve them: the server's wire protocol returns
//! no proof paths, and the audit log and compliance evidence live in the
//! server's data directory.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{json, Value};

use vledger_audit::AuditEvent;
use vledger_compliance::{ComplianceEngine, ComplianceStandard, ReportDateRange};
use vledger_crypto::merkle::merkle_proof;
use vledger_ledger::LedgerStore;
use vledger_license::{Feature, LicenseStore};
use vledger_server::auth::{Role, Session};
use vledger_sql::AccessScope;

use crate::entry_tools::sequence_arg;

/// Default and maximum number of audit events returned by `query_audit_log`.
const AUDIT_DEFAULT_LIMIT: usize = 100;
const AUDIT_MAX_LIMIT: usize = 1000;

/// Event type names accepted by `query_audit_log`'s `event_type` filter.
pub(crate) const AUDIT_EVENT_TYPES: [&str; 14] = [
    "query_executed",
    "entry_posted",
    "account_created",
    "account_closed",
    "key_rotated",
    "replication_event",
    "auth_event",
    "four_eyes_submitted",
    "four_eyes_approved",
    "four_eyes_rejected",
    "backup_created",
    "ledger_exported",
    "key_rotation_started",
    "server_started",
];

/// Message returned by these tools in network mode.
pub(crate) fn network_mode_unavailable(tool: &str) -> Value {
    let hint = match tool {
        "get_inclusion_proof" => {
            "Run `vledger audit-package` and `vledger audit-proof` on the server host instead."
        }
        "run_compliance_check" => "Run `vledger compliance-report` on the server host instead.",
        _ => "Run `vledger audit-export` on the server host instead.",
    };
    error_text(format!(
        "{tool} is only available when the MCP server opens the data directory directly \
         (`vledger mcp` without --server). {hint}"
    ))
}

// ── get_inclusion_proof ───────────────────────────────────────────────────────

/// Build a Merkle inclusion proof for one entry within a sequence range.
///
/// The leaves are each entry's `content_hash` in `[from_seq, to_seq]`, the
/// same leaves `MERKLE_ROOT(from_seq, to_seq)` uses, so the proof resolves to
/// the root the `merkle_root` tool reports for that range.
///
/// # Errors
/// Fails when an argument is missing or the ledger lock is poisoned.
pub(crate) fn tool_get_inclusion_proof(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let sequence = sequence_arg(args)?;
    let from_seq = args["from_seq"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("'from_seq' is required"))?;
    let to_seq = args["to_seq"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("'to_seq' is required"))?;
    if !(from_seq <= sequence && sequence <= to_seq) {
        return Ok(error_text(format!(
            "sequence {sequence} must lie within [from_seq, to_seq] = [{from_seq}, {to_seq}]"
        )));
    }

    let store = ledger
        .read()
        .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
    let entries = store.entries_in_range(from_seq, to_seq);
    let scope = AccessScope::from_option(session.domain_filter.clone());
    let Some(index) = entries
        .iter()
        .position(|e| e.sequence == sequence && scope.allows_domain(&e.domain))
    else {
        return Ok(error_text(format!(
            "Entry #{sequence} not found in range [{from_seq}, {to_seq}]."
        )));
    };
    let leaves: Vec<Vec<u8>> = entries.iter().map(|e| e.content_hash.to_vec()).collect();
    let Some(proof) = merkle_proof(&leaves, index) else {
        return Ok(error_text(format!(
            "Could not build a proof for entry #{sequence}."
        )));
    };
    let verified = proof.verify().is_ok();

    let path: Vec<Value> = proof
        .path
        .iter()
        .map(|step| {
            json!({ "sibling": hex::encode(step.sibling), "sibling_is_left": step.sibling_is_left })
        })
        .collect();
    let package = json!({
        "sequence": sequence,
        "from_seq": from_seq,
        "to_seq": to_seq,
        "leaf_count": leaves.len(),
        "content_hash": hex::encode(entries[index].content_hash),
        "leaf_index": proof.leaf_index,
        "leaf_hash": hex::encode(proof.leaf_hash),
        "path": path,
        "merkle_root": hex::encode(proof.root),
    });

    let text = format!(
        "Merkle inclusion proof for entry #{sequence} in [{from_seq}, {to_seq}]\n\n\
         Root:       {root}\n\
         Leaves:     {count}\n\
         Leaf index: {leaf_index}\n\
         Path steps: {steps}\n\
         Proof check: {check}\n\n\
         The root equals merkle_root(from_seq={from_seq}, to_seq={to_seq}). To verify \
         independently: hash the entry's content_hash as a leaf, combine it with each \
         sibling in order (sibling on the left when sibling_is_left is true), and compare \
         the result with the root.\n\n{json}\n",
        root = hex::encode(proof.root),
        count = leaves.len(),
        leaf_index = proof.leaf_index,
        steps = proof.path.len(),
        check = if verified {
            "path resolves to the root"
        } else {
            "FAILED — path does not resolve to the root"
        },
        json = serde_json::to_string_pretty(&package).context("serialise inclusion proof")?,
    );
    Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": !verified }))
}

// ── Shared access rule ────────────────────────────────────────────────────────

/// Audit and compliance evidence covers every tenant, so only unrestricted
/// admins and auditors may read it. Operators are excluded because their
/// actions are what the audit trail records.
fn evidence_access_denied(session: &Session, tool: &str) -> Option<Value> {
    if !matches!(session.role, Role::Admin | Role::Auditor) {
        return Some(error_text(format!(
            "Permission denied: {tool} requires the admin or auditor role (current role: {}).",
            session.role
        )));
    }
    if let Some(domain) = &session.domain_filter {
        return Some(error_text(format!(
            "Permission denied: {tool} covers every domain, but this session is restricted \
             to domain '{domain}'. Use an unrestricted admin or auditor account."
        )));
    }
    None
}

/// Parse an optional `YYYY-MM-DD` or RFC 3339 bound.
///
/// A bare date means the start of that day for `from` and the end of that day
/// for `to`, so `from=to=2026-09-30` covers the whole day.
fn parse_bound(args: &Value, name: &str, end_of_day: bool) -> Result<Option<DateTime<Utc>>> {
    let Some(raw) = args[name].as_str() else {
        return Ok(None);
    };
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    let date = NaiveDate::parse_from_str(raw, "%Y-%m-%d").map_err(|_| {
        anyhow::anyhow!(
            "'{name}' must be YYYY-MM-DD or RFC 3339 (e.g. 2026-09-30T00:00:00Z), got '{raw}'"
        )
    })?;
    let time = if end_of_day {
        date.and_hms_opt(23, 59, 59)
    } else {
        date.and_hms_opt(0, 0, 0)
    };
    Ok(time.map(|t| t.and_utc()))
}

// ── run_compliance_check ──────────────────────────────────────────────────────

/// Evaluate SOC 2 or PCI-DSS controls and return the evidence report.
///
/// # Errors
/// Fails when `standard` is missing or a date argument is malformed.
pub(crate) fn tool_run_compliance_check(
    args: &Value,
    data_dir: &Path,
    session: &Session,
) -> Result<Value> {
    if let Some(denied) = evidence_access_denied(session, "run_compliance_check") {
        return Ok(denied);
    }
    let license = LicenseStore::load_or_free(data_dir);
    if let Err(e) = license.require_feature(Feature::ComplianceReport) {
        return Ok(error_text(format!(
            "run_compliance_check is not licensed: {e}"
        )));
    }

    let raw_standard = args["standard"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("'standard' is required: 'soc2' or 'pci-dss'"))?;
    let standard = match raw_standard.to_lowercase().as_str() {
        "soc2" | "soc-2" => ComplianceStandard::Soc2,
        "pci" | "pci-dss" | "pcidss" => ComplianceStandard::PciDss,
        other => {
            return Ok(error_text(format!(
                "Unknown standard '{other}' — use soc2 or pci-dss."
            )))
        }
    };

    let default_range = ReportDateRange::last_90_days();
    let from = parse_bound(args, "from", false)?.unwrap_or(default_range.from);
    let to = parse_bound(args, "to", true)?.unwrap_or(default_range.to);
    if from > to {
        return Ok(error_text("'from' must not be later than 'to'."));
    }

    let report = match ComplianceEngine::new(data_dir.to_path_buf())
        .generate_report(standard, ReportDateRange::new(from, to))
    {
        Ok(report) => report,
        Err(e) => return Ok(error_text(format!("Compliance evaluation failed: {e}"))),
    };
    let text = format!("{}\n\n{}", report.summary(), report.to_markdown());
    Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": false }))
}

// ── query_audit_log ───────────────────────────────────────────────────────────

/// Filters for one `query_audit_log` call.
struct AuditQuery {
    from: Option<DateTime<Utc>>,
    to: Option<DateTime<Utc>>,
    event_type: Option<String>,
    limit: usize,
}

impl AuditQuery {
    fn matches(&self, event: &AuditEvent) -> bool {
        let after_from = match self.from {
            Some(from) => event.ts >= from,
            None => true,
        };
        let before_to = match self.to {
            Some(to) => event.ts <= to,
            None => true,
        };
        let type_ok = match &self.event_type {
            Some(kind) => event.event.name() == kind,
            None => true,
        };
        after_from && before_to && type_ok
    }
}

/// What a full pass over the audit log found.
struct AuditScan {
    total_events: u64,
    matched: u64,
    recent: VecDeque<AuditEvent>,
    chain_error: Option<String>,
}

/// Stream the whole log once: verify every event's hashes and links, and keep
/// the most recent `query.limit` events that match the filters.
fn scan_audit_log(log_path: &Path, query: &AuditQuery) -> Result<AuditScan> {
    let file =
        File::open(log_path).with_context(|| format!("open audit log {}", log_path.display()))?;
    let mut scan = AuditScan {
        total_events: 0,
        matched: 0,
        recent: VecDeque::with_capacity(query.limit),
        chain_error: None,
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
            if scan.recent.len() == query.limit {
                scan.recent.pop_front();
            }
            scan.recent.push_back(event);
        }
    }
    Ok(scan)
}

/// Read the most recent audit events matching the filters.
///
/// # Errors
/// Fails when an argument is malformed or the audit log cannot be read.
pub(crate) fn tool_query_audit_log(
    args: &Value,
    data_dir: &Path,
    session: &Session,
) -> Result<Value> {
    if let Some(denied) = evidence_access_denied(session, "query_audit_log") {
        return Ok(denied);
    }
    let event_type = args["event_type"].as_str().map(str::to_string);
    if let Some(kind) = &event_type {
        if !AUDIT_EVENT_TYPES.contains(&kind.as_str()) {
            return Ok(error_text(format!(
                "Unknown event_type '{kind}'. Use one of: {}",
                AUDIT_EVENT_TYPES.join(", ")
            )));
        }
    }
    let limit = match args["limit"].as_u64() {
        None => AUDIT_DEFAULT_LIMIT,
        Some(0) => return Ok(error_text("'limit' must be at least 1.")),
        Some(n) => usize::try_from(n)
            .unwrap_or(AUDIT_MAX_LIMIT)
            .min(AUDIT_MAX_LIMIT),
    };

    let mut from = parse_bound(args, "from", false)?;
    let to = parse_bound(args, "to", true)?;
    let mut notes = Vec::new();
    let license = LicenseStore::load_or_free(data_dir);
    if let Some(days) = license.audit_lookback_days() {
        let earliest = Utc::now() - chrono::Duration::days(days);
        let before_window = match from {
            Some(requested) => requested < earliest,
            None => true,
        };
        if before_window {
            from = Some(earliest);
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
        return Ok(error_text(format!(
            "Audit log not found at {}. It is created when `vledger start` first runs.",
            log_path.display()
        )));
    }
    let query = AuditQuery {
        from,
        to,
        event_type,
        limit,
    };
    let scan = scan_audit_log(&log_path, &query)?;
    Ok(render_audit_scan(&scan, &notes))
}

fn render_audit_scan(scan: &AuditScan, notes: &[String]) -> Value {
    let mut text = format!(
        "Audit log: {} matching events (showing the most recent {}), {} events in the log\n",
        scan.matched,
        scan.recent.len(),
        scan.total_events
    );
    match &scan.chain_error {
        None => text.push_str("Audit chain: INTACT — every event's hashes and links verify\n"),
        Some(e) => text.push_str(&format!(
            "Audit chain: BROKEN — {e}. The audit trail may have been altered; escalate immediately.\n"
        )),
    }
    for note in notes {
        text.push_str(&format!("Note: {note}\n"));
    }
    text.push('\n');
    for event in &scan.recent {
        let details = serde_json::to_string(&event.event).unwrap_or_default();
        text.push_str(&format!(
            "#{} {} {} {}\n",
            event.sequence,
            event.ts.format("%Y-%m-%dT%H:%M:%SZ"),
            event.event.name(),
            details
        ));
    }
    json!({ "content": [{ "type": "text", "text": text }], "isError": scan.chain_error.is_some() })
}

fn error_text(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}
