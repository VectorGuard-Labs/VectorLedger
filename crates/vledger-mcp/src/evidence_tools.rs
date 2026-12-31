//! Evidence tools: `get_inclusion_proof`, `reconcile_account`,
//! `explain_balance`, `summarize_period`, `audit_report`,
//! `find_policy_violations`, `investigate_entry`, `create_checkpoint`,
//! `verify_checkpoint`, `run_compliance_check`, and `query_audit_log`.
//!
//! The work is done by [`vledger_server::evidence`], the server's own
//! implementation. In network mode the MCP server sends an evidence command
//! to `vledger start`; in direct mode it calls the same functions on the data
//! directory it opened. Both modes therefore return the same results under
//! the same access rules. This module only parses tool arguments and formats
//! results for the agent.

use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{json, Value};

use vledger_compliance::ComplianceReport;
use vledger_ledger::LedgerStore;
use vledger_server::approvals::Actor;
use vledger_server::auth::Session;
use vledger_server::evidence::{
    self, AccountReconciliationReport, AuditQuery, AuditScan, InclusionProof, PeriodQuery,
    PeriodSummary, PolicyFindings, PolicyQuery, PolicyScan,
};
use vledger_server::investigation::{
    self, Checkpoint, CheckpointVerification, EntryInvestigation, FindingStatus, InvestigationQuery,
};
use vledger_sql::AccessScope;

use crate::entry_tools::sequence_arg;
use crate::money::format_amount;
use crate::network::NetworkConnection;

pub(crate) use vledger_server::evidence::AUDIT_EVENT_TYPES;

/// A parsed evidence tool call.
enum Request {
    Proof {
        sequence: u64,
        from_seq: u64,
        to_seq: u64,
    },
    /// `reconcile_account` (`recent` = 0) or `explain_balance` (`recent` > 0):
    /// both views of the same journal recomputation.
    Reconcile {
        account: String,
        recent: usize,
    },
    /// `summarize_period` (`tenant` = None) or `audit_report`.
    Period {
        query: PeriodQuery,
        tenant: Option<String>,
    },
    Policy(PolicyQuery),
    Investigate(InvestigationQuery),
    CreateCheckpoint,
    VerifyCheckpoint {
        checkpoint: Option<Checkpoint>,
        stored: Option<String>,
        trusted_pubkey: Option<String>,
    },
    Compliance {
        standard: String,
        from: Option<DateTime<Utc>>,
        to: Option<DateTime<Utc>>,
    },
    Audit(AuditQuery),
}

fn parse(tool: &str, args: &Value) -> Result<Request> {
    match tool {
        "get_inclusion_proof" => Ok(Request::Proof {
            sequence: sequence_arg(args)?,
            from_seq: args["from_seq"]
                .as_u64()
                .context("'from_seq' is required")?,
            to_seq: args["to_seq"].as_u64().context("'to_seq' is required")?,
        }),
        "reconcile_account" => Ok(Request::Reconcile {
            account: account_arg(args)?,
            recent: 0,
        }),
        "explain_balance" => Ok(Request::Reconcile {
            account: account_arg(args)?,
            recent: match args["limit"].as_u64() {
                None => EXPLAIN_DEFAULT_LINES,
                Some(0) => anyhow::bail!("'limit' must be at least 1."),
                Some(n) => usize::try_from(n).unwrap_or(usize::MAX),
            },
        }),
        "summarize_period" => Ok(Request::Period {
            query: period_query(args, false)?,
            tenant: None,
        }),
        "audit_report" => Ok(Request::Period {
            query: period_query(args, true)?,
            tenant: Some(
                args["tenant"]
                    .as_str()
                    .unwrap_or("VectorLedger Customer")
                    .to_string(),
            ),
        }),
        "find_policy_violations" => Ok(Request::Policy(PolicyQuery {
            large_amount_threshold: args["large_amount_threshold_minor_units"]
                .as_i64()
                .unwrap_or(5_000_000),
            pending_days: args["pending_days_threshold"].as_u64().unwrap_or(3),
            check_large: args["check_large_amounts"].as_bool().unwrap_or(true),
            check_pending: args["check_pending_too_long"].as_bool().unwrap_or(true),
            check_missing_ref: args["check_missing_external_ref"].as_bool().unwrap_or(true),
            check_failed: args["check_failed_entries"].as_bool().unwrap_or(true),
        })),
        "investigate_entry" => Ok(Request::Investigate(InvestigationQuery {
            sequence: sequence_arg(args)?,
            proof_radius: args["proof_radius"]
                .as_u64()
                .unwrap_or(investigation::DEFAULT_PROOF_RADIUS),
            verify_full_chain: args["verify_full_chain"].as_bool().unwrap_or(false),
            checkpoint: optional_checkpoint(args)?,
            stored_checkpoint: stored_checkpoint_arg(args)?,
            trusted_pubkey: args["trusted_pubkey"].as_str().map(str::to_string),
        })),
        "create_checkpoint" => Ok(Request::CreateCheckpoint),
        "verify_checkpoint" => Ok(Request::VerifyCheckpoint {
            checkpoint: optional_checkpoint(args)?,
            stored: stored_checkpoint_arg(args)?,
            trusted_pubkey: args["trusted_pubkey"].as_str().map(str::to_string),
        }),
        "run_compliance_check" => Ok(Request::Compliance {
            standard: args["standard"]
                .as_str()
                .context("'standard' is required: 'soc2' or 'pci-dss'")?
                .to_string(),
            from: parse_bound(args, "from", false)?,
            to: parse_bound(args, "to", true)?,
        }),
        "query_audit_log" => Ok(Request::Audit(AuditQuery {
            from: parse_bound(args, "from", false)?,
            to: parse_bound(args, "to", true)?,
            event_type: args["event_type"].as_str().map(str::to_string),
            limit: args["limit"].as_u64(),
        })),
        other => anyhow::bail!("Unknown tool: {other}"),
    }
}

/// Run an evidence tool on a data directory this process opened.
///
/// # Errors
/// Fails for missing or malformed arguments; refusals and evaluation
/// failures come back as tool error text.
pub(crate) fn direct(
    tool: &str,
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
    data_dir: &Path,
) -> Result<Value> {
    let actor = Actor::from_session(session);
    let outcome = match parse(tool, args)? {
        Request::Proof {
            sequence,
            from_seq,
            to_seq,
        } => {
            let store = ledger
                .read()
                .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
            let scope = AccessScope::from_option(session.domain_filter.clone());
            evidence::inclusion_proof(&store, &scope, sequence, from_seq, to_seq)
                .map(|proof| render_proof(&proof))
        }
        Request::Reconcile { account, recent } => {
            let store = ledger
                .read()
                .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
            let scope = AccessScope::from_option(session.domain_filter.clone());
            evidence::reconcile_account(&store, &scope, &account, recent)
                .map(|report| render_account(&report, recent))
        }
        Request::Period { query, tenant } => {
            let store = ledger
                .read()
                .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
            let scope = AccessScope::from_option(session.domain_filter.clone());
            evidence::period_summary(&store, &scope, &query)
                .map(|summary| render_period(&summary, tenant.as_deref()))
        }
        Request::Policy(query) => {
            let store = ledger
                .read()
                .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
            let scope = AccessScope::from_option(session.domain_filter.clone());
            evidence::policy_scan(&store, &scope, &query, Utc::now())
                .map(|scan| render_policy_scan(&scan))
        }
        Request::Investigate(query) => {
            let store = ledger
                .read()
                .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
            investigation::investigate_entry(&store, &actor, &query)
                .map(|report| render_investigation(&report))
        }
        Request::CreateCheckpoint => {
            let store = ledger
                .read()
                .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
            investigation::create_checkpoint(&store, &actor).map(|cp| render_checkpoint(&cp))
        }
        Request::VerifyCheckpoint {
            checkpoint,
            stored,
            trusted_pubkey,
        } => {
            let store = ledger
                .read()
                .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
            investigation::verify_checkpoint_request(
                &store,
                &actor,
                checkpoint.as_ref(),
                stored.as_deref(),
                trusted_pubkey.as_deref(),
            )
            .map(|result| render_checkpoint_verification(&result))
        }
        Request::Compliance { standard, from, to } => {
            evidence::compliance_check(data_dir, &actor, &standard, from, to)
                .map(|report| render_report(&report))
        }
        Request::Audit(query) => {
            evidence::audit_log(data_dir, &actor, &query).map(|scan| render_audit(&scan))
        }
    };
    Ok(outcome.unwrap_or_else(|e| error_text(e.to_string())))
}

/// Run an evidence tool through a running `vledger start` server, which does
/// the work against its own ledger, audit log, and compliance evidence.
///
/// # Errors
/// Fails for missing or malformed arguments, a lost connection, or a result
/// the server sent in an unexpected shape.
pub(crate) async fn network(tool: &str, args: &Value, conn: &NetworkConnection) -> Result<Value> {
    let request = parse(tool, args)?;
    let command = match &request {
        Request::Proof {
            sequence,
            from_seq,
            to_seq,
        } => json!({
            "op": "inclusion_proof", "sequence": sequence, "from_seq": from_seq, "to_seq": to_seq
        }),
        Request::Reconcile { account, recent } => {
            json!({ "op": "reconcile_account", "account": account, "recent": recent })
        }
        Request::Period { query, .. } => {
            let mut command = serde_json::to_value(query)?;
            command["op"] = json!("period_summary");
            command
        }
        Request::Policy(query) => {
            let mut command = serde_json::to_value(query)?;
            command["op"] = json!("policy_scan");
            command
        }
        Request::Investigate(query) => {
            let mut command = serde_json::to_value(query)?;
            command["op"] = json!("investigate_entry");
            command
        }
        Request::CreateCheckpoint => json!({ "op": "create_checkpoint" }),
        Request::VerifyCheckpoint {
            checkpoint,
            stored,
            trusted_pubkey,
        } => json!({
            "op": "verify_checkpoint", "checkpoint": checkpoint,
            "stored_checkpoint": stored, "trusted_pubkey": trusted_pubkey
        }),
        Request::Compliance { standard, from, to } => {
            json!({ "op": "compliance_check", "standard": standard, "from": from, "to": to })
        }
        Request::Audit(query) => {
            let mut command = serde_json::to_value(query)?;
            command["op"] = json!("audit_log");
            command
        }
    };
    let resp = conn.execute_evidence(&command).await?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        return Ok(error_text(
            resp["error"].as_str().unwrap_or("evidence request failed"),
        ));
    }
    let result = resp["evidence"].clone();
    Ok(match request {
        Request::Proof { .. } => render_proof(&serde_json::from_value(result)?),
        Request::Reconcile { recent, .. } => {
            render_account(&serde_json::from_value(result)?, recent)
        }
        Request::Period { tenant, .. } => {
            render_period(&serde_json::from_value(result)?, tenant.as_deref())
        }
        Request::Policy(_) => render_policy_scan(&serde_json::from_value(result)?),
        Request::Investigate(_) => render_investigation(&serde_json::from_value(result)?),
        Request::CreateCheckpoint => render_checkpoint(&serde_json::from_value(result)?),
        Request::VerifyCheckpoint { .. } => {
            render_checkpoint_verification(&serde_json::from_value(result)?)
        }
        Request::Compliance { .. } => render_report(&serde_json::from_value(result)?),
        Request::Audit(_) => render_audit(&serde_json::from_value(result)?),
    })
}

/// Lines `explain_balance` shows when the caller gives no `limit`.
const EXPLAIN_DEFAULT_LINES: usize = 20;

fn period_query(args: &Value, verify_full_chain: bool) -> Result<PeriodQuery> {
    let from = parse_bound(args, "from", false)?
        .context("'from' is required (YYYY-MM-DD or RFC 3339, e.g. '2026-09-01')")?;
    let to = parse_bound(args, "to", true)?
        .context("'to' is required (YYYY-MM-DD or RFC 3339, e.g. '2026-09-30')")?;
    Ok(PeriodQuery {
        from,
        to,
        domain: args["domain"].as_str().unwrap_or("main").to_string(),
        verify_full_chain,
    })
}

/// `stored_checkpoint` as `latest` or a sequence, accepting a JSON number.
fn stored_checkpoint_arg(args: &Value) -> Result<Option<String>> {
    match &args["stored_checkpoint"] {
        Value::Null => Ok(None),
        Value::String(which) => Ok(Some(which.clone())),
        Value::Number(n) if n.is_u64() => Ok(Some(n.to_string())),
        other => anyhow::bail!(
            "'stored_checkpoint' must be \"latest\" or a sequence number, got {other}"
        ),
    }
}

fn optional_checkpoint(args: &Value) -> Result<Option<Checkpoint>> {
    match &args["checkpoint"] {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(
            serde_json::from_str(text).context("'checkpoint' is not valid checkpoint JSON")?,
        )),
        value => Ok(Some(
            serde_json::from_value(value.clone())
                .context("'checkpoint' is not a valid checkpoint object")?,
        )),
    }
}

fn account_arg(args: &Value) -> Result<String> {
    Ok(args["account"]
        .as_str()
        .context("'account' is required: an account code or UUID")?
        .to_string())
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

fn render_proof(proof: &InclusionProof) -> Value {
    let package = serde_json::to_string_pretty(proof).unwrap_or_default();
    let status = if proof.verified {
        "VERIFIED — the server recomputed the path and it resolves to the root"
    } else {
        "EXCEPTION — the path does not resolve to the root"
    };
    let mut steps = String::new();
    for (i, step) in proof.path.iter().enumerate() {
        let (side, formula) = if step.sibling_is_left {
            ("left", "BLAKE3(0x01 || sibling || current)")
        } else {
            ("right", "BLAKE3(0x01 || current || sibling)")
        };
        steps.push_str(&format!(
            "  {i}. sibling ({side}) {sib}: current = {formula}\n",
            sib = step.sibling
        ));
    }
    let text = format!(
        "Status: {status}\n\n\
         Merkle inclusion proof for entry #{sequence} in [{from}, {to}]\n\
         Root:         {root}  (equals merkle_root(from_seq={from}, to_seq={to}))\n\
         Leaves:       {count} (one per entry, in sequence order)\n\
         Leaf index:   {leaf_index}\n\
         Content hash: {content}\n\
         Leaf hash:    {leaf}\n\n\
         Verification rule (reproducible with any BLAKE3 implementation):\n\
         - Hash function: BLAKE3, 32-byte output. Hashes are combined by hashing their \
         concatenation, never by XOR.\n\
         - Leaf = BLAKE3(0x00 || content_hash), where content_hash is the entry's 32 raw \
         bytes (decode the hex above).\n\
         - Start with current = leaf hash, then for each step in order:\n\
         {steps}\
         - When a tree level has an odd number of nodes, the last node is paired with \
         itself.\n\
         - The proof holds if the final current value equals the root.\n\n\
         This proves the entry is one of the leaves committed to by this root. It does not \
         prove the root itself is authentic: compare it with a root recorded outside this \
         system (for example in a signed report or an earlier audit package).\n\n{package}\n",
        sequence = proof.sequence,
        from = proof.from_seq,
        to = proof.to_seq,
        root = proof.merkle_root,
        count = proof.leaf_count,
        leaf_index = proof.leaf_index,
        content = proof.content_hash,
        leaf = proof.leaf_hash,
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": !proof.verified })
}

fn render_account(report: &AccountReconciliationReport, recent: usize) -> Value {
    if recent == 0 {
        render_reconciliation(report)
    } else {
        render_explanation(report)
    }
}

fn render_explanation(report: &AccountReconciliationReport) -> Value {
    let currency = report.currency.as_str();
    let normal_side = match report.account_type.as_str() {
        "Asset" | "Expense" | "Suspense" => "Debit",
        _ => "Credit",
    };
    let mut text = format!(
        "Balance explanation for {code} ({name}), {kind}, {currency}\n\n\
         Current balance: {balance} (normal side: {normal_side}; positive is normal)\n\
         From all {scanned} journal entries ({lines} lines on this account counted toward the \
         balance):\n\
         - Total debits:  {debits}\n\
         - Total credits: {credits}\n\
         Reconciliation: {recon}\n\n",
        code = report.code,
        name = report.name,
        kind = report.account_type,
        balance = format_amount(report.cached_balance, currency),
        scanned = report.entries_scanned,
        lines = report.lines_counted,
        debits = format_amount(report.total_debits, currency),
        credits = format_amount(report.total_credits, currency),
        recon = if report.discrepancy() == 0 {
            "VERIFIED — recomputed balance equals the running balance".to_string()
        } else {
            format!(
                "EXCEPTION — recomputed balance {} differs from the running balance",
                format_amount(report.recomputed_balance, currency)
            )
        },
    );
    if report.cached_balance < 0 {
        text.push_str(&format!(
            "The balance is on the {} side, opposite this account's normal side. {}\n\n",
            if normal_side == "Debit" {
                "credit"
            } else {
                "debit"
            },
            if normal_side == "Debit" {
                "The account is overdrawn; overdrafts are allowed."
            } else {
                "Report it as a debit balance; do not guess at the cause."
            }
        ));
    }
    text.push_str(&format!(
        "Most recent {} lines (oldest first):\n\n\
         | Sequence | Date | Side | Amount | Status | Description |\n|---|---|---|---|---|---|\n",
        report.recent_lines.len()
    ));
    for line in &report.recent_lines {
        text.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            line.sequence,
            line.effective_at.format("%Y-%m-%d"),
            line.dr_cr,
            format_amount(line.amount, currency),
            line.status,
            line.description
        ));
    }
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

fn render_reconciliation(report: &AccountReconciliationReport) -> Value {
    let currency = report.currency.as_str();
    let discrepancy = report.discrepancy();
    let status = if discrepancy == 0 {
        "VERIFIED — the running balance equals the balance recomputed from the journal"
    } else {
        "EXCEPTION — the running balance differs from the balance recomputed from the journal"
    };
    let mut text = format!(
        "Status: {status}\n\n\
         Reconciliation for {code} ({name}), {kind}, {currency}\n\
         Method: the ledger scanned all {scanned} journal entries and summed the {lines} \
         lines on this account from Posted and Reversal entries, the same rule \
         `vledger reconcile` uses.\n\n\
         | Field | Value |\n|---|---|\n\
         | Total debits | {debits} |\n\
         | Total credits | {credits} |\n\
         | Recomputed balance | {recomputed} |\n\
         | Running balance | {cached} |\n\
         | Discrepancy | {diff} |\n\n",
        code = report.code,
        name = report.name,
        kind = report.account_type,
        scanned = report.entries_scanned,
        lines = report.lines_counted,
        debits = format_amount(report.total_debits, currency),
        credits = format_amount(report.total_credits, currency),
        recomputed = format_amount(report.recomputed_balance, currency),
        cached = format_amount(report.cached_balance, currency),
        diff = format_amount(discrepancy, currency),
    );
    if report.recomputed_balance < 0 && matches!(report.account_type.as_str(), "Asset" | "Expense")
    {
        text.push_str(
            "The balance is negative: the account is overdrawn. Overdrafts are allowed and \
             are not a reconciliation problem.\n",
        );
    }
    if discrepancy != 0 {
        text.push_str(
            "Escalate: run `vledger reconcile` on the server and `verify_chain` before \
             drawing conclusions. Do not guess at the cause.\n",
        );
    }
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

fn render_period(summary: &PeriodSummary, tenant: Option<&str>) -> Value {
    let q = &summary.query;
    let integrity_ok = summary.range_chain.as_ref().is_none_or(|c| c.verified)
        && summary.full_chain.as_ref().is_none_or(|c| c.verified);
    let status = if integrity_ok {
        "VERIFIED — counts come from a scan of every journal entry; chain checks passed"
    } else {
        "EXCEPTION — a hash-chain check failed; escalate immediately"
    };
    let mut text = match tenant {
        Some(tenant) => format!(
            "Status: {status}\n\n# Cryptographic Audit Report\n\nTenant: {tenant}\n\
             Generated by: VectorLedger v{}\n",
            env!("CARGO_PKG_VERSION")
        ),
        None => format!("Status: {status}\n\n## Period Summary\n"),
    };
    text.push_str(&format!(
        "Domain: {}\nPeriod: {} to {} (by effective_at)\n\
         Method: scanned all {} journal entries; {} fall in this period and domain.\n\n",
        q.domain,
        q.from.to_rfc3339(),
        q.to.to_rfc3339(),
        summary.entries_scanned,
        summary.entry_count()
    ));
    text.push_str("### Entries by status\n\n| Status | Count |\n|---|---|\n");
    if summary.status_counts.is_empty() {
        text.push_str("| (none) | 0 |\n");
    }
    for (status, count) in &summary.status_counts {
        text.push_str(&format!("| {status} | {count} |\n"));
    }
    text.push_str("\n### Debit volume by currency\n\n");
    if summary.debit_volume.is_empty() {
        text.push_str("No debit lines in this period.\n");
    }
    for (currency, minor) in &summary.debit_volume {
        text.push_str(&format!("- {}\n", format_amount(*minor, currency)));
    }
    text.push_str(&render_period_integrity(summary));
    if tenant.is_some() {
        text.push_str(&render_period_sample(summary));
        text.push_str(
            "\nTo give an auditor evidence they can check without database access, run \
             `vledger audit-package` for this period and have them run \
             `vledger verify-audit-package`. This report is a technical input to an audit; it \
             does not by itself establish regulatory compliance.\n",
        );
    }
    json!({ "content": [{ "type": "text", "text": text }], "isError": !integrity_ok })
}

fn render_period_integrity(summary: &PeriodSummary) -> String {
    let mut text = String::from("\n### Integrity\n\n");
    let (Some(first), Some(last)) = (summary.first_sequence, summary.last_sequence) else {
        text.push_str("No entries in this period, so there is no range to verify.\n");
        return text;
    };
    let check = |c: &evidence::ChainCheck| {
        if c.verified {
            format!("VERIFIED ({})", c.detail)
        } else {
            format!("EXCEPTION ({})", c.detail)
        }
    };
    if let Some(range) = &summary.range_chain {
        text.push_str(&format!(
            "- Hash chain over sequences {first}–{last}: {}\n",
            check(range)
        ));
    }
    if let Some(root) = &summary.merkle_root {
        text.push_str(&format!(
            "- Merkle root over sequences {first}–{last}: {root}\n  It commits to all {} \
             entries in that sequence range, including entries from other domains or dates \
             that fall between them, exactly as merkle_root(from_seq={first}, \
             to_seq={last}) computes it.\n",
            summary.merkle_leaves
        ));
    }
    if let Some(full) = &summary.full_chain {
        text.push_str(&format!(
            "- Hash chain over the whole ledger: {}\n",
            check(full)
        ));
    }
    text
}

fn render_period_sample(summary: &PeriodSummary) -> String {
    let mut text = format!(
        "\n### Sample entries (first {} in the period)\n\n\
         | Sequence | Status | Effective at | Description | content_hash |\n|---|---|---|---|---|\n",
        summary.sample.len()
    );
    for entry in &summary.sample {
        text.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            entry.sequence,
            entry.status,
            entry.effective_at.to_rfc3339(),
            entry.description,
            entry.content_hash
        ));
    }
    text
}

fn render_policy_scan(scan: &PolicyScan) -> Value {
    let q = &scan.query;
    let sections = [
        (
            &scan.large,
            format!("Line above {} minor units", q.large_amount_threshold),
        ),
        (
            &scan.pending,
            format!("Pending and posted more than {} days ago", q.pending_days),
        ),
        (
            &scan.missing_ref,
            "Posted without an external_ref".to_string(),
        ),
        (&scan.failed, "Failed".to_string()),
    ];
    let total: u64 = sections
        .iter()
        .filter_map(|(found, _)| found.as_ref().map(|f| f.total))
        .sum();
    let status = if total == 0 {
        "VERIFIED — no checked entry breaks an enabled policy".to_string()
    } else {
        format!("EXCEPTION — {total} policy findings")
    };
    let mut text = format!(
        "Status: {status}\n\n## Policy scan\n\nMethod: checked all {} entries in this \
         session's scope. Each policy lists up to {} entries; the totals count all of them.\n\n",
        scan.entries_checked,
        evidence::POLICY_LIST_LIMIT
    );
    for (found, title) in &sections {
        match found {
            None => text.push_str(&format!("### {title}: not checked\n\n")),
            Some(found) => text.push_str(&render_policy_findings(title, found)),
        }
    }
    text.push_str(
        "Findings are rule matches, not errors: whether an entry needs action depends on \
         the institution's policy.\n",
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

fn render_policy_findings(title: &str, found: &PolicyFindings) -> String {
    if found.total == 0 {
        return format!("### {title}: none\n\n");
    }
    let mut text = format!(
        "### {title}: {} (showing {})\n\n\
         | Sequence | Status | Posted at | Domain | Largest line | Description |\n\
         |---|---|---|---|---|---|\n",
        found.total,
        found.entries.len()
    );
    for hit in &found.entries {
        text.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            hit.sequence,
            hit.status,
            hit.posted_at.to_rfc3339(),
            hit.domain,
            format_amount(hit.largest_line, &hit.currency),
            hit.description
        ));
    }
    text.push('\n');
    text
}

fn render_investigation(report: &EntryInvestigation) -> Value {
    let exceptions = report.count(FindingStatus::Exception);
    let status = if exceptions == 0 {
        "VERIFIED — every deterministic check passed".to_string()
    } else {
        format!("EXCEPTION — {exceptions} checks failed; escalate")
    };
    let mut text = format!(
        "Status: {status}\n\n## Investigation of entry #{seq}\n\n\
         Produced by VectorLedger's evidence engine (v{version}) at {at}, against a ledger \
         whose newest entry is #{last} (chain tip {tip}). Each finding's status was decided \
         by the check named in its Source column. Report them with these statuses.\n\n\
         | Field | Value |\n|---|---|\n\
         | Entry ID | {id} |\n| Description | {desc} |\n| Domain | {domain} |\n\
         | Recorded status | {recorded} |\n| Effective status | {effective} |\n\
         | Effective at | {eff_at} |\n| Posted at | {posted} |\n\
         | External ref | {ext} |\n| Approved by | {approved} |\n\
         | content_hash | {content} |\n| chain_hash | {chain} |\n| prev_hash | {prev} |\n\n\
         ### Lines\n\n| Account | Type | Side | Amount |\n|---|---|---|---|\n",
        seq = report.query.sequence,
        version = report.vledger_version,
        at = report.generated_at.to_rfc3339(),
        last = report.ledger_last_sequence,
        tip = report.ledger_chain_tip,
        id = report.entry_id,
        desc = report.description,
        domain = report.domain,
        recorded = report.recorded_status,
        effective = report.effective_status,
        eff_at = report.effective_at.to_rfc3339(),
        posted = report.posted_at.to_rfc3339(),
        ext = report.external_ref.as_deref().unwrap_or("(none)"),
        approved = report.approved_by.as_deref().unwrap_or("(none)"),
        content = report.content_hash,
        chain = report.chain_hash,
        prev = report.prev_hash,
    );
    for line in &report.lines {
        text.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            line.account_code,
            line.account_type,
            line.dr_cr,
            format_amount(line.amount, &line.currency)
        ));
    }
    for (label, wanted) in [
        ("Exceptions", FindingStatus::Exception),
        ("Verified", FindingStatus::Verified),
        ("Unverified", FindingStatus::Unverified),
        ("Informational", FindingStatus::Informational),
    ] {
        let findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.status == wanted)
            .collect();
        if findings.is_empty() {
            continue;
        }
        text.push_str(&format!(
            "\n### {label} ({})\n\n| Check | Finding | Source |\n|---|---|---|\n",
            findings.len()
        ));
        for f in findings {
            text.push_str(&format!("| {} | {} | {} |\n", f.check, f.detail, f.source));
        }
    }
    if let Some(proof) = &report.proof {
        text.push_str(&format!(
            "\nThe full inclusion proof is below; get_inclusion_proof(sequence={}, \
             from_seq={}, to_seq={}) returns it with the step-by-step verification rule.\n\n{}\n",
            proof.sequence,
            proof.from_seq,
            proof.to_seq,
            serde_json::to_string_pretty(proof).unwrap_or_default()
        ));
    }
    json!({ "content": [{ "type": "text", "text": text }], "isError": exceptions > 0 })
}

fn render_checkpoint(checkpoint: &Checkpoint) -> Value {
    let package = serde_json::to_string_pretty(checkpoint).unwrap_or_default();
    let text = format!(
        "Status: VERIFIED — checkpoint signed at entry #{seq}\n\n\
         A copy is stored on this server, so verify_checkpoint and investigate_entry can use \
         it with stored_checkpoint=\"latest\" or {seq}. That copy only shows consistency. \
         For an external anchor, give this JSON to the user and ask them to store it outside \
         this system (with the auditor, in a ticket, or in email) together with the signing \
         public key.\n\n{package}\n",
        seq = checkpoint.sequence
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

fn render_checkpoint_verification(result: &CheckpointVerification) -> Value {
    let cp = &result.checkpoint;
    let extends = result.extends_checkpoint();
    let status = if extends {
        "VERIFIED — the ledger still extends the checkpointed history"
    } else {
        "EXCEPTION — the ledger does not extend the checkpoint; history may have been rewritten"
    };
    let yes_no = |v: bool| if v { "yes" } else { "NO" };
    let optional = |v: Option<bool>, none: &'static str| match v {
        Some(v) => yes_no(v),
        None => none,
    };
    let source = if result.stored_on_server {
        "stored on this server (consistency check, not an external anchor)"
    } else {
        "supplied by the caller"
    };
    let text = format!(
        "Status: {status}\n\n\
         Checkpoint: entry #{seq}, chain hash {hash}, created {created}\n\
         Source: {source}\n\
         - Signature valid: {sig}\n\
         - Signed by the trusted key: {trusted}\n\
         - Signed by the ledger's current key: {ledger}\n\
         - Ledger has the recorded chain hash at #{seq}: {matches}\n\
         - Hash chain over entries 1–{seq}: {chain}\n\
         - Entries appended since: {since}\n",
        seq = cp.sequence,
        hash = cp.chain_hash,
        created = cp.created_at.to_rfc3339(),
        sig = yes_no(result.signature_valid),
        trusted = optional(
            result.signer_is_trusted_key,
            "not checked (no trusted_pubkey)"
        ),
        ledger = optional(result.signer_is_ledger_key, "unknown (ledger has no key)"),
        matches = yes_no(result.chain_hash_matches),
        chain = if result.history_chain.verified {
            format!("verified ({})", result.history_chain.detail)
        } else {
            format!("FAILED ({})", result.history_chain.detail)
        },
        since = result.entries_since,
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": !extends })
}

fn render_report(report: &ComplianceReport) -> Value {
    let text = format!("{}\n\n{}", report.summary(), report.to_markdown());
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

fn render_audit(scan: &AuditScan) -> Value {
    let mut text = format!(
        "Audit log: {} matching events (showing the most recent {}), {} events in the log\n",
        scan.matched,
        scan.recent.len(),
        scan.total_events
    );
    match &scan.chain_error {
        None => text.push_str("Audit chain: INTACT — every event's hashes and links verify\n"),
        Some(e) => text.push_str(&format!(
            "Audit chain: BROKEN — {e}. The audit trail may have been altered; escalate \
             immediately.\n"
        )),
    }
    for note in &scan.notes {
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
