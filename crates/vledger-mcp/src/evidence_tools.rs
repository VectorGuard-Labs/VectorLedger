//! Evidence tools: `get_inclusion_proof`, `run_compliance_check`, and
//! `query_audit_log`.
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
use vledger_server::evidence::{self, AuditQuery, AuditScan, InclusionProof};
use vledger_sql::AccessScope;

use crate::entry_tools::sequence_arg;
use crate::network::NetworkConnection;

pub(crate) use vledger_server::evidence::AUDIT_EVENT_TYPES;

/// A parsed evidence tool call.
enum Request {
    Proof {
        sequence: u64,
        from_seq: u64,
        to_seq: u64,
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
        Request::Compliance { .. } => render_report(&serde_json::from_value(result)?),
        Request::Audit(_) => render_audit(&serde_json::from_value(result)?),
    })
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
    let text = format!(
        "Merkle inclusion proof for entry #{sequence} in [{from}, {to}]\n\n\
         Root:       {root}\n\
         Leaves:     {count}\n\
         Leaf index: {leaf_index}\n\
         Path steps: {steps}\n\
         Proof check: {check}\n\n\
         The root equals merkle_root(from_seq={from}, to_seq={to}). To verify \
         independently: hash the entry's content_hash as a leaf, combine it with each \
         sibling in order (sibling on the left when sibling_is_left is true), and compare \
         the result with the root.\n\n{package}\n",
        sequence = proof.sequence,
        from = proof.from_seq,
        to = proof.to_seq,
        root = proof.merkle_root,
        count = proof.leaf_count,
        leaf_index = proof.leaf_index,
        steps = proof.path.len(),
        check = if proof.verified {
            "path resolves to the root"
        } else {
            "FAILED — path does not resolve to the root"
        },
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": !proof.verified })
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
