//! Entry-request tools: the only way an agent can move money.
//!
//! - `prepare_entry` validates one entry and queues it for human approval.
//! - `request_correction` queues a reversal plus corrected entry, built from
//!   the ledger's own record of the original.
//! - `get_approval_status` reports where a request stands.
//!
//! None of them post anything. A person who is not the requester approves
//! with `vledger approval approve <id>`; the agent has no tool for that.

use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use uuid::Uuid;
use vledger_foureyes::{ApprovalRecord, ApprovalStatus, RequestKind, Submission};
use vledger_ledger::LedgerStore;
use vledger_server::approvals::{Actor, ApprovalService, CorrectionRequest};
use vledger_sql::planner::EntrySpec;

use crate::network::NetworkConnection;
use crate::tools::{err_text, ok_text};

/// Tools handled by this module rather than the read-only tool dispatchers.
pub(crate) const REQUEST_TOOLS: [&str; 3] =
    ["prepare_entry", "request_correction", "get_approval_status"];

enum Command {
    Prepare { entry: EntrySpec, key: String },
    Correction(CorrectionRequest),
    Status { id: Uuid },
}

fn parse(tool: &str, args: &Value) -> Result<Command> {
    let text = |name: &str| -> Result<String> {
        args[name]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .with_context(|| format!("'{name}' is required"))
    };
    match tool {
        "prepare_entry" => {
            let amount = args["amount"]
                .as_i64()
                .context("'amount' is required and must be an integer in minor units")?;
            let entry = EntrySpec {
                description: text("description")?,
                debit_account: text("debit_account")?,
                credit_account: text("credit_account")?,
                amount,
                currency: text("currency")?,
                external_ref: args["external_ref"].as_str().map(str::to_owned),
                idempotency_key: None,
                domain: args["domain"].as_str().unwrap_or("main").to_string(),
                metadata: None,
            };
            Ok(Command::Prepare {
                entry,
                key: text("idempotency_key")?,
            })
        }
        "request_correction" => Ok(Command::Correction(CorrectionRequest {
            sequence: args["sequence"]
                .as_u64()
                .context("'sequence' is required")?,
            correct_amount: args["correct_amount_minor_units"]
                .as_i64()
                .context("'correct_amount_minor_units' is required")?,
            reason: text("reason")?,
        })),
        "get_approval_status" => Ok(Command::Status {
            id: text("id")?
                .parse()
                .context("'id' must be the approval request UUID")?,
        }),
        other => anyhow::bail!("Unknown tool: {other}"),
    }
}

/// Run a request tool against a local data directory.
///
/// # Errors
/// Returns an error for missing or malformed arguments; workflow refusals
/// (validation, permissions) come back as tool error text.
pub(crate) fn direct(
    tool: &str,
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    approvals: &ApprovalService,
    actor: &Actor,
) -> Result<Value> {
    let command = parse(tool, args)?;
    let mut store = ledger
        .write()
        .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
    let outcome = match command {
        Command::Prepare { entry, key } => approvals
            .prepare(&mut store, actor, RequestKind::Entry, vec![entry], &key)
            .map(|sub| submitted(&sub)),
        Command::Correction(request) => approvals
            .prepare_correction(&mut store, actor, &request)
            .map(|sub| submitted(&sub)),
        Command::Status { id } => approvals
            .get(actor, id)
            .map_err(anyhow::Error::from)
            .and_then(|r| r.with_context(|| format!("Approval request {id} not found")))
            .map(|r| describe(&r)),
    };
    Ok(match outcome {
        Ok(text) => ok_text(text),
        Err(e) => err_text(format!("Request refused: {e:#}")),
    })
}

/// Run a request tool through a running `vledger start` server.
///
/// # Errors
/// Returns an error for missing or malformed arguments or a lost connection.
pub(crate) async fn network(tool: &str, args: &Value, conn: &NetworkConnection) -> Result<Value> {
    let frame = match parse(tool, args)? {
        Command::Prepare { entry, key } => {
            json!({ "op": "prepare_entry", "entry": entry, "idempotency_key": key })
        }
        Command::Correction(request) => json!({
            "op": "request_correction",
            "sequence": request.sequence,
            "correct_amount_minor_units": request.correct_amount,
            "reason": request.reason,
        }),
        Command::Status { id } => json!({ "op": "show", "id": id }),
    };
    let resp = conn.execute_approval(&frame).await?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        let error = resp["error"].as_str().unwrap_or("unknown error");
        return Ok(err_text(format!("Request refused: {error}")));
    }
    let record: ApprovalRecord = serde_json::from_value(resp["approval"].clone())
        .context("server returned an unreadable approval record")?;
    let message = resp["message"].as_str().unwrap_or_default();
    Ok(ok_text(format!("{message}\n\n{}", describe(&record))))
}

fn submitted(sub: &Submission) -> String {
    let lead = if sub.created {
        "Approval request created."
    } else {
        "A request with this idempotency key already exists; returning it."
    };
    format!("{lead}\n\n{}", describe(&sub.record))
}

/// Human-readable summary the agent relays to the user.
fn describe(record: &ApprovalRecord) -> String {
    let mut out = format!("## Approval request {} — {}\n\n", record.id, record.status);
    let requester = match &record.agent {
        Some(agent) => format!(
            "{} (via agent session {})",
            record.requested_by, agent.session_id
        ),
        None => record.requested_by.clone(),
    };
    out.push_str(&format!("- Requested by: {requester}\n"));
    out.push_str(&format!(
        "- Approvals: {} of {} ({})\n",
        record.approvals.len(),
        record.required_approvals,
        record.risk
    ));
    if !record.approvals.is_empty() {
        out.push_str(&format!(
            "- Approved by: {}\n",
            record.approvers().join(", ")
        ));
    }
    if let RequestKind::Correction {
        original_sequence,
        original_entry_id,
        reason,
    } = &record.kind
    {
        out.push_str(&format!(
            "- Corrects entry #{original_sequence} ({original_entry_id}); the original is \
             never modified\n- Reason: {reason}\n"
        ));
    }
    out.push_str("\n| # | Debit | Credit | Amount (minor units) | Description |\n");
    out.push_str("|---|---|---|---|---|\n");
    for (i, e) in record.entries.iter().enumerate() {
        out.push_str(&format!(
            "| {} | {} | {} | {} {} | {} |\n",
            i + 1,
            e.debit_account,
            e.credit_account,
            e.amount,
            e.currency,
            e.description
        ));
    }
    out.push('\n');
    out.push_str(&next_step(record));
    out
}

fn next_step(record: &ApprovalRecord) -> String {
    match record.status {
        ApprovalStatus::Pending => format!(
            "**Nothing has been posted.** {} more approval(s) needed from an operator or admin \
             other than {}. They run `vledger approval approve {}` (or `vledger approval \
             reject {} --reason …`). Tell the user this — you cannot approve it yourself.\n",
            record.approvals_remaining(),
            record.requested_by,
            record.id,
            record.id
        ),
        ApprovalStatus::Approved => {
            let seqs: Vec<String> = record
                .posted
                .iter()
                .map(|p| format!("#{} (chain hash {})", p.sequence, p.chain_hash))
                .collect();
            format!(
                "Approved and posted as {}. Check them with verify_entry or verify_chain.\n",
                seqs.join(", ")
            )
        }
        ApprovalStatus::Rejected => format!(
            "Rejected by {}: {}. Nothing was posted.\n",
            record.rejected_by.as_deref().unwrap_or("unknown"),
            record.reject_reason.as_deref().unwrap_or("no reason given")
        ),
    }
}
