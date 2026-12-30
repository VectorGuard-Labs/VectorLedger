//! `vledger approval` — review and decide entries waiting for human sign-off.
//!
//! Entries prepared by an AI agent (MCP `prepare_entry` / `request_correction`)
//! and SQL inserts that touch a four-eyes account wait here. An operator or
//! admin who is not the requester approves or rejects them. When `vledger
//! start` is running the command talks to it over TLS; otherwise it opens the
//! data directory directly.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use uuid::Uuid;
use vledger_foureyes::{ApprovalRecord, ApprovalStatus};
use vledger_server::approvals::{Actor, ApprovalService};

/// Sub-actions for `vledger approval`.
#[derive(Subcommand)]
pub enum ApprovalAction {
    /// List pending approval requests, oldest first.
    List,
    /// Show one request: entries, requester, agent session, and approvals.
    Show {
        /// Approval request ID.
        id: Uuid,
    },
    /// Approve a request. The last required approval posts its entries.
    Approve {
        /// Approval request ID.
        id: Uuid,
    },
    /// Reject a request. Nothing is posted.
    Reject {
        /// Approval request ID.
        id: Uuid,
        /// Why the request is rejected (recorded in the audit log).
        #[arg(long)]
        reason: String,
    },
}

/// How to reach the ledger and who is acting.
pub struct Connection<'a> {
    pub username: String,
    pub password: String,
    /// `vledger start` address, when it is running.
    pub server: Option<String>,
    pub ca_cert: Option<&'a str>,
}

/// A command's outcome: the server's message and the records it returned.
struct Outcome {
    message: String,
    records: Vec<ApprovalRecord>,
}

/// Run `action` and print the result.
///
/// # Errors
/// Fails on bad credentials, an unknown request, a refused decision (for
/// example approving your own request), or a ledger error while posting.
pub async fn run(data_dir: &Path, action: ApprovalAction, conn: Connection<'_>) -> Result<()> {
    let list = matches!(action, ApprovalAction::List);
    let outcome = match &conn.server {
        Some(addr) => network(action, &conn, addr).await?,
        None => direct(data_dir, action, &conn)?,
    };
    println!("{}", outcome.message);
    if list {
        print_table(&outcome.records);
    } else {
        for record in &outcome.records {
            print_record(record);
        }
    }
    Ok(())
}

async fn network(action: ApprovalAction, conn: &Connection<'_>, addr: &str) -> Result<Outcome> {
    let target = vledger_mcp::network::NetworkTarget {
        addr: addr.to_string(),
        ca_cert: conn.ca_cert.map(str::to_string),
    };
    let client = vledger_mcp::network::NetworkConnection::connect(
        &target,
        &conn.username,
        &conn.password,
        None,
    )
    .await
    .with_context(|| format!("Cannot connect to vledger at {addr}"))?;
    let command = match &action {
        ApprovalAction::List => json!({ "op": "list" }),
        ApprovalAction::Show { id } => json!({ "op": "show", "id": id }),
        ApprovalAction::Approve { id } => json!({ "op": "approve", "id": id }),
        ApprovalAction::Reject { id, reason } => {
            json!({ "op": "reject", "id": id, "reason": reason })
        }
    };
    let resp = client.execute_approval(&command).await?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        anyhow::bail!(
            "{}",
            resp["error"].as_str().unwrap_or("approval command failed")
        );
    }
    let records = match &resp["approval"] {
        Value::Array(items) => items
            .iter()
            .map(|v| serde_json::from_value(v.clone()))
            .collect::<Result<Vec<ApprovalRecord>, _>>()?,
        Value::Null => Vec::new(),
        other => vec![serde_json::from_value(other.clone())?],
    };
    Ok(Outcome {
        message: resp["message"].as_str().unwrap_or_default().to_string(),
        records,
    })
}

fn direct(data_dir: &Path, action: ApprovalAction, conn: &Connection<'_>) -> Result<Outcome> {
    let user_store = vledger_server::UserStore::open(&data_dir.join("catalog"))
        .context("Failed to open the user store")?;
    let session = user_store
        .authenticate(&conn.username, &conn.password)
        .map_err(|e| anyhow::anyhow!("Login failed: {e}"))?;
    let actor = Actor::from_session(&session);
    let audit_log = Arc::new(
        vledger_audit::AuditLog::open(data_dir.join("audit").join("audit.log"))
            .context("Failed to open the audit log")?,
    );
    let service = ApprovalService::open(data_dir, audit_log)?;

    match action {
        ApprovalAction::List => {
            let records = service.list_pending(&actor);
            Ok(Outcome {
                message: format!("{} pending approval request(s)", records.len()),
                records,
            })
        }
        ApprovalAction::Show { id } => {
            let record = service
                .get(&actor, id)?
                .with_context(|| format!("Approval request {id} not found"))?;
            Ok(Outcome {
                message: format!("Approval request {id}: {}", record.status),
                records: vec![record],
            })
        }
        ApprovalAction::Approve { id } => {
            let mut store = vledger_ledger::LedgerStore::open(data_dir).context(
                "Failed to open the ledger — if `vledger start` is running, pass \
                 --server 127.0.0.1:5433",
            )?;
            let record = service.approve(&mut store, &actor, id, |_| {})?;
            Ok(Outcome {
                message: decision_message(&record),
                records: vec![record],
            })
        }
        ApprovalAction::Reject { id, reason } => {
            let record = service.reject(&actor, id, &reason)?;
            Ok(Outcome {
                message: format!("Approval request {id} rejected"),
                records: vec![record],
            })
        }
    }
}

fn decision_message(record: &ApprovalRecord) -> String {
    match record.status {
        ApprovalStatus::Approved => format!(
            "Approval request {} approved; {} entr{} posted",
            record.id,
            record.posted.len(),
            if record.posted.len() == 1 { "y" } else { "ies" }
        ),
        ApprovalStatus::Pending | ApprovalStatus::Rejected => format!(
            "Approval recorded for {}; {} more approver(s) needed",
            record.id,
            record.approvals_remaining()
        ),
    }
}

fn print_table(records: &[ApprovalRecord]) {
    if records.is_empty() {
        return;
    }
    println!(
        "{:<36}  {:<10}  {:<16}  {:<6}  {:>14}  DESCRIPTION",
        "ID", "KIND", "REQUESTED BY", "SIGNED", "AMOUNT"
    );
    for r in records {
        let requester = if r.agent.is_some() {
            format!("{} (agent)", r.requested_by)
        } else {
            r.requested_by.clone()
        };
        println!(
            "{:<36}  {:<10}  {:<16}  {:<6}  {:>14}  {}",
            r.id,
            r.kind.name(),
            requester,
            format!("{}/{}", r.approvals.len(), r.required_approvals),
            format!("{} {}", r.amount_sum(), r.currency()),
            r.entries.first().map_or("", |e| e.description.as_str()),
        );
    }
}

fn print_record(r: &ApprovalRecord) {
    println!("── Approval request {} ──", r.id);
    println!("  Status       : {}", r.status);
    println!("  Kind         : {}", r.kind.name());
    if let vledger_foureyes::RequestKind::Correction {
        original_sequence,
        original_entry_id,
        reason,
    } = &r.kind
    {
        println!("  Corrects     : entry #{original_sequence} ({original_entry_id}), not modified");
        println!("  Reason       : {reason}");
    }
    println!("  Requested by : {}", r.requested_by);
    if let Some(agent) = &r.agent {
        println!(
            "  Agent        : {} (session {})",
            agent.client_name, agent.session_id
        );
    }
    println!("  Submitted    : {}", r.submitted_at);
    println!(
        "  Approvals    : {} of {} — {}",
        r.approvals.len(),
        r.required_approvals,
        r.risk
    );
    for signoff in &r.approvals {
        println!("                 ✓ {} at {}", signoff.approver, signoff.at);
    }
    for (i, e) in r.entries.iter().enumerate() {
        println!(
            "  Entry {}      : Dr {} / Cr {}  {} {} (minor units)  \"{}\"",
            i + 1,
            e.debit_account,
            e.credit_account,
            e.amount,
            e.currency,
            e.description
        );
    }
    if let Some(reason) = &r.reject_reason {
        println!(
            "  Rejected by  : {} — {reason}",
            r.rejected_by.as_deref().unwrap_or("unknown")
        );
    }
    for posted in &r.posted {
        println!(
            "  Posted       : sequence {} (entry {}, chain hash {})",
            posted.sequence, posted.entry_id, posted.chain_hash
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vledger_foureyes::{AgentContext, RequestKind};
    use vledger_ledger::{Account, AccountType, LedgerStore};
    use vledger_server::auth::{Role, UserStore};
    use vledger_sql::planner::EntrySpec;

    const PASSWORD: &str = "approval-cli-test-password";

    /// A data directory with two accounts, three users, and one pending
    /// agent request from alice. Returns the request ID.
    fn data_dir_with_request(dir: &Path) -> Uuid {
        std::fs::create_dir_all(dir.join("wal")).unwrap();
        std::fs::create_dir_all(dir.join("pages")).unwrap();
        let catalog = dir.join("catalog");
        std::fs::create_dir_all(&catalog).unwrap();
        let users = UserStore::open(&catalog).unwrap();
        users
            .create_user("alice", PASSWORD, Role::Operator, None)
            .unwrap();
        users
            .create_user("bob", PASSWORD, Role::Operator, None)
            .unwrap();
        users
            .create_user("rita", PASSWORD, Role::ReadOnly, None)
            .unwrap();

        let mut ledger = LedgerStore::open(dir).unwrap();
        for (code, kind) in [("CASH", AccountType::Asset), ("REV", AccountType::Income)] {
            ledger
                .create_account(Account::new(code, code, kind, "USD", "main"))
                .unwrap();
        }
        let audit =
            Arc::new(vledger_audit::AuditLog::open(dir.join("audit").join("audit.log")).unwrap());
        let service = ApprovalService::open(dir, audit).unwrap();
        let alice = Actor {
            username: "alice".into(),
            role: Role::Operator,
            scope: vledger_sql::scope::AccessScope::Unrestricted,
            agent: None,
        }
        .via_agent(AgentContext {
            session_id: "sess".into(),
            client_name: "agent".into(),
        });
        let entry = EntrySpec {
            description: "Invoice 7".into(),
            debit_account: "CASH".into(),
            credit_account: "REV".into(),
            amount: 1_234,
            currency: "USD".into(),
            external_ref: None,
            idempotency_key: None,
            domain: "main".into(),
            metadata: None,
        };
        service
            .prepare(
                &mut ledger,
                &alice,
                RequestKind::Entry,
                vec![entry],
                "inv-7",
            )
            .unwrap()
            .record
            .id
    }

    fn conn(user: &str) -> Connection<'static> {
        Connection {
            username: user.into(),
            password: PASSWORD.into(),
            server: None,
            ca_cert: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_second_person_approves_and_the_entry_posts() {
        let dir = tempfile::TempDir::new().unwrap();
        let id = data_dir_with_request(dir.path());

        let listed = direct(dir.path(), ApprovalAction::List, &conn("bob")).unwrap();
        assert_eq!(listed.records.len(), 1);

        let outcome = direct(dir.path(), ApprovalAction::Approve { id }, &conn("bob")).unwrap();
        assert!(outcome.message.contains("approved"), "{}", outcome.message);
        let ledger = LedgerStore::open(dir.path()).unwrap();
        let entry = ledger
            .get_entry_by_sequence(outcome.records[0].posted[0].sequence)
            .unwrap();
        assert_eq!(entry.approved_by.as_deref(), Some("bob"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_requester_and_read_only_users_are_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let id = data_dir_with_request(dir.path());
        for user in ["alice", "rita"] {
            let approve = direct(dir.path(), ApprovalAction::Approve { id }, &conn(user));
            assert!(approve.is_err(), "{user} must not approve");
            let reject = direct(
                dir.path(),
                ApprovalAction::Reject {
                    id,
                    reason: "no".into(),
                },
                &conn(user),
            );
            assert!(reject.is_err(), "{user} must not reject");
        }
        let ledger = LedgerStore::open(dir.path()).unwrap();
        assert_eq!(ledger.entry_count(), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_password_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        data_dir_with_request(dir.path());
        let mut bad = conn("bob");
        bad.password = "wrong".into();
        let err = direct(dir.path(), ApprovalAction::List, &bad)
            .err()
            .unwrap();
        assert!(err.to_string().contains("Login failed"), "{err}");
    }
}
