//! Behaviour tests for the single-entry and evidence MCP tools:
//! `verify_entry`, `get_entry_status`, `get_inclusion_proof`,
//! `reconcile_account`, `explain_balance`, `summarize_period`, `audit_report`,
//! `find_policy_violations`, `investigate_entry`, `create_checkpoint`,
//! `verify_checkpoint`, `run_compliance_check`, and `query_audit_log`.

use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};
use tempfile::TempDir;

use vledger_audit::{AuditEventKind, AuditLog};
use vledger_ledger::{Account, AccountType, Amount, JournalEntryBuilder, LedgerStore};
use vledger_mcp::tools::dispatch_tool;
use vledger_server::auth::{Role, Session};

/// A ledger with `entries` posted entries, sequences 1..=entries.
fn ledger_with_entries(entries: u64) -> (TempDir, Arc<RwLock<LedgerStore>>) {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("wal")).unwrap();
    std::fs::create_dir_all(dir.path().join("pages")).unwrap();
    let mut store = LedgerStore::open(dir.path()).unwrap();
    let cash = store
        .create_account(Account::new(
            "CASH",
            "Cash",
            AccountType::Asset,
            "USD",
            "main",
        ))
        .unwrap();
    let revenue = store
        .create_account(Account::new(
            "REV",
            "Revenue",
            AccountType::Income,
            "USD",
            "main",
        ))
        .unwrap();
    for n in 1..=entries {
        let amount = Amount::new(i64::try_from(n * 100).unwrap()).unwrap();
        store
            .post_entry(
                JournalEntryBuilder::new(format!("payment {n}"), "main")
                    .debit(cash, amount, "USD")
                    .credit(revenue, amount, "USD")
                    .build(),
            )
            .unwrap();
    }
    (dir, Arc::new(RwLock::new(store)))
}

fn session(role: Role) -> Session {
    Session {
        username: "tester".into(),
        role,
        token: "test-token".into(),
        expires_at: SystemTime::now() + Duration::from_secs(3600),
        domain_filter: None,
    }
}

fn call(
    dir: &TempDir,
    ledger: &Arc<RwLock<LedgerStore>>,
    role: Role,
    tool: &str,
    args: Value,
) -> Value {
    dispatch_tool(tool, &args, ledger, &session(role), dir.path()).unwrap()
}

fn text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn is_error(result: &Value) -> bool {
    result["isError"] == Value::Bool(true)
}

// ── verify_entry ──────────────────────────────────────────────────────────────

#[test]
fn verify_entry_reports_intact_first_and_later_entries() {
    let (dir, ledger) = ledger_with_entries(3);

    let first = call(
        &dir,
        &ledger,
        Role::Auditor,
        "verify_entry",
        json!({ "sequence": 1 }),
    );
    assert!(!is_error(&first), "{}", text(&first));
    assert!(text(&first).contains("VALID"), "{}", text(&first));
    assert!(text(&first).contains("genesis hash"), "{}", text(&first));

    let third = call(
        &dir,
        &ledger,
        Role::Auditor,
        "verify_entry",
        json!({ "sequence": 3 }),
    );
    assert!(!is_error(&third), "{}", text(&third));
    assert!(
        text(&third).contains("chain_hash of #2"),
        "{}",
        text(&third)
    );
    assert!(
        text(&third).contains("correctly linked"),
        "{}",
        text(&third)
    );
}

#[test]
fn verify_entry_rejects_missing_zero_and_unknown_sequences() {
    let (dir, ledger) = ledger_with_entries(1);

    let missing = call(
        &dir,
        &ledger,
        Role::Auditor,
        "verify_entry",
        json!({ "sequence": 99 }),
    );
    assert!(is_error(&missing));
    assert!(text(&missing).contains("not found"), "{}", text(&missing));

    for args in [
        json!({}),
        json!({ "sequence": 0 }),
        json!({ "sequence": "1" }),
    ] {
        let err = dispatch_tool(
            "verify_entry",
            &args,
            &ledger,
            &session(Role::Auditor),
            dir.path(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("sequence"), "{args}: {err}");
    }
}

// ── get_entry_status ──────────────────────────────────────────────────────────

#[test]
fn get_entry_status_shows_effective_status_and_approval() {
    let (dir, ledger) = ledger_with_entries(1);

    let result = call(
        &dir,
        &ledger,
        Role::ReadOnly,
        "get_entry_status",
        json!({ "sequence": 1 }),
    );
    assert!(!is_error(&result), "{}", text(&result));
    let output = text(&result);
    assert!(output.contains("Effective status: Posted"), "{output}");
    assert!(output.contains("payment 1"), "{output}");
    assert!(output.contains("Approved by: none recorded"), "{output}");
}

#[test]
fn get_entry_status_links_a_reversed_entry_to_its_reversal() {
    let (dir, ledger) = ledger_with_entries(1);
    let original = ledger.read().unwrap().get_entry_by_sequence(1).unwrap();
    ledger
        .write()
        .unwrap()
        .reverse_entry(original.id, "reversal of 1", "main")
        .unwrap();

    let result = call(
        &dir,
        &ledger,
        Role::ReadOnly,
        "get_entry_status",
        json!({ "sequence": 1 }),
    );
    let output = text(&result);
    assert!(output.contains("Effective status: Reversed"), "{output}");
    assert!(output.contains("Reversed by entry:"), "{output}");

    let reversal = call(
        &dir,
        &ledger,
        Role::ReadOnly,
        "get_entry_status",
        json!({ "sequence": 2 }),
    );
    assert!(
        text(&reversal).contains(&format!("This entry reverses: {}", original.id)),
        "{}",
        text(&reversal)
    );
}

// ── get_inclusion_proof ───────────────────────────────────────────────────────

fn proof_package(result: &Value) -> Value {
    let output = text(result);
    let start = output.find('{').expect("proof JSON in output");
    serde_json::from_str(&output[start..]).unwrap()
}

#[test]
fn inclusion_proof_resolves_to_the_merkle_root_of_the_same_range() {
    let (dir, ledger) = ledger_with_entries(5);
    let root_result = call(
        &dir,
        &ledger,
        Role::Auditor,
        "merkle_root",
        json!({ "from_seq": 1, "to_seq": 5 }),
    );

    for sequence in 1..=5 {
        let result = call(
            &dir,
            &ledger,
            Role::Auditor,
            "get_inclusion_proof",
            json!({ "sequence": sequence, "from_seq": 1, "to_seq": 5 }),
        );
        assert!(!is_error(&result), "{}", text(&result));
        let package = proof_package(&result);
        let root = package["merkle_root"].as_str().unwrap();
        assert!(
            text(&root_result).contains(root),
            "proof root {root} must equal merkle_root output: {}",
            text(&root_result)
        );
        assert_eq!(package["leaf_index"], json!(sequence - 1));
        assert_eq!(package["leaf_count"], json!(5));
    }
}

#[test]
fn inclusion_proof_path_verifies_independently() {
    use vledger_crypto::hash::{hash_leaf, hash_node};

    let (dir, ledger) = ledger_with_entries(4);
    let result = call(
        &dir,
        &ledger,
        Role::Auditor,
        "get_inclusion_proof",
        json!({ "sequence": 3, "from_seq": 1, "to_seq": 4 }),
    );
    let package = proof_package(&result);

    let decode = |v: &Value| -> [u8; 32] {
        hex::decode(v.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let mut current = hash_leaf(&decode(&package["content_hash"]));
    for step in package["path"].as_array().unwrap() {
        let sibling = decode(&step["sibling"]);
        current = if step["sibling_is_left"].as_bool().unwrap() {
            hash_node(&sibling, &current)
        } else {
            hash_node(&current, &sibling)
        };
    }
    assert_eq!(
        hex::encode(current),
        package["merkle_root"].as_str().unwrap()
    );
}

#[test]
fn inclusion_proof_rejects_sequences_outside_the_range() {
    let (dir, ledger) = ledger_with_entries(3);
    let result = call(
        &dir,
        &ledger,
        Role::Auditor,
        "get_inclusion_proof",
        json!({ "sequence": 3, "from_seq": 1, "to_seq": 2 }),
    );
    assert!(is_error(&result));
    assert!(
        text(&result).contains("must lie within"),
        "{}",
        text(&result)
    );

    let missing = call(
        &dir,
        &ledger,
        Role::Auditor,
        "get_inclusion_proof",
        json!({ "sequence": 50, "from_seq": 40, "to_seq": 60 }),
    );
    assert!(is_error(&missing));
    assert!(text(&missing).contains("not found"), "{}", text(&missing));
}

// ── run_compliance_check ──────────────────────────────────────────────────────

#[test]
fn compliance_check_requires_admin_or_auditor() {
    let (dir, ledger) = ledger_with_entries(1);
    for role in [Role::Operator, Role::ReadOnly] {
        let result = call(
            &dir,
            &ledger,
            role,
            "run_compliance_check",
            json!({ "standard": "soc2" }),
        );
        assert!(is_error(&result), "{role}");
        assert!(
            text(&result).contains("admin or auditor"),
            "{}",
            text(&result)
        );
    }
}

#[test]
fn compliance_check_requires_the_compliance_license_feature() {
    let (dir, ledger) = ledger_with_entries(1);
    let result = call(
        &dir,
        &ledger,
        Role::Auditor,
        "run_compliance_check",
        json!({ "standard": "soc2" }),
    );
    assert!(is_error(&result));
    assert!(text(&result).contains("not licensed"), "{}", text(&result));
}

// ── query_audit_log ───────────────────────────────────────────────────────────

fn write_audit_events(dir: &TempDir) -> std::path::PathBuf {
    let path = dir.path().join("audit").join("audit.log");
    let log = AuditLog::open(&path).unwrap();
    log.append(AuditEventKind::ServerStarted {
        bind_addr: "127.0.0.1:5433".into(),
        version: "test".into(),
    })
    .unwrap();
    for n in 0..3 {
        log.append(AuditEventKind::QueryExecuted {
            sql: format!("SELECT {n}"),
            caller_id: "auditor".into(),
            rows_affected: 1,
            duration_ms: 1,
        })
        .unwrap();
    }
    path
}

#[test]
fn audit_log_returns_recent_events_and_verifies_the_chain() {
    let (dir, ledger) = ledger_with_entries(1);
    write_audit_events(&dir);

    let result = call(&dir, &ledger, Role::Auditor, "query_audit_log", json!({}));
    assert!(!is_error(&result), "{}", text(&result));
    let output = text(&result);
    assert!(output.contains("4 matching events"), "{output}");
    assert!(output.contains("Audit chain: INTACT"), "{output}");
    assert!(
        output.contains("last 30 days"),
        "free tier cap must be reported: {output}"
    );

    let filtered = call(
        &dir,
        &ledger,
        Role::Admin,
        "query_audit_log",
        json!({ "event_type": "query_executed", "limit": 2 }),
    );
    let output = text(&filtered);
    assert!(
        output.contains("3 matching events (showing the most recent 2)"),
        "{output}"
    );
    assert!(
        output.contains("SELECT 2"),
        "most recent event must be kept: {output}"
    );
    assert!(
        !output.contains("SELECT 0"),
        "oldest event must be dropped: {output}"
    );
    assert!(!output.contains("server_started"), "{output}");
}

#[test]
fn audit_log_detects_a_tampered_event() {
    let (dir, ledger) = ledger_with_entries(1);
    let path = write_audit_events(&dir);
    let original = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, original.replace("SELECT 1", "SELECT 9")).unwrap();

    let result = call(&dir, &ledger, Role::Auditor, "query_audit_log", json!({}));
    assert!(is_error(&result));
    assert!(
        text(&result).contains("Audit chain: BROKEN"),
        "{}",
        text(&result)
    );
}

#[test]
fn audit_log_rejects_bad_arguments_and_unprivileged_roles() {
    let (dir, ledger) = ledger_with_entries(1);

    let missing = call(&dir, &ledger, Role::Auditor, "query_audit_log", json!({}));
    assert!(is_error(&missing));
    assert!(
        text(&missing).contains("Audit log not found"),
        "{}",
        text(&missing)
    );

    write_audit_events(&dir);
    let operator = call(&dir, &ledger, Role::Operator, "query_audit_log", json!({}));
    assert!(
        text(&operator).contains("admin or auditor"),
        "{}",
        text(&operator)
    );

    let bad_type = call(
        &dir,
        &ledger,
        Role::Auditor,
        "query_audit_log",
        json!({ "event_type": "nope" }),
    );
    assert!(
        text(&bad_type).contains("Unknown event_type"),
        "{}",
        text(&bad_type)
    );

    let zero = call(
        &dir,
        &ledger,
        Role::Auditor,
        "query_audit_log",
        json!({ "limit": 0 }),
    );
    assert!(text(&zero).contains("at least 1"), "{}", text(&zero));

    let err = dispatch_tool(
        "query_audit_log",
        &json!({ "from": "yesterday" }),
        &ledger,
        &session(Role::Auditor),
        dir.path(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("YYYY-MM-DD"), "{err}");
}

// ── Tool registry ─────────────────────────────────────────────────────────────

#[test]
fn new_tools_are_advertised_with_required_fields() {
    let tools = vledger_mcp::tool_list();
    let tools = tools["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 24, "expected 24 tools");
    for (name, required) in [
        ("verify_entry", vec!["sequence"]),
        ("get_entry_status", vec!["sequence"]),
        (
            "get_inclusion_proof",
            vec!["sequence", "from_seq", "to_seq"],
        ),
        ("run_compliance_check", vec!["standard"]),
        ("investigate_entry", vec!["sequence"]),
        ("get_approval_status", vec!["id"]),
        (
            "request_correction",
            vec!["sequence", "correct_amount_minor_units", "reason"],
        ),
    ] {
        let tool = tools
            .iter()
            .find(|t| t["name"] == name)
            .unwrap_or_else(|| panic!("{name}"));
        assert_eq!(tool["inputSchema"]["required"], json!(required), "{name}");
    }
    assert!(tools.iter().any(|t| t["name"] == "query_audit_log"));
}

// ── reconcile_account / explain_balance ───────────────────────────────────────

#[test]
fn reconcile_account_recomputes_from_the_journal() {
    let (dir, ledger) = ledger_with_entries(3);
    let result = call(
        &dir,
        &ledger,
        Role::Auditor,
        "reconcile_account",
        json!({ "account": "CASH" }),
    );
    let body = text(&result);
    assert_eq!(result["isError"], false, "{body}");
    assert!(body.starts_with("Status: VERIFIED"), "{body}");
    assert!(body.contains("| Total debits | USD 6.00 |"), "{body}");
    assert!(body.contains("| Total credits | USD 0.00 |"), "{body}");
    assert!(body.contains("| Discrepancy | USD 0.00 |"), "{body}");
}

#[test]
fn reconcile_account_reports_an_overdraft_as_allowed() {
    let (dir, ledger) = ledger_with_entries(1);
    {
        let mut store = ledger.write().unwrap();
        let cash = store.all_accounts().find(|a| a.code == "CASH").unwrap().id;
        let revenue = store.all_accounts().find(|a| a.code == "REV").unwrap().id;
        let amount = Amount::new(500).unwrap();
        store
            .post_entry(
                JournalEntryBuilder::new("withdrawal", "main")
                    .debit(revenue, amount, "USD")
                    .credit(cash, amount, "USD")
                    .build(),
            )
            .unwrap();
    }
    let body = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "reconcile_account",
        json!({ "account": "CASH" }),
    ));
    assert!(body.starts_with("Status: VERIFIED"), "{body}");
    assert!(body.contains("| Running balance | USD -4.00 |"), "{body}");
    assert!(body.contains("overdrawn"), "{body}");
}

#[test]
fn reconcile_account_follows_tenant_scope() {
    let (dir, ledger) = ledger_with_entries(1);
    let mut restricted = session(Role::Auditor);
    restricted.domain_filter = Some("other".into());
    let result = dispatch_tool(
        "reconcile_account",
        &json!({ "account": "CASH" }),
        &ledger,
        &restricted,
        dir.path(),
    )
    .unwrap();
    assert_eq!(result["isError"], true);
    assert!(text(&result).contains("not found"), "{}", text(&result));
}

#[test]
fn explain_balance_lists_recent_lines() {
    let (dir, ledger) = ledger_with_entries(5);
    let body = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "explain_balance",
        json!({ "account": "CASH", "limit": 2 }),
    ));
    assert!(body.contains("Total debits:  USD 15.00"), "{body}");
    assert!(body.contains("Most recent 2 lines"), "{body}");
    assert!(body.contains("| 4 |") && body.contains("| 5 |"), "{body}");
    assert!(!body.contains("| 3 |"), "{body}");
}

#[test]
fn explain_balance_rejects_a_zero_limit() {
    let (dir, ledger) = ledger_with_entries(1);
    let result = dispatch_tool(
        "explain_balance",
        &json!({ "account": "CASH", "limit": 0 }),
        &ledger,
        &session(Role::Auditor),
        dir.path(),
    );
    assert!(result.is_err());
}

// ── summarize_period / audit_report / find_policy_violations ─────────────────

/// The whole of time, so the fixture's entries (effective now) are included.
fn all_time() -> Value {
    json!({ "from": "2000-01-01", "to": "2999-12-31" })
}

#[test]
fn summarize_period_counts_posted_entries() {
    let (dir, ledger) = ledger_with_entries(3);
    let result = call(&dir, &ledger, Role::Auditor, "summarize_period", all_time());
    let body = text(&result);
    assert_eq!(result["isError"], false, "{body}");
    assert!(body.starts_with("Status: VERIFIED"), "{body}");
    assert!(body.contains("| Posted | 3 |"), "{body}");
    assert!(body.contains("- USD 6.00"), "{body}");
    assert!(body.contains("sequences 1–3"), "{body}");
}

#[test]
fn audit_report_includes_merkle_root_and_sample() {
    let (dir, ledger) = ledger_with_entries(2);
    let mut args = all_time();
    args["tenant"] = json!("Pacific West Bank");
    let body = text(&call(&dir, &ledger, Role::Auditor, "audit_report", args));
    assert!(body.contains("Tenant: Pacific West Bank"), "{body}");
    assert!(body.contains("Merkle root over sequences 1–2:"), "{body}");
    assert!(
        body.contains("Hash chain over the whole ledger: VERIFIED"),
        "{body}"
    );
    assert!(body.contains("| 2 | Posted |"), "{body}");
}

#[test]
fn period_tools_reject_malformed_or_injected_dates() {
    let (dir, ledger) = ledger_with_entries(1);
    for bad in ["2026-01-01' OR '1'='1", "2026/01/01", "yesterday"] {
        let args = json!({ "from": bad, "to": "2026-12-31" });
        for tool in ["summarize_period", "audit_report"] {
            assert!(
                dispatch_tool(tool, &args, &ledger, &session(Role::Auditor), dir.path()).is_err(),
                "{tool} accepted {bad:?}"
            );
        }
    }
}

#[test]
fn find_policy_violations_reports_missing_references() {
    // None of the fixture's entries has an external_ref.
    let (dir, ledger) = ledger_with_entries(3);
    let body = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "find_policy_violations",
        json!({}),
    ));
    assert!(
        body.starts_with("Status: EXCEPTION — 3 policy findings"),
        "{body}"
    );
    assert!(body.contains("Posted without an external_ref: 3"), "{body}");
    assert!(body.contains("checked all 3 entries"), "{body}");
}

#[test]
fn find_policy_violations_flags_large_lines() {
    let (dir, ledger) = ledger_with_entries(3);
    let body = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "find_policy_violations",
        json!({
            "large_amount_threshold_minor_units": 250,
            "check_missing_external_ref": false
        }),
    ));
    assert!(body.contains("Line above 250 minor units: 1"), "{body}");
    assert!(body.contains("USD 3.00"), "{body}");
    assert!(
        body.contains("Posted without an external_ref: not checked"),
        "{body}"
    );
}

// ── investigate_entry / create_checkpoint / verify_checkpoint ────────────────

/// `ledger_with_entries` plus a database signing key, so checkpoints work.
fn signed_ledger(entries: u64) -> (TempDir, Arc<RwLock<LedgerStore>>) {
    let (dir, ledger) = ledger_with_entries(entries);
    drop(ledger);
    let keys = dir.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::write(
        keys.join("db_signing_key.hex"),
        hex::encode(vledger_crypto::sign::DbSigningKey::generate().to_bytes()),
    )
    .unwrap();
    let store = LedgerStore::open(dir.path()).unwrap();
    (dir, Arc::new(RwLock::new(store)))
}

#[test]
fn investigate_entry_returns_labelled_findings() {
    let (dir, ledger) = ledger_with_entries(4);
    let result = call(
        &dir,
        &ledger,
        Role::Auditor,
        "investigate_entry",
        json!({ "sequence": 2 }),
    );
    let body = text(&result);
    assert_eq!(result["isError"], false, "{body}");
    assert!(body.starts_with("Status: VERIFIED"), "{body}");
    for section in ["### Verified", "### Unverified", "### Informational"] {
        assert!(body.contains(section), "{section}: {body}");
    }
    assert!(!body.contains("### Exceptions"), "{body}");
    assert!(body.contains("| Reconciliation of CASH |"), "{body}");
    assert!(body.contains("| Merkle inclusion |"), "{body}");
    assert!(body.contains("| External anchor |"), "{body}");
}

#[test]
fn checkpoint_round_trip_through_tools() {
    let (dir, ledger) = signed_ledger(2);
    let created = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "create_checkpoint",
        json!({}),
    ));
    let json_start = created.find('{').unwrap();
    let checkpoint: Value = serde_json::from_str(&created[json_start..]).unwrap();
    let pubkey = checkpoint["signing_pubkey"].as_str().unwrap().to_string();

    let verified = call(
        &dir,
        &ledger,
        Role::Auditor,
        "verify_checkpoint",
        json!({ "checkpoint": checkpoint, "trusted_pubkey": pubkey }),
    );
    let body = text(&verified);
    assert_eq!(verified["isError"], false, "{body}");
    assert!(body.starts_with("Status: VERIFIED"), "{body}");
    assert!(body.contains("Signed by the trusted key: yes"), "{body}");

    // The same checkpoint passed as a JSON string, and through investigate_entry.
    let body = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "investigate_entry",
        json!({ "sequence": 1, "checkpoint": checkpoint.to_string(), "trusted_pubkey": pubkey }),
    ));
    assert!(body.contains("| External anchor (checkpoint) |"), "{body}");
    assert!(body.contains("still extends the checkpoint"), "{body}");

    let mut edited = checkpoint.clone();
    edited["sequence"] = json!(1);
    let rejected = call(
        &dir,
        &ledger,
        Role::Auditor,
        "verify_checkpoint",
        json!({ "checkpoint": edited }),
    );
    assert_eq!(rejected["isError"], true);
    assert!(
        text(&rejected).contains("Signature valid: NO"),
        "{}",
        text(&rejected)
    );
}

#[test]
fn checkpoint_tools_refuse_operators_and_bad_input() {
    let (dir, ledger) = signed_ledger(1);
    let refused = call(
        &dir,
        &ledger,
        Role::Operator,
        "create_checkpoint",
        json!({}),
    );
    assert_eq!(refused["isError"], true);
    assert!(
        text(&refused).contains("admin or auditor"),
        "{}",
        text(&refused)
    );
    let malformed = dispatch_tool(
        "verify_checkpoint",
        &json!({ "stored_checkpoint": true }),
        &ledger,
        &session(Role::Auditor),
        dir.path(),
    );
    assert!(malformed.is_err());
    let garbage = dispatch_tool(
        "verify_checkpoint",
        &json!({ "checkpoint": "not json" }),
        &ledger,
        &session(Role::Auditor),
        dir.path(),
    );
    assert!(garbage.is_err());
}

#[test]
fn stored_checkpoints_need_no_copied_hashes() {
    let (dir, ledger) = signed_ledger(3);
    let none = call(&dir, &ledger, Role::Auditor, "verify_checkpoint", json!({}));
    assert_eq!(none["isError"], true);
    assert!(
        text(&none).contains("No checkpoints are stored"),
        "{}",
        text(&none)
    );

    call(&dir, &ledger, Role::Auditor, "create_checkpoint", json!({}));
    let latest = call(&dir, &ledger, Role::Auditor, "verify_checkpoint", json!({}));
    let body = text(&latest);
    assert_eq!(latest["isError"], false, "{body}");
    assert!(body.contains("Source: stored on this server"), "{body}");

    let by_number = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "verify_checkpoint",
        json!({ "stored_checkpoint": 3 }),
    ));
    assert!(by_number.starts_with("Status: VERIFIED"), "{by_number}");

    let report = text(&call(
        &dir,
        &ledger,
        Role::Auditor,
        "investigate_entry",
        json!({ "sequence": 2, "stored_checkpoint": "latest" }),
    ));
    assert!(
        report.contains("| Consistency with stored checkpoint |"),
        "{report}"
    );
    assert!(report.contains("### Unverified"), "{report}");
    assert!(
        report.contains("compare it with their off-system copy"),
        "{report}"
    );
}
