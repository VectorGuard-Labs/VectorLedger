//! Behaviour tests for the single-entry and evidence MCP tools:
//! `verify_entry`, `get_entry_status`, `get_inclusion_proof`,
//! `run_compliance_check`, and `query_audit_log`.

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
    assert_eq!(tools.len(), 21, "expected 21 tools");
    for (name, required) in [
        ("verify_entry", vec!["sequence"]),
        ("get_entry_status", vec!["sequence"]),
        (
            "get_inclusion_proof",
            vec!["sequence", "from_seq", "to_seq"],
        ),
        ("run_compliance_check", vec!["standard"]),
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
