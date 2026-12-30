//! Tenant matrix regression test for the MCP direct-mode tool surface.
//!
//! Most MCP tools run SQL through `Executor`; `get_inclusion_proof`,
//! `run_compliance_check`, and `query_audit_log` read the ledger or the data
//! directory directly. These tests prove a domain-restricted session cannot
//! read or write another tenant's data through either path.

use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};
use tempfile::TempDir;

use vledger_ledger::{Account, AccountType, Amount, JournalEntryBuilder, LedgerStore};
use vledger_mcp::tools::dispatch_tool;
use vledger_server::auth::{Role, Session};

fn setup() -> (TempDir, Arc<RwLock<LedgerStore>>) {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("wal")).unwrap();
    std::fs::create_dir_all(dir.path().join("pages")).unwrap();
    let mut store = LedgerStore::open(dir.path()).unwrap();

    for (prefix, domain) in [("A", "tenant-a"), ("B", "tenant-b")] {
        let dr = store
            .create_account(Account::new(
                format!("{prefix}_DR"),
                "Debit",
                AccountType::Asset,
                "USD",
                domain,
            ))
            .unwrap();
        let cr = store
            .create_account(Account::new(
                format!("{prefix}_CR"),
                "Credit",
                AccountType::Income,
                "USD",
                domain,
            ))
            .unwrap();
        let amount = Amount::new(100).unwrap();
        store
            .post_entry(
                JournalEntryBuilder::new(format!("{domain} payment"), domain)
                    .debit(dr, amount, "USD")
                    .credit(cr, amount, "USD")
                    .build(),
            )
            .unwrap();
    }

    (dir, Arc::new(RwLock::new(store)))
}

fn session(username: &str, domain: Option<&str>) -> Session {
    Session {
        username: username.into(),
        role: Role::Operator,
        token: format!("{username}-token"),
        expires_at: SystemTime::now() + Duration::from_secs(3600),
        domain_filter: domain.map(str::to_string),
    }
}

fn text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn call(
    dir: &TempDir,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
    tool: &str,
    args: Value,
) -> Value {
    dispatch_tool(tool, &args, ledger, session, dir.path()).unwrap()
}

fn query(dir: &TempDir, ledger: &Arc<RwLock<LedgerStore>>, session: &Session, sql: &str) -> Value {
    call(dir, ledger, session, "query_ledger", json!({ "sql": sql }))
}

#[test]
fn mcp_tools_only_expose_the_callers_tenant() {
    let (dir, ledger) = setup();
    let alice = session("alice", Some("tenant-a"));

    let result = query(&dir, &ledger, &alice, "SELECT domain FROM ledger");
    let output = text(&result);
    assert!(output.contains("tenant-a"), "own tenant missing: {output}");
    assert!(
        !output.contains("tenant-b"),
        "MCP query leaked another tenant: {output}"
    );

    let result = query(
        &dir,
        &ledger,
        &alice,
        "SELECT * FROM ledger WHERE domain = 'tenant-b'",
    );
    let output = text(&result);
    assert!(
        !output.contains("tenant-b payment"),
        "cross-tenant predicate returned data: {output}"
    );

    let result = query(&dir, &ledger, &alice, "SELECT COUNT(*) FROM ledger");
    assert!(
        text(&result).contains('1'),
        "aggregate must only count own-tenant rows: {}",
        text(&result)
    );
}

#[test]
fn mcp_post_entry_cannot_write_to_another_tenant() {
    let (dir, ledger) = setup();
    let alice = session("alice", Some("tenant-a"));

    let result = dispatch_tool(
        "post_entry",
        &json!({
            "description": "cross tenant write",
            "debit_account": "A_DR",
            "credit_account": "A_CR",
            "amount": 100,
            "currency": "USD",
            "domain": "tenant-b",
        }),
        &ledger,
        &alice,
        dir.path(),
    )
    .unwrap();

    assert_eq!(
        result["isError"],
        Value::Bool(true),
        "cross-tenant MCP write must fail: {}",
        text(&result)
    );

    // The rejected write must not have created a tenant-b entry.
    let bob = session("bob", Some("tenant-b"));
    let result = query(&dir, &ledger, &bob, "SELECT COUNT(*) FROM ledger");
    assert!(
        text(&result).contains('1'),
        "tenant-b must still have exactly its seeded entry: {}",
        text(&result)
    );
}

/// Entry 1 belongs to tenant-a and entry 2 to tenant-b (see `setup`).
#[test]
fn single_entry_tools_hide_other_tenants_entries() {
    let (dir, ledger) = setup();
    let alice = session("alice", Some("tenant-a"));

    for tool in ["verify_entry", "get_entry_status"] {
        let own = call(&dir, &ledger, &alice, tool, json!({ "sequence": 1 }));
        assert_eq!(
            own["isError"],
            Value::Bool(false),
            "{tool} own entry: {}",
            text(&own)
        );

        let other = call(&dir, &ledger, &alice, tool, json!({ "sequence": 2 }));
        assert_eq!(
            other["isError"],
            Value::Bool(true),
            "{tool} must hide entry 2"
        );
        assert!(
            !text(&other).contains("tenant-b"),
            "{tool} leaked another tenant: {}",
            text(&other)
        );
    }

    let proof = call(
        &dir,
        &ledger,
        &alice,
        "get_inclusion_proof",
        json!({ "sequence": 2, "from_seq": 1, "to_seq": 2 }),
    );
    assert_eq!(
        proof["isError"],
        Value::Bool(true),
        "proof for entry 2 must be refused"
    );
    assert!(text(&proof).contains("not found"), "{}", text(&proof));
}

#[test]
fn evidence_tools_refuse_domain_restricted_sessions() {
    let (dir, ledger) = setup();
    let mut alice = session("alice", Some("tenant-a"));
    alice.role = Role::Auditor;

    for (tool, args) in [
        ("query_audit_log", json!({})),
        ("run_compliance_check", json!({ "standard": "soc2" })),
    ] {
        let result = call(&dir, &ledger, &alice, tool, args);
        assert_eq!(result["isError"], Value::Bool(true), "{tool}");
        assert!(
            text(&result).contains("restricted to domain 'tenant-a'"),
            "{tool}: {}",
            text(&result)
        );
    }
}
