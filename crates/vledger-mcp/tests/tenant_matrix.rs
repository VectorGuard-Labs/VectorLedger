//! Tenant matrix regression test for the MCP direct-mode tool surface.
//!
//! Every MCP tool ultimately runs SQL through `Executor`; this test proves the
//! session's domain filter is applied there too, so an agent session cannot
//! read or write another tenant's data.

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

fn query(ledger: &Arc<RwLock<LedgerStore>>, session: &Session, sql: &str) -> Value {
    dispatch_tool("query_ledger", &json!({ "sql": sql }), ledger, session).unwrap()
}

#[test]
fn mcp_tools_only_expose_the_callers_tenant() {
    let (_dir, ledger) = setup();
    let alice = session("alice", Some("tenant-a"));

    let result = query(&ledger, &alice, "SELECT domain FROM ledger");
    let output = text(&result);
    assert!(output.contains("tenant-a"), "own tenant missing: {output}");
    assert!(
        !output.contains("tenant-b"),
        "MCP query leaked another tenant: {output}"
    );

    let result = query(
        &ledger,
        &alice,
        "SELECT * FROM ledger WHERE domain = 'tenant-b'",
    );
    let output = text(&result);
    assert!(
        !output.contains("tenant-b payment"),
        "cross-tenant predicate returned data: {output}"
    );

    let result = query(&ledger, &alice, "SELECT COUNT(*) FROM ledger");
    assert!(
        text(&result).contains('1'),
        "aggregate must only count own-tenant rows: {}",
        text(&result)
    );
}

#[test]
fn mcp_post_entry_cannot_write_to_another_tenant() {
    let (_dir, ledger) = setup();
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
    let result = query(&ledger, &bob, "SELECT COUNT(*) FROM ledger");
    assert!(
        text(&result).contains('1'),
        "tenant-b must still have exactly its seeded entry: {}",
        text(&result)
    );
}
