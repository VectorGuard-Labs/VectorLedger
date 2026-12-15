//! Cross-crate integration test for the storage stack.
//!
//! Exercises the pieces a real deployment composes — pages, WAL, ledger,
//! audit chain and SQL executor — across a clean shutdown and restart.  Unit
//! tests cover each crate in isolation; this test proves they agree on the
//! on-disk format and that tenant scoping survives recovery.

use std::path::Path;

use tempfile::TempDir;
use vledger_ledger::LedgerStore;
use vledger_sql::executor::{Executor, ReadExecutor};
use vledger_sql::parser::parse_one;
use vledger_sql::planner::LogicalPlanBuilder;
use vledger_sql::result::QueryResult;
use vledger_sql::AccessScope;

fn setup() -> TempDir {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("wal")).unwrap();
    std::fs::create_dir_all(dir.path().join("pages")).unwrap();
    dir
}

fn run(store: &mut LedgerStore, sql: &str) -> QueryResult {
    let plan = LogicalPlanBuilder::plan(parse_one(sql).expect("parse")).expect("plan");
    Executor::new(store).execute(plan).expect("execute")
}

fn read(store: &LedgerStore, sql: &str, scope: AccessScope) -> QueryResult {
    let plan = LogicalPlanBuilder::plan(parse_one(sql).expect("parse")).expect("plan");
    ReadExecutor::new(store)
        .with_scope(scope)
        .execute(plan)
        .expect("execute")
}

fn seed_tenant(store: &mut LedgerStore, prefix: &str, domain: &str) {
    run(
        store,
        &format!(
            "INSERT INTO accounts (code, name, account_type, currency, domain) \
             VALUES ('{prefix}_DR', 'Debit', 'Asset', 'USD', '{domain}')"
        ),
    );
    run(
        store,
        &format!(
            "INSERT INTO accounts (code, name, account_type, currency, domain) \
             VALUES ('{prefix}_CR', 'Credit', 'Income', 'USD', '{domain}')"
        ),
    );
    run(
        store,
        &format!(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, domain) \
             VALUES ('{domain} payment', '{prefix}_DR', '{prefix}_CR', 1000, 'USD', '{domain}')"
        ),
    );
}

fn as_i128(value: &vledger_sql::result::Value) -> i128 {
    match value {
        vledger_sql::result::Value::Int(n) => i128::from(*n),
        vledger_sql::result::Value::BigInt(n) => *n,
        other => panic!("unexpected numeric value: {other:?}"),
    }
}

fn count(store: &LedgerStore, scope: AccessScope) -> i128 {
    let result = read(store, "SELECT COUNT(*) FROM ledger", scope);
    as_i128(&result.rows[0].values[0])
}

fn open(dir: &Path) -> LedgerStore {
    LedgerStore::open(dir).unwrap()
}

#[test]
fn stack_preserves_entries_and_chain_across_restart() {
    let dir = setup();

    let mut store = open(dir.path());
    seed_tenant(&mut store, "A", "tenant-a");
    seed_tenant(&mut store, "B", "tenant-b");
    store.verify_chain_integrity().unwrap();
    assert_eq!(count(&store, AccessScope::Unrestricted), 2);

    // Drop releases the data-directory lock and flushes the WAL tail.
    drop(store);

    let mut store = open(dir.path());

    // The audit chain must replay cleanly, and the entries must still be
    // readable through the SQL layer.
    store.verify_chain_integrity().unwrap();
    assert_eq!(count(&store, AccessScope::Unrestricted), 2);
    assert_eq!(count(&store, AccessScope::domain("tenant-a")), 1);
    assert_eq!(count(&store, AccessScope::domain("tenant-b")), 1);

    // Sequences keep increasing after recovery instead of restarting.
    let next = run(
        &mut store,
        "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, domain) \
         VALUES ('after restart', 'A_DR', 'A_CR', 250, 'USD', 'tenant-a')",
    );
    let sequence = next.entry_sequence.expect("INSERT must report a sequence");
    assert!(
        sequence >= 3,
        "sequence must continue after restart, got {sequence}"
    );

    store.verify_chain_integrity().unwrap();
    assert_eq!(count(&store, AccessScope::domain("tenant-a")), 2);
    assert_eq!(count(&store, AccessScope::Unrestricted), 3);
}

#[test]
fn tenant_scope_is_enforced_by_the_sql_layer_not_the_caller() {
    let dir = setup();
    let mut store = open(dir.path());
    seed_tenant(&mut store, "A", "tenant-a");
    seed_tenant(&mut store, "B", "tenant-b");

    let scoped = AccessScope::domain("tenant-a");

    // An explicit predicate for the other tenant cannot escape the scope.
    let escaped = read(
        &store,
        "SELECT * FROM ledger WHERE domain = 'tenant-b'",
        scoped.clone(),
    );
    assert!(
        escaped.rows.is_empty(),
        "scope must override an explicit cross-tenant predicate"
    );

    // Aggregates are scoped too.
    assert_eq!(count(&store, scoped.clone()), 1);

    // Writes into another tenant are refused.
    let plan = LogicalPlanBuilder::plan(
        parse_one(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, domain) \
             VALUES ('cross tenant', 'A_DR', 'A_CR', 100, 'USD', 'tenant-b')",
        )
        .unwrap(),
    )
    .unwrap();
    let result = Executor::new(&mut store).with_scope(scoped).execute(plan);
    assert!(
        result.is_err(),
        "a scoped executor must not write into another tenant"
    );

    // The rejected write left no trace in either tenant.
    assert_eq!(count(&store, AccessScope::Unrestricted), 2);
}

#[test]
fn balances_reconcile_after_recovery() {
    let dir = setup();
    let mut store = open(dir.path());
    seed_tenant(&mut store, "A", "tenant-a");
    drop(store);

    let store = open(dir.path());
    let rows = read(
        &store,
        "SELECT code, balance FROM accounts WHERE code = 'A_DR'",
        AccessScope::Unrestricted,
    );
    assert_eq!(rows.rows.len(), 1, "account must survive recovery");
    assert_eq!(
        as_i128(&rows.rows[0].values[1]),
        1000,
        "debit balance must be rebuilt from the WAL"
    );
}
