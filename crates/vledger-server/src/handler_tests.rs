//! Handler-level tests added during the VectorGuard TestAssure audit.
//!
//! These cover two security-critical behaviours that had **no tests at all**
//! before the audit:
//!
//! * Tenant access scoping (`AccessScope`) — a restricted user must never
//!   observe rows from another domain, regardless of the SQL they send.
//! * `check_plan_privilege` — the per-statement RBAC gate at the handler
//!   layer.
//!
//! The defect tests in this module were originally quarantined with
//! `#[ignore]`; the underlying defects were fixed during the audit and the
//! quarantine was removed.

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use vledger_ledger::{Account, AccountType, Amount, JournalEntryBuilder, LedgerStore};
    use vledger_sql::{
        executor::Executor,
        parser::parse_one,
        planner::{LogicalPlan, LogicalPlanBuilder},
        AccessScope,
    };

    use crate::auth::{check_plan_privilege, Role, Session};

    /// Ledger containing one entry in domain `tenant-a` and one in `tenant-b`.
    fn ledger_with_two_tenants() -> (TempDir, LedgerStore) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        std::fs::create_dir_all(dir.path().join("pages")).unwrap();
        let mut store = LedgerStore::open(dir.path()).unwrap();

        for domain in ["tenant-a", "tenant-b"] {
            let dr = store
                .create_account(Account::new(
                    format!("{domain}-cash"),
                    "Cash",
                    AccountType::Asset,
                    "USD",
                    domain,
                ))
                .unwrap();
            let cr = store
                .create_account(Account::new(
                    format!("{domain}-rev"),
                    "Revenue",
                    AccountType::Income,
                    "USD",
                    domain,
                ))
                .unwrap();
            store
                .post_entry(
                    JournalEntryBuilder::new(format!("{domain} entry"), domain)
                        .debit(dr, Amount::new(1_000).unwrap(), "USD")
                        .credit(cr, Amount::new(1_000).unwrap(), "USD")
                        .build(),
                )
                .unwrap();
        }
        (dir, store)
    }

    fn plan(sql: &str) -> LogicalPlan {
        LogicalPlanBuilder::plan(parse_one(sql).expect("parse")).expect("plan")
    }

    fn row_count(store: &mut LedgerStore, plan: LogicalPlan) -> usize {
        Executor::new(store)
            .execute(plan)
            .expect("execute")
            .rows
            .len()
    }

    fn scoped_rows(store: &mut LedgerStore, plan: LogicalPlan, domain: &str) -> usize {
        Executor::new(store)
            .with_scope(AccessScope::domain(domain))
            .execute(plan)
            .expect("execute")
            .rows
            .len()
    }

    fn scoped_result(
        store: &mut LedgerStore,
        plan: LogicalPlan,
        domain: &str,
    ) -> vledger_sql::result::QueryResult {
        Executor::new(store)
            .with_scope(AccessScope::domain(domain))
            .execute(plan)
            .expect("execute")
    }

    fn session(role: Role) -> Session {
        Session {
            username: "test-user".into(),
            role,
            token: "test-token".into(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
            domain_filter: None,
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Tenant (domain) isolation
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn domain_scope_restricts_an_unfiltered_select() {
        let (_dir, mut store) = ledger_with_two_tenants();
        assert_eq!(
            scoped_rows(&mut store, plan("SELECT * FROM ledger"), "tenant-a"),
            1,
            "unfiltered SELECT must only return the restricted tenant's entry"
        );
    }

    #[test]
    fn domain_scope_applies_to_ledger_lines_scan() {
        let (_dir, mut store) = ledger_with_two_tenants();
        // One journal line pair per entry.
        assert_eq!(
            scoped_rows(&mut store, plan("SELECT * FROM ledger_lines"), "tenant-a"),
            2,
            "ledger_lines scan must be domain-scoped"
        );
    }

    #[test]
    fn domain_scope_cannot_be_bypassed_with_a_status_predicate() {
        let (_dir, mut store) = ledger_with_two_tenants();
        assert_eq!(
            scoped_rows(
                &mut store,
                plan("SELECT * FROM ledger WHERE status = 'Posted'"),
                "tenant-a"
            ),
            1,
            "status predicate must not disable tenant isolation"
        );
    }

    #[test]
    fn domain_scope_cannot_be_bypassed_with_a_sequence_predicate() {
        let (_dir, mut store) = ledger_with_two_tenants();
        assert_eq!(
            scoped_rows(
                &mut store,
                plan("SELECT * FROM ledger WHERE sequence = 2"),
                "tenant-a"
            ),
            0,
            "a tenant-a user must not be able to read tenant-b's sequence 2"
        );
    }

    #[test]
    fn domain_scope_applies_to_aggregate_queries() {
        let (_dir, mut store) = ledger_with_two_tenants();
        let qr = scoped_result(&mut store, plan("SELECT COUNT(*) FROM ledger"), "tenant-a");
        let count = qr.rows.first().and_then(|r| r.values.first()).cloned();
        assert_eq!(
            count,
            Some(vledger_sql::result::Value::BigInt(1)),
            "COUNT(*) must only see the restricted tenant's rows"
        );
    }

    #[test]
    fn domain_scope_survives_a_limit_clause() {
        let (_dir, mut store) = ledger_with_two_tenants();
        assert_eq!(
            scoped_rows(
                &mut store,
                plan("SELECT * FROM ledger LIMIT 10"),
                "tenant-a"
            ),
            1,
            "LIMIT must not disable tenant isolation"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // RBAC at the handler layer (previously zero tests)
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn readonly_role_cannot_post_entries() {
        let plan = plan(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency) \
             VALUES ('x', 'a', 'b', 100, 'USD')",
        );
        assert!(
            check_plan_privilege(&session(Role::ReadOnly), &plan).is_err(),
            "read-only role must not be allowed to post journal entries"
        );
    }

    #[test]
    fn readonly_role_cannot_create_accounts() {
        let plan = plan(
            "INSERT INTO accounts (code, name, account_type, currency) \
             VALUES ('X', 'X', 'Asset', 'USD')",
        );
        assert!(
            check_plan_privilege(&session(Role::ReadOnly), &plan).is_err(),
            "read-only role must not be allowed to create accounts"
        );
    }

    #[test]
    fn readonly_role_cannot_verify_chain() {
        let plan = plan("SELECT VERIFY_CHAIN()");
        assert!(
            check_plan_privilege(&session(Role::ReadOnly), &plan).is_err(),
            "read-only role must not be allowed to run VERIFY_CHAIN"
        );
    }

    #[test]
    fn readonly_role_can_select() {
        let plan = plan("SELECT * FROM ledger");
        assert!(
            check_plan_privilege(&session(Role::ReadOnly), &plan).is_ok(),
            "read-only role must be allowed to SELECT"
        );
    }

    #[test]
    fn operator_role_can_post_entries() {
        let plan = plan(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency) \
             VALUES ('x', 'a', 'b', 100, 'USD')",
        );
        assert!(
            check_plan_privilege(&session(Role::Operator), &plan).is_ok(),
            "operator role must be allowed to post journal entries"
        );
    }

    #[test]
    fn operator_role_can_create_accounts() {
        let plan = plan(
            "INSERT INTO accounts (code, name, account_type, currency) \
             VALUES ('X', 'X', 'Asset', 'USD')",
        );
        assert!(
            check_plan_privilege(&session(Role::Operator), &plan).is_ok(),
            "operator role must be allowed to create accounts"
        );
    }

    #[test]
    fn auditor_role_cannot_post_entries() {
        let plan = plan(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency) \
             VALUES ('x', 'a', 'b', 100, 'USD')",
        );
        assert!(
            check_plan_privilege(&session(Role::Auditor), &plan).is_err(),
            "auditor role must be read/verify only"
        );
    }

    #[test]
    fn auditor_role_can_verify_a_single_entry() {
        let plan = plan("SELECT VERIFY_ENTRY(1)");
        assert!(
            check_plan_privilege(&session(Role::Auditor), &plan).is_ok(),
            "auditor role must be allowed to run VERIFY_ENTRY"
        );
    }

    #[test]
    fn readonly_role_cannot_request_a_merkle_root() {
        let plan = plan("SELECT MERKLE_ROOT(1)");
        assert!(
            check_plan_privilege(&session(Role::ReadOnly), &plan).is_err(),
            "read-only role must not be allowed to run MERKLE_ROOT"
        );
    }

    #[test]
    fn auditor_role_can_verify_chain() {
        let plan = plan("SELECT VERIFY_CHAIN()");
        assert!(
            check_plan_privilege(&session(Role::Auditor), &plan).is_ok(),
            "auditor role must be allowed to run VERIFY_CHAIN"
        );
    }

    #[test]
    fn readonly_role_cannot_verify_a_single_entry() {
        let plan = plan("SELECT VERIFY_ENTRY(1)");
        assert!(
            check_plan_privilege(&session(Role::ReadOnly), &plan).is_err(),
            "read-only role must not be allowed to run VERIFY_ENTRY"
        );
    }
}
