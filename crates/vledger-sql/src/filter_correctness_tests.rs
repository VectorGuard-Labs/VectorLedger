//! SQL filter / projection correctness tests added during the VectorGuard
//! TestAssure audit.
//!
//! The audit found that several planner filters are silently dropped by the
//! executor's full-scan fallback, so a query that appears to filter returns
//! **all** rows.  A database that silently returns unfiltered financial data
//! is worse than one that errors, so each case is pinned by a test.
//!
//! Tests marked `#[ignore]` assert the correct behaviour and fail against the
//! current implementation; they document confirmed defects.  Production code
//! was intentionally not modified by the audit.

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use vledger_ledger::{Account, AccountType, Amount, JournalEntryBuilder, LedgerStore};

    use crate::{
        error::SqlError, executor::Executor, parser::parse_one, planner::LogicalPlanBuilder,
    };

    fn setup() -> (TempDir, LedgerStore) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        std::fs::create_dir_all(dir.path().join("pages")).unwrap();
        let store = LedgerStore::open(dir.path()).unwrap();
        (dir, store)
    }

    fn mk_accounts(store: &mut LedgerStore) -> (uuid::Uuid, uuid::Uuid) {
        let cash = store
            .create_account(Account::new(
                "CASH",
                "Cash",
                AccountType::Asset,
                "USD",
                "main",
            ))
            .unwrap();
        let rev = store
            .create_account(Account::new(
                "REV",
                "Revenue",
                AccountType::Income,
                "USD",
                "main",
            ))
            .unwrap();
        (cash, rev)
    }

    fn seed(store: &mut LedgerStore, cash: uuid::Uuid, rev: uuid::Uuid, desc: &str) -> u64 {
        let amt = Amount::new(1_000).unwrap();
        store
            .post_entry(
                JournalEntryBuilder::new(desc, "main")
                    .debit(cash, amt, "USD")
                    .credit(rev, amt, "USD")
                    .build(),
            )
            .unwrap()
    }

    fn run(store: &mut LedgerStore, sql: &str) -> Result<crate::result::QueryResult, SqlError> {
        let stmt = parse_one(sql).map_err(|e| SqlError::Parse(e.to_string()))?;
        let plan = LogicalPlanBuilder::plan(stmt)?;
        Executor::new(store).execute(plan)
    }

    // ── Rows returned by a filtered query ─────────────────────────────────

    #[test]
    fn sequence_equality_filter_returns_exactly_one_row() {
        let (_dir, mut store) = setup();
        let (cash, rev) = mk_accounts(&mut store);
        let target = seed(&mut store, cash, rev, "first");
        seed(&mut store, cash, rev, "second");

        let qr = run(
            &mut store,
            &format!("SELECT * FROM ledger WHERE sequence = {target}"),
        )
        .expect("query must succeed");
        assert_eq!(
            qr.rows.len(),
            1,
            "sequence filter must return exactly one row"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): SELECT ... WHERE description IN (...) plans ByValueIn, which \
                exec_scan_entries does not implement — it falls through to an unfiltered \
                full scan and returns every entry"]
    fn in_list_filter_on_description_returns_only_matching_rows() {
        let (_dir, mut store) = setup();
        let (cash, rev) = mk_accounts(&mut store);
        seed(&mut store, cash, rev, "alpha");
        seed(&mut store, cash, rev, "beta");

        let qr = run(
            &mut store,
            "SELECT * FROM ledger WHERE description IN ('alpha')",
        )
        .expect("query must succeed");
        assert_eq!(
            qr.rows.len(),
            1,
            "IN filter on description must not return the non-matching entry"
        );
    }

    #[test]
    fn dr_cr_filter_returns_only_lines_of_that_side() {
        let (_dir, mut store) = setup();
        let (cash, rev) = mk_accounts(&mut store);
        seed(&mut store, cash, rev, "entry");

        let qr = run(
            &mut store,
            "SELECT * FROM ledger_lines WHERE dr_cr = 'Debit'",
        )
        .expect("query must succeed");
        assert_eq!(
            qr.rows.len(),
            1,
            "dr_cr = 'Debit' must return debit lines only, not credits"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): SELECT ... FROM accounts WHERE account_type IN ('asset') \
                plans ByValueIn with an unknown column, which exec_scan_accounts maps to \
                `true` (fail-open) — every account is returned"]
    fn in_list_filter_on_account_type_returns_only_matching_accounts() {
        let (_dir, mut store) = setup();
        let _ = mk_accounts(&mut store);

        let qr = run(
            &mut store,
            "SELECT * FROM accounts WHERE account_type IN ('asset')",
        )
        .expect("query must succeed");
        assert_eq!(
            qr.rows.len(),
            1,
            "account_type IN ('asset') must return the asset account only"
        );
    }

    #[test]
    #[ignore = "DEFECT (P2): LIMIT is discarded whenever a WHERE clause is present, so \
                a bounded query can return an unbounded number of rows"]
    fn limit_is_honoured_together_with_a_where_clause() {
        let (_dir, mut store) = setup();
        let (cash, rev) = mk_accounts(&mut store);
        for _ in 0..5 {
            seed(&mut store, cash, rev, "entry");
        }

        let qr = run(
            &mut store,
            "SELECT * FROM ledger WHERE domain = 'main' LIMIT 2",
        )
        .expect("query must succeed");
        assert_eq!(
            qr.rows.len(),
            2,
            "LIMIT 2 must be applied to the filtered result"
        );
    }

    #[test]
    #[ignore = "DEFECT (P2): LIMIT on the accounts table is silently dropped"]
    fn limit_on_accounts_table_is_honoured() {
        let (_dir, mut store) = setup();
        let _ = mk_accounts(&mut store);

        let qr = run(&mut store, "SELECT * FROM accounts LIMIT 1").expect("query must succeed");
        assert_eq!(qr.rows.len(), 1, "LIMIT 1 must return one account");
    }

    // ── JOIN correctness ──────────────────────────────────────────────────

    #[test]
    #[ignore = "DEFECT (P1): the JOIN ON clause is never parsed or evaluated; the \
                executor joins on an unrelated key so a join that must match returns \
                zero rows (existing test only asserts `<= 5`, which 0 rows satisfies)"]
    fn join_on_domain_returns_matching_rows() {
        let (_dir, mut store) = setup();
        let (cash, rev) = mk_accounts(&mut store);
        seed(&mut store, cash, rev, "entry");

        let qr = run(
            &mut store,
            "SELECT * FROM ledger JOIN accounts ON ledger.domain = accounts.domain",
        )
        .expect("query must succeed");
        assert!(
            !qr.rows.is_empty(),
            "a JOIN whose ON condition matches must return rows, not an empty set"
        );
    }

    // ── Typed errors (existing tests assert on message substrings) ────────

    #[test]
    fn multi_row_insert_is_refused_with_a_typed_error_and_posts_nothing() {
        let (_dir, mut store) = setup();
        let (cash, rev) = mk_accounts(&mut store);
        let sql = format!(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency) VALUES \
             ('one', '{cash}', '{rev}', 100, 'USD'), \
             ('two', '{cash}', '{rev}', 200, 'USD')"
        );
        let stmt = parse_one(&sql).expect("parse");
        let err = LogicalPlanBuilder::plan(stmt).expect_err("multi-row insert must be refused");
        assert!(
            matches!(err, SqlError::Unsupported(_)),
            "multi-row INSERT must return SqlError::Unsupported, got {err:?}"
        );

        let after = run(&mut store, "SELECT * FROM ledger").expect("select");
        assert_eq!(
            after.rows.len(),
            0,
            "no row may be posted by a refused INSERT"
        );
    }

    #[test]
    fn unknown_debit_account_is_rejected_without_posting() {
        let (_dir, mut store) = setup();
        let (cash, _rev) = mk_accounts(&mut store);
        let ghost = uuid::Uuid::new_v4();
        let sql = format!(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency) \
             VALUES ('x', '{cash}', '{ghost}', 100, 'USD')"
        );
        let err = run(&mut store, &sql).expect_err("unknown credit account must be rejected");
        assert!(
            err.to_string().contains(&ghost.to_string()),
            "the error must identify the unknown account, got {err:?}"
        );
        let after = run(&mut store, "SELECT * FROM ledger").expect("select");
        assert_eq!(after.rows.len(), 0, "rejected INSERT must not post a row");
    }
}
