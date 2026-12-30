//! Tests for the approval-workflow entry points on `Executor`:
//! `prepare_entry`, `post_approved`, and `LogicalPlan::is_read_only`.

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use vledger_ledger::{Account, AccountType, LedgerError, LedgerStore};

    use crate::{
        error::SqlError,
        executor::Executor,
        parser::parse_one,
        planner::{EntrySpec, LogicalPlanBuilder},
    };

    fn setup(four_eyes: bool) -> (TempDir, LedgerStore) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        std::fs::create_dir_all(dir.path().join("pages")).unwrap();
        let mut store = LedgerStore::open(dir.path()).unwrap();
        let mut cash = Account::new("CASH", "Cash", AccountType::Asset, "USD", "main");
        cash.require_four_eyes = four_eyes;
        store.create_account(cash).unwrap();
        store
            .create_account(Account::new(
                "REV",
                "Revenue",
                AccountType::Income,
                "USD",
                "main",
            ))
            .unwrap();
        (dir, store)
    }

    fn spec(amount: i64) -> EntrySpec {
        EntrySpec {
            description: "invoice".into(),
            debit_account: "CASH".into(),
            credit_account: "REV".into(),
            amount,
            currency: "USD".into(),
            external_ref: None,
            idempotency_key: Some("req-1".into()),
            domain: "main".into(),
            metadata: None,
        }
    }

    #[test]
    fn prepare_validates_without_posting() {
        let (_dir, mut store) = setup(false);
        let prepared = Executor::new(&mut store).prepare_entry(&spec(500)).unwrap();
        assert!(!prepared.four_eyes);
        assert_eq!(prepared.already_posted, None);
        assert_eq!(store.entry_count(), 0);
    }

    #[test]
    fn prepare_flags_four_eyes_accounts_instead_of_failing() {
        let (_dir, mut store) = setup(true);
        let prepared = Executor::new(&mut store).prepare_entry(&spec(500)).unwrap();
        assert!(prepared.four_eyes);
    }

    #[test]
    fn prepare_rejects_an_unknown_account() {
        let (_dir, mut store) = setup(false);
        let mut bad = spec(500);
        bad.credit_account = "NOPE".into();
        assert!(Executor::new(&mut store).prepare_entry(&bad).is_err());
    }

    #[test]
    fn post_approved_records_the_approver_and_satisfies_four_eyes() {
        let (_dir, mut store) = setup(true);
        let err = Executor::new(&mut store)
            .execute(
                LogicalPlanBuilder::plan(
                    parse_one(
                        "INSERT INTO ledger (description, debit_account, credit_account, \
                         amount, currency, domain) VALUES ('x','CASH','REV',500,'USD','main')",
                    )
                    .unwrap(),
                )
                .unwrap(),
            )
            .unwrap_err();
        assert!(
            matches!(err, SqlError::Ledger(LedgerError::FourEyesRequired)),
            "{err:?}"
        );

        let result = Executor::new(&mut store)
            .post_approved(spec(500), "bob")
            .unwrap();
        let seq = result.entry_sequence.unwrap();
        let entry = store.get_entry_by_sequence(seq).unwrap();
        assert_eq!(entry.approved_by.as_deref(), Some("bob"));
    }

    #[test]
    fn prepare_reports_an_already_posted_request() {
        let (_dir, mut store) = setup(false);
        let seq = Executor::new(&mut store)
            .post_approved(spec(500), "bob")
            .unwrap()
            .entry_sequence
            .unwrap();
        let prepared = Executor::new(&mut store).prepare_entry(&spec(500)).unwrap();
        assert_eq!(prepared.already_posted, Some(seq));
    }

    #[test]
    fn writes_are_not_read_only() {
        let plan = |sql: &str| LogicalPlanBuilder::plan(parse_one(sql).unwrap()).unwrap();
        assert!(plan("SELECT * FROM ledger").is_read_only());
        assert!(plan("SELECT BALANCE('CASH')").is_read_only());
        assert!(!plan(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency) \
             VALUES ('x','CASH','REV',1,'USD')"
        )
        .is_read_only());
        assert!(!plan(
            "INSERT INTO accounts (code, name, account_type, currency) \
             VALUES ('X','X','asset','USD')"
        )
        .is_read_only());
    }
}
