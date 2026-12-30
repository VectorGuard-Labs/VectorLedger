//! Tests for `LedgerStore::validate_entry`, the dry-run used to check an
//! entry before it is submitted for approval.

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use uuid::Uuid;

    use crate::{
        account::{Account, AccountType},
        amount::Amount,
        entry::{JournalEntry, JournalEntryBuilder},
        error::LedgerError,
        store::LedgerStore,
    };

    fn setup() -> (TempDir, LedgerStore) {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        std::fs::create_dir_all(dir.path().join("pages")).unwrap();
        let store = LedgerStore::open(dir.path()).unwrap();
        (dir, store)
    }

    fn account(store: &mut LedgerStore, code: &str, kind: AccountType, four_eyes: bool) -> Uuid {
        let mut acct = Account::new(code, code, kind, "USD", "test");
        acct.require_four_eyes = four_eyes;
        store.create_account(acct).unwrap()
    }

    fn entry(dr: Uuid, cr: Uuid, cents: i64, key: &str) -> JournalEntry {
        let amt = Amount::new(cents).unwrap();
        JournalEntryBuilder::new("test", "test")
            .debit(dr, amt, "USD")
            .credit(cr, amt, "USD")
            .idempotency_key(key)
            .build()
    }

    #[test]
    fn validation_writes_nothing() {
        let (_dir, mut store) = setup();
        let cash = account(&mut store, "CASH", AccountType::Asset, false);
        let rev = account(&mut store, "REV", AccountType::Income, false);
        assert_eq!(
            store.validate_entry(&entry(cash, rev, 500, "k1")).unwrap(),
            None
        );
        assert_eq!(store.entry_count(), 0);
    }

    #[test]
    fn validation_reports_the_same_errors_as_posting() {
        let (_dir, mut store) = setup();
        let cash = account(&mut store, "CASH", AccountType::Asset, false);
        let missing = Uuid::new_v4();
        let err = store
            .validate_entry(&entry(cash, missing, 500, "k1"))
            .unwrap_err();
        assert!(matches!(err, LedgerError::AccountNotFound(_)), "{err:?}");
    }

    #[test]
    fn a_four_eyes_account_needs_an_approver() {
        let (_dir, mut store) = setup();
        let cash = account(&mut store, "CASH", AccountType::Asset, true);
        let rev = account(&mut store, "REV", AccountType::Income, false);
        let mut e = entry(cash, rev, 500, "k1");
        let err = store.validate_entry(&e).unwrap_err();
        assert!(matches!(err, LedgerError::FourEyesRequired), "{err:?}");
        e.approved_by = Some("bob".into());
        assert_eq!(store.validate_entry(&e).unwrap(), None);
    }

    #[test]
    fn a_committed_idempotency_key_is_reported_as_a_safe_retry() {
        let (_dir, mut store) = setup();
        let cash = account(&mut store, "CASH", AccountType::Asset, false);
        let rev = account(&mut store, "REV", AccountType::Income, false);
        let seq = store.post_entry(entry(cash, rev, 500, "k1")).unwrap();
        assert_eq!(
            store.validate_entry(&entry(cash, rev, 500, "k1")).unwrap(),
            Some(seq)
        );

        let err = store
            .validate_entry(&entry(cash, rev, 900, "k1"))
            .unwrap_err();
        assert!(
            matches!(err, LedgerError::IdempotencyConflict(_)),
            "{err:?}"
        );
    }
}
