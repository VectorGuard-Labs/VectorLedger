//! Hardening tests added during the VectorGuard TestAssure audit.
//!
//! Each test states the business rule it protects.  Tests marked
//! `#[ignore]` document confirmed production defects that were found during
//! the audit; they assert the *correct* behaviour and therefore fail against
//! the current implementation.  They are kept in the repository so the
//! defects stay visible and the tests can be enabled once production code is
//! corrected (production code was intentionally not modified by the audit).

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use uuid::Uuid;

    use crate::{
        account::{Account, AccountType},
        amount::Amount,
        entry::{DrCr, EntryStatus, JournalEntry, JournalEntryBuilder},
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

    fn mk_account(store: &mut LedgerStore, code: &str, kind: AccountType) -> Uuid {
        store
            .create_account(Account::new(code, code, kind, "USD", "test"))
            .unwrap()
    }

    fn accounts(store: &mut LedgerStore) -> (Uuid, Uuid) {
        (
            mk_account(store, "CASH", AccountType::Asset),
            mk_account(store, "REV", AccountType::Income),
        )
    }

    fn post(store: &mut LedgerStore, dr: Uuid, cr: Uuid, cents: i64) -> Result<u64, LedgerError> {
        let amt = Amount::new(cents).unwrap();
        let e = JournalEntryBuilder::new("test", "test")
            .debit(dr, amt, "USD")
            .credit(cr, amt, "USD")
            .build();
        store.post_entry(e)
    }

    // ══════════════════════════════════════════════════════════════════════
    // Hash-chain tamper evidence — every security-relevant field must be
    // covered by canonical_bytes().  A regression that drops one field from
    // canonical_bytes() would otherwise pass all existing tests (they only
    // tamper description, domain and status).
    // ══════════════════════════════════════════════════════════════════════

    fn fully_populated_entry() -> JournalEntry {
        let dr = Uuid::new_v4();
        let cr = Uuid::new_v4();
        let other = Uuid::new_v4();
        let mut e = JournalEntryBuilder::new("original description", "original-domain")
            .debit(dr, Amount::new(12_345).unwrap(), "USD")
            .credit(cr, Amount::new(12_345).unwrap(), "USD")
            .external_ref("EXT-REF-1")
            .idempotency_key("IDEM-1")
            .reverses(other)
            .metadata(r#"{"channel":"wire","status":"posted"}"#)
            .build();
        e.sequence = 42;
        e.status = EntryStatus::Posted;
        e.approved_by = Some("approver-2".into());
        e.reversed_by_entry_id = Some(Uuid::new_v4());
        e.lines[0].memo = Some("debit memo".into());
        e.lines[1].memo = Some("credit memo".into());
        e.finalize_hashes(&[7u8; 32]);
        e
    }

    #[test]
    fn every_hashed_entry_field_is_tamper_evident() {
        let base = fully_populated_entry();
        assert!(base.verify_hashes(), "fixture must start hash-consistent");

        type Tamper = (&'static str, Box<dyn Fn(&mut JournalEntry)>);
        let tampers: Vec<Tamper> = vec![
            ("id", Box::new(|e: &mut JournalEntry| e.id = Uuid::new_v4())),
            ("sequence", Box::new(|e| e.sequence += 1)),
            ("status", Box::new(|e| e.status = EntryStatus::Reversed)),
            (
                "posted_at",
                Box::new(|e| e.posted_at += chrono::Duration::seconds(1)),
            ),
            (
                "effective_at",
                Box::new(|e| e.effective_at += chrono::Duration::seconds(1)),
            ),
            ("description", Box::new(|e| e.description.push('!'))),
            ("domain", Box::new(|e| e.domain.push_str("-x"))),
            (
                "external_ref",
                Box::new(|e| e.external_ref = Some("EXT-REF-2".into())),
            ),
            (
                "idempotency_key",
                Box::new(|e| e.idempotency_key = Some("IDEM-2".into())),
            ),
            (
                "reverses_entry_id",
                Box::new(|e| e.reverses_entry_id = Some(Uuid::new_v4())),
            ),
            (
                "reversed_by_entry_id",
                Box::new(|e| e.reversed_by_entry_id = None),
            ),
            (
                "approved_by",
                Box::new(|e| e.approved_by = Some("approver-3".into())),
            ),
            (
                "metadata",
                Box::new(|e| e.metadata = Some(r#"{"channel":"ach"}"#.into())),
            ),
        ];

        for (name, tamper) in tampers {
            let mut e = base.clone();
            tamper(&mut e);
            assert!(
                !e.verify_hashes(),
                "tampering '{name}' must invalidate the content hash — \
                 field is not covered by canonical_bytes()"
            );
        }
    }

    #[test]
    fn every_hashed_line_field_is_tamper_evident() {
        let base = fully_populated_entry();
        type LineTamper = (&'static str, Box<dyn Fn(&mut crate::entry::JournalLine)>);
        let tampers: Vec<LineTamper> = vec![
            ("id", Box::new(|l| l.id = Uuid::new_v4())),
            ("account_id", Box::new(|l| l.account_id = Uuid::new_v4())),
            (
                "currency_code",
                Box::new(|l| l.currency_code = "EUR".into()),
            ),
            ("dr_cr", Box::new(|l| l.dr_cr = DrCr::Credit)),
            ("memo", Box::new(|l| l.memo = Some("changed".into()))),
        ];
        for (name, tamper) in tampers {
            let mut e = base.clone();
            tamper(&mut e.lines[0]);
            assert!(
                !e.verify_hashes(),
                "tampering line '{name}' must be detected"
            );
        }

        // Amount tampering: rebuild line with a different amount.
        let mut e = base.clone();
        let line = &mut e.lines[0];
        line.amount = Amount::new(line.amount.as_i64() + 1).unwrap();
        assert!(
            !e.verify_hashes(),
            "tampering a line amount must be detected"
        );

        // Removing a line must be detected.
        let mut e = base.clone();
        e.lines.pop();
        assert!(
            !e.verify_hashes(),
            "removing a journal line must be detected"
        );
    }

    #[test]
    fn serde_roundtrip_preserves_hash_verification() {
        let entry = fully_populated_entry();
        let json = serde_json::to_string(&entry).unwrap();
        let decoded: JournalEntry = serde_json::from_str(&json).unwrap();
        assert!(
            decoded.verify_hashes(),
            "round-tripped entry must stay hash-valid"
        );
        assert_eq!(decoded.canonical_bytes(), entry.canonical_bytes());
    }

    // ══════════════════════════════════════════════════════════════════════
    // Amount arithmetic boundaries
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn checked_arithmetic_reports_overflow_instead_of_wrapping() {
        let max = Amount::new(i64::MAX).unwrap();
        let min = Amount::new(i64::MIN).unwrap();
        let one = Amount::new(1).unwrap();

        assert!(max.checked_add(one).is_none(), "i64::MAX + 1 must overflow");
        assert!(
            min.checked_sub(one).is_none(),
            "i64::MIN - 1 must underflow"
        );
        assert_eq!(
            max.checked_add(Amount::zero()).map(Amount::as_i64),
            Some(i64::MAX)
        );
        assert_eq!(min.checked_add(one).map(Amount::as_i64), Some(i64::MIN + 1));
        assert_eq!(
            Amount::new(-5).unwrap().abs().as_i64(),
            5,
            "abs of a negative amount must be positive"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Validation error typing (existing tests only assert `is_err()`)
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn too_few_lines_reports_exact_variant_and_count() {
        let dr = Uuid::new_v4();
        let one_line = JournalEntryBuilder::new("one line", "test")
            .debit(dr, Amount::new(100).unwrap(), "USD")
            .build();
        assert!(
            matches!(one_line.validate(), Err(LedgerError::TooFewLines(1))),
            "single-line entry must be rejected as TooFewLines(1)"
        );

        let zero_lines = JournalEntryBuilder::new("no lines", "test").build();
        assert!(
            matches!(zero_lines.validate(), Err(LedgerError::TooFewLines(0))),
            "empty entry must be rejected as TooFewLines(0)"
        );
    }

    #[test]
    fn unbalanced_entry_reports_exact_totals() {
        let dr = Uuid::new_v4();
        let cr = Uuid::new_v4();
        let e = JournalEntryBuilder::new("bad", "test")
            .debit(dr, Amount::new(100).unwrap(), "USD")
            .credit(cr, Amount::new(99).unwrap(), "USD")
            .build();
        match e.validate() {
            Err(LedgerError::UnbalancedEntry { debits, credits }) => {
                assert_eq!(debits, 100);
                assert_eq!(credits, 99);
            }
            other => panic!("expected UnbalancedEntry{{100,99}}, got {other:?}"),
        }
    }

    #[test]
    fn rejected_post_leaves_no_entry_and_no_balance_change() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        let before_count = store.entry_count();
        let before_cash = store.balance(&cash);

        let dr = Uuid::new_v4();
        let bad = JournalEntryBuilder::new("unbalanced", "test")
            .debit(cash, Amount::new(100).unwrap(), "USD")
            .credit(rev, Amount::new(99).unwrap(), "USD")
            .build();
        let res = store.post_entry(bad);
        assert!(res.is_err(), "unbalanced entry must be rejected");
        let _ = dr;

        assert_eq!(store.entry_count(), before_count, "no entry may be written");
        assert_eq!(store.balance(&cash), before_cash, "balance must not change");
    }

    #[test]
    fn posting_to_closed_account_via_api_returns_account_closed() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        store.close_account(&cash).unwrap();
        let err = post(&mut store, cash, rev, 100).unwrap_err();
        assert!(
            matches!(err, LedgerError::AccountClosed(_)),
            "posting to a closed account must return AccountClosed, got {err:?}"
        );
        assert_eq!(store.balance(&rev), 0, "no balance effect on rejected post");
    }

    #[test]
    fn reversing_unknown_entry_returns_entry_not_found() {
        let (_dir, mut store) = setup();
        let err = store
            .reverse_entry(Uuid::new_v4(), "reverse ghost", "test")
            .unwrap_err();
        assert!(
            matches!(err, LedgerError::EntryNotFound(_)),
            "reversing an unknown entry must return EntryNotFound, got {err:?}"
        );
    }

    #[test]
    fn same_domain_idempotent_repost_returns_original_sequence() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        let mk = || {
            JournalEntryBuilder::new("payment", "test")
                .debit(cash, Amount::new(1000).unwrap(), "USD")
                .credit(rev, Amount::new(1000).unwrap(), "USD")
                .idempotency_key("SAME-KEY")
                .build()
        };
        let first = store.post_entry(mk()).unwrap();
        let second = store.post_entry(mk()).unwrap();
        assert_eq!(first, second, "repost must return the original sequence");
        assert_eq!(store.entry_count(), 1, "must post exactly once");
        assert_eq!(
            store.balance(&cash),
            1000,
            "balance must reflect one posting"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Reconciliation (zero existing tests prior to this audit)
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn reconcile_reports_no_discrepancy_on_healthy_ledger() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        for _ in 0..5 {
            post(&mut store, cash, rev, 250).unwrap();
        }
        let discrepancies = store.reconcile();
        assert!(
            discrepancies.is_empty(),
            "healthy ledger must reconcile cleanly, got {discrepancies:?}"
        );
    }

    #[test]
    fn reconciliation_record_captures_the_run_metadata() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        for _ in 0..5 {
            post(&mut store, cash, rev, 250).unwrap();
        }
        let (discrepancies, record) = store.reconcile_and_record().unwrap();
        assert!(
            discrepancies.is_empty(),
            "healthy ledger must reconcile cleanly"
        );
        assert_eq!(
            record.entries_scanned, 5,
            "record must report entries scanned"
        );
        assert_eq!(
            record.accounts_checked, 2,
            "record must report accounts checked"
        );
        assert_eq!(record.discrepancy_count, 0, "no discrepancies expected");
        assert_eq!(
            record.ledger_sequence_at_run, 5,
            "record must capture the chain tip sequence"
        );
    }

    #[test]
    #[ignore = "DEFECT: reconcile_and_record persists the record but does not add it to \
                in-memory reconciliation_history(); the just-completed run is invisible until restart"]
    fn reconciliation_history_contains_the_run_just_recorded() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        post(&mut store, cash, rev, 500).unwrap();
        let (_disc, record) = store.reconcile_and_record().unwrap();
        let history = store.reconciliation_history();
        assert!(
            history.iter().any(|r| r.id == record.id),
            "the persisted reconciliation record must be visible via reconciliation_history()"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Confirmed production defects — quarantined until production is fixed.
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    #[ignore = "DEFECT (P0): JournalEntry::validate() does not reject negative \
                amounts; a 'balanced' entry with negative debit and credit mints \
                balance on both accounts while check_financial_invariants() passes"]
    fn negative_amounts_must_be_rejected() {
        let (_dir, mut store) = setup();
        let inc = mk_account(&mut store, "INC", AccountType::Income);
        let asset = mk_account(&mut store, "ASSET", AccountType::Asset);
        let neg = Amount::new(-500).unwrap();
        let entry = JournalEntryBuilder::new("negative mint", "test")
            .debit(inc, neg, "USD")
            .credit(asset, neg, "USD")
            .build();
        assert!(
            entry.validate().is_err(),
            "entry with negative amounts must fail validate()"
        );
        assert!(
            store.post_entry(entry).is_err(),
            "entry with negative amounts must be rejected by post_entry()"
        );
        assert_eq!(store.balance(&asset), 0, "no balance may be created");
        assert_eq!(store.balance(&inc), 0, "no balance may be created");
    }

    #[test]
    #[ignore = "DEFECT (P0): post_entry() panics on Amount::new(i64::MIN) because \
                store.rs calls i64::abs() which overflows for i64::MIN"]
    fn posting_i64_min_amount_must_return_error_not_panic() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        let amt = Amount::new(i64::MIN).unwrap();
        let entry = JournalEntryBuilder::new("min amount", "test")
            .debit(cash, amt, "USD")
            .credit(rev, amt, "USD")
            .build();
        let outcome =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| store.post_entry(entry)));
        match outcome {
            Ok(result) => assert!(
                result.is_err(),
                "i64::MIN amount must be rejected with a LedgerError"
            ),
            Err(_) => panic!(
                "post_entry panicked on i64::MIN amount — financial write path must \
                 return an error, never abort"
            ),
        }
    }

    #[test]
    #[ignore = "DEFECT (P0): Amount::abs() panics on i64::MIN instead of handling overflow"]
    fn amount_abs_of_i64_min_must_not_panic() {
        let outcome = std::panic::catch_unwind(|| Amount::new(i64::MIN).unwrap().abs());
        assert!(
            outcome.is_ok(),
            "Amount::abs() panicked for i64::MIN; it must overflow safely"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): JournalEntry::validate() does not back the documented \
                non-zero amount invariant; a zero-amount entry deserialized through \
                serde (which bypasses Amount::new) posts successfully"]
    fn zero_amount_line_must_be_rejected_by_validate() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        let mut entry = JournalEntryBuilder::new("zero", "test")
            .debit(cash, Amount::new(1).unwrap(), "USD")
            .credit(rev, Amount::new(1).unwrap(), "USD")
            .build();
        // Simulate a zero Amount arriving through deserialization.  Amount has a
        // derived Deserialize that does not enforce the non-zero invariant.
        let zero: Amount = serde_json::from_str("0").unwrap();
        entry.lines[0].amount = zero;
        entry.lines[1].amount = zero;

        assert!(
            entry.validate().is_err(),
            "validate() must reject zero-amount lines (doc claims it double-checks)"
        );
        assert!(
            store.post_entry(entry).is_err(),
            "post_entry() must reject zero-amount lines"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): an entry mixing currencies (e.g. 100 USD debit vs \
                100 EUR credit) passes validate() and posts as if the two currencies \
                were equal; no FX conversion or same-currency rule is enforced"]
    fn mixed_currency_entry_must_not_validate_as_balanced() {
        let (_dir, mut store) = setup();
        let usd = store
            .create_account(Account::new(
                "USD_A",
                "USD_A",
                AccountType::Asset,
                "USD",
                "test",
            ))
            .unwrap();
        let eur = store
            .create_account(Account::new(
                "EUR_A",
                "EUR_A",
                AccountType::Income,
                "EUR",
                "test",
            ))
            .unwrap();
        let entry = JournalEntryBuilder::new("mixed currency", "test")
            .debit(usd, Amount::new(100).unwrap(), "USD")
            .credit(eur, Amount::new(100).unwrap(), "EUR")
            .build();
        assert!(
            entry.validate().is_err(),
            "entry lines in different currencies must not be treated as balanced"
        );
    }

    #[test]
    #[ignore = "DEFECT (P0): idempotency keys are globally unique instead of scoped \
                to a domain; domain B posting the same key as domain A silently \
                returns domain A's sequence and drops domain B's entry"]
    fn idempotency_key_must_not_silently_drop_another_domains_entry() {
        let (_dir, mut store) = setup();
        let a_dr = store
            .create_account(Account::new(
                "A_DR",
                "A_DR",
                AccountType::Asset,
                "USD",
                "domain-a",
            ))
            .unwrap();
        let a_cr = store
            .create_account(Account::new(
                "A_CR",
                "A_CR",
                AccountType::Income,
                "USD",
                "domain-a",
            ))
            .unwrap();
        let b_dr = store
            .create_account(Account::new(
                "B_DR",
                "B_DR",
                AccountType::Asset,
                "USD",
                "domain-b",
            ))
            .unwrap();
        let b_cr = store
            .create_account(Account::new(
                "B_CR",
                "B_CR",
                AccountType::Income,
                "USD",
                "domain-b",
            ))
            .unwrap();

        store
            .post_entry(
                JournalEntryBuilder::new("domain A payment", "domain-a")
                    .debit(a_dr, Amount::new(100).unwrap(), "USD")
                    .credit(a_cr, Amount::new(100).unwrap(), "USD")
                    .idempotency_key("INV-001")
                    .build(),
            )
            .unwrap();

        let second = store.post_entry(
            JournalEntryBuilder::new("domain B payment", "domain-b")
                .debit(b_dr, Amount::new(999_999).unwrap(), "USD")
                .credit(b_cr, Amount::new(999_999).unwrap(), "USD")
                .idempotency_key("INV-001")
                .build(),
        );
        let posted_or_rejected = second.is_err() || store.balance(&b_dr) == 999_999;
        assert!(
            posted_or_rejected,
            "same idempotency key in another domain must either post or be \
             rejected — currently it returns Ok({second:?}) while silently \
             dropping the entry (b_dr balance={})",
            store.balance(&b_dr)
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): settlement state machine is not enforced; a Settled \
                entry can transition back to Pending/Failed despite doc comments"]
    fn settled_entry_cannot_return_to_earlier_state() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        let seq = post(&mut store, cash, rev, 100).unwrap();
        let entry_id = store.get_entry_by_sequence(seq).unwrap().id;
        store.mark_settled(entry_id, None).unwrap();
        assert!(
            store.mark_pending(entry_id, None).is_err(),
            "Settled -> Pending must be rejected"
        );
        assert!(
            store.mark_failed(entry_id, None).is_err(),
            "Settled -> Failed must be rejected"
        );
        assert_eq!(
            store.effective_status(&entry_id),
            EntryStatus::Settled,
            "status must remain Settled"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): a reversed entry can still be marked Settled; \
                effective_status() then masks the Reversed state as Settled"]
    fn reversed_entry_cannot_be_settled() {
        let (_dir, mut store) = setup();
        let (cash, rev) = accounts(&mut store);
        let seq = post(&mut store, cash, rev, 100).unwrap();
        let entry_id = store.get_entry_by_sequence(seq).unwrap().id;
        store.reverse_entry(entry_id, "reverse it", "test").unwrap();
        assert!(
            store.mark_settled(entry_id, None).is_err(),
            "settling a reversed entry must be rejected"
        );
        assert_ne!(
            store.effective_status(&entry_id),
            EntryStatus::Settled,
            "a reversed entry must not report Settled"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): set_legal_hold() does not upsert the account row in \
                SQLite; when a checkpoint causes accounts to be reloaded from SQLite \
                the hold is silently lost after restart"]
    fn legal_hold_is_persisted_in_the_account_index() {
        let (_dir, mut store) = setup();
        let (cash, _rev) = accounts(&mut store);
        store.place_legal_hold(&cash).unwrap();
        let persisted = store.entry_db().load_all_accounts().unwrap();
        let row = persisted
            .iter()
            .find(|a| a.id == cash)
            .expect("account must exist in SQLite");
        assert!(
            row.legal_hold,
            "legal_hold must be written to SQLite so it survives segment-skipping recovery"
        );
    }
}
