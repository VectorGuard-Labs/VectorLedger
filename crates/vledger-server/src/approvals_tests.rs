//! Approval workflow tests: policy, prepare, approve, reject, corrections.

use std::sync::Arc;

use tempfile::TempDir;
use vledger_audit::AuditLog;
use vledger_foureyes::{AgentContext, ApprovalStatus, RequestKind};
use vledger_ledger::{Account, AccountType, LedgerStore};
use vledger_sql::planner::EntrySpec;
use vledger_sql::scope::AccessScope;

use crate::approvals::{Actor, ApprovalPolicy, ApprovalService, CorrectionRequest, POLICY_FILE};
use crate::auth::Role;

struct Fixture {
    dir: TempDir,
    ledger: LedgerStore,
    service: ApprovalService,
}

fn fixture(four_eyes_cash: bool) -> Fixture {
    let dir = TempDir::new().unwrap();
    std::fs::create_dir_all(dir.path().join("wal")).unwrap();
    std::fs::create_dir_all(dir.path().join("pages")).unwrap();
    let mut ledger = LedgerStore::open(dir.path()).unwrap();
    let mut cash = Account::new("CASH", "Cash", AccountType::Asset, "USD", "main");
    cash.require_four_eyes = four_eyes_cash;
    ledger.create_account(cash).unwrap();
    ledger
        .create_account(Account::new(
            "REV",
            "Revenue",
            AccountType::Income,
            "USD",
            "main",
        ))
        .unwrap();
    let audit = Arc::new(AuditLog::open(dir.path().join("audit.log")).unwrap());
    let service = ApprovalService::open(dir.path(), audit).unwrap();
    Fixture {
        dir,
        ledger,
        service,
    }
}

fn actor(name: &str, role: Role) -> Actor {
    Actor {
        username: name.into(),
        role,
        scope: AccessScope::Unrestricted,
        agent: None,
    }
}

fn agent_of(name: &str) -> Actor {
    actor(name, Role::Operator).via_agent(AgentContext {
        session_id: "sess-1".into(),
        client_name: "test-agent".into(),
    })
}

fn spec(amount: i64) -> EntrySpec {
    EntrySpec {
        description: "Invoice 42".into(),
        debit_account: "CASH".into(),
        credit_account: "REV".into(),
        amount,
        currency: "USD".into(),
        external_ref: None,
        idempotency_key: None,
        domain: "main".into(),
        metadata: None,
    }
}

fn prepare(
    f: &mut Fixture,
    who: &Actor,
    amount: i64,
    key: &str,
) -> vledger_foureyes::ApprovalRecord {
    f.service
        .prepare(
            &mut f.ledger,
            who,
            RequestKind::Entry,
            vec![spec(amount)],
            key,
        )
        .unwrap()
        .record
}

fn audit_kinds(f: &Fixture) -> Vec<String> {
    std::fs::read_to_string(f.dir.path().join("audit.log"))
        .unwrap()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["event"]["kind"].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn an_agent_entry_waits_for_a_human_and_then_posts() {
    let mut f = fixture(false);
    let rec = prepare(&mut f, &agent_of("alice"), 5_000, "k1");
    assert_eq!(rec.required_approvals, 1);
    assert_eq!(f.ledger.entry_count(), 0, "preparing must not post");

    let done = f
        .service
        .approve(&mut f.ledger, &actor("bob", Role::Operator), rec.id, |_| {})
        .unwrap();
    assert_eq!(done.status, ApprovalStatus::Approved);
    let entry = f
        .ledger
        .get_entry_by_sequence(done.posted[0].sequence)
        .unwrap();
    assert_eq!(entry.approved_by.as_deref(), Some("bob"));
    assert_eq!(entry.idempotency_key.as_deref(), Some("k1#0"));
    assert_eq!(
        audit_kinds(&f),
        [
            "approval_requested",
            "approval_granted",
            "approved_entry_posted"
        ]
    );
}

#[test]
fn the_audit_record_names_requester_agent_and_approver() {
    let mut f = fixture(false);
    let rec = prepare(&mut f, &agent_of("alice"), 5_000, "k1");
    f.service
        .approve(&mut f.ledger, &actor("bob", Role::Admin), rec.id, |_| {})
        .unwrap();
    let text = std::fs::read_to_string(f.dir.path().join("audit.log")).unwrap();
    let posted: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert_eq!(posted["event"]["requested_by"], "alice");
    assert_eq!(posted["event"]["agent_session"], "sess-1");
    assert_eq!(posted["event"]["approved_by"], serde_json::json!(["bob"]));
}

#[test]
fn large_or_four_eyes_agent_entries_need_two_approvers() {
    let mut f = fixture(false);
    assert_eq!(
        prepare(&mut f, &agent_of("alice"), 999_999, "a").required_approvals,
        1
    );
    assert_eq!(
        prepare(&mut f, &agent_of("alice"), 1_000_000, "b").required_approvals,
        2
    );

    let mut g = fixture(true);
    let rec = prepare(&mut g, &agent_of("alice"), 100, "c");
    assert_eq!(rec.required_approvals, 2);
    assert!(rec.risk.contains("four-eyes"), "{}", rec.risk);
    let first = g
        .service
        .approve(&mut g.ledger, &actor("bob", Role::Operator), rec.id, |_| {})
        .unwrap();
    assert_eq!(first.status, ApprovalStatus::Pending);
    assert_eq!(g.ledger.entry_count(), 0);
    let done = g
        .service
        .approve(
            &mut g.ledger,
            &actor("carol", Role::Operator),
            rec.id,
            |_| {},
        )
        .unwrap();
    let entry = g
        .ledger
        .get_entry_by_sequence(done.posted[0].sequence)
        .unwrap();
    assert_eq!(entry.approved_by.as_deref(), Some("bob,carol"));
}

#[test]
fn a_person_posting_to_a_four_eyes_account_needs_one_other_approver() {
    let mut f = fixture(true);
    let rec = prepare(&mut f, &actor("alice", Role::Operator), 100, "k1");
    assert_eq!(rec.required_approvals, 1);
    assert!(rec.agent.is_none());
}

#[test]
fn invalid_entries_are_refused_before_queueing() {
    let mut f = fixture(false);
    let mut bad = spec(100);
    bad.credit_account = "NOPE".into();
    let err = f
        .service
        .prepare(
            &mut f.ledger,
            &agent_of("alice"),
            RequestKind::Entry,
            vec![bad],
            "k1",
        )
        .unwrap_err();
    assert!(err.to_string().contains("failed validation"), "{err}");
    assert!(f
        .service
        .list_pending(&actor("bob", Role::Operator))
        .is_empty());
}

#[test]
fn only_posting_roles_may_request_or_approve() {
    let mut f = fixture(false);
    let readonly = actor("rita", Role::ReadOnly);
    let err = f
        .service
        .prepare(
            &mut f.ledger,
            &readonly,
            RequestKind::Entry,
            vec![spec(100)],
            "k1",
        )
        .unwrap_err();
    assert!(err.to_string().contains("cannot post"), "{err}");

    let rec = prepare(&mut f, &agent_of("alice"), 100, "k2");
    for role in [Role::ReadOnly, Role::Auditor] {
        let err = f
            .service
            .approve(&mut f.ledger, &actor("bob", role), rec.id, |_| {})
            .unwrap_err();
        assert!(err.to_string().contains("cannot approve"), "{err}");
    }
}

#[test]
fn an_agent_session_cannot_approve_even_for_another_user() {
    let mut f = fixture(false);
    let rec = prepare(&mut f, &agent_of("alice"), 100, "k1");
    let err = f
        .service
        .approve(&mut f.ledger, &agent_of("bob"), rec.id, |_| {})
        .unwrap_err();
    assert!(err.to_string().contains("AI agent"), "{err}");
    let err = f
        .service
        .reject(&agent_of("bob"), rec.id, "no")
        .unwrap_err();
    assert!(err.to_string().contains("AI agent"), "{err}");
}

#[test]
fn the_requester_cannot_approve_their_agents_entry() {
    let mut f = fixture(false);
    let rec = prepare(&mut f, &agent_of("alice"), 100, "k1");
    let err = f
        .service
        .approve(&mut f.ledger, &actor("alice", Role::Admin), rec.id, |_| {})
        .unwrap_err();
    assert!(
        err.to_string().contains("cannot approve or reject"),
        "{err}"
    );
}

#[test]
fn approvers_outside_the_domain_cannot_see_or_decide() {
    let mut f = fixture(false);
    let rec = prepare(&mut f, &agent_of("alice"), 100, "k1");
    let mut scoped = actor("bob", Role::Operator);
    scoped.scope = AccessScope::from_option(Some("other".into()));
    assert!(f.service.list_pending(&scoped).is_empty());
    assert!(f
        .service
        .approve(&mut f.ledger, &scoped, rec.id, |_| {})
        .is_err());
}

#[test]
fn a_rejected_request_posts_nothing() {
    let mut f = fixture(false);
    let rec = prepare(&mut f, &agent_of("alice"), 100, "k1");
    let rejected = f
        .service
        .reject(&actor("bob", Role::Operator), rec.id, "wrong customer")
        .unwrap();
    assert_eq!(rejected.status, ApprovalStatus::Rejected);
    assert_eq!(f.ledger.entry_count(), 0);
}

const REASON: &str = "Invoice 42 was keyed as $400.00; the signed invoice says $401.92";

fn correction(sequence: u64, amount: i64, reason: &str) -> CorrectionRequest {
    CorrectionRequest {
        sequence,
        correct_amount: amount,
        reason: reason.into(),
    }
}

/// Post an original entry (approved by bob) and return its sequence.
fn posted_original(f: &mut Fixture, amount: i64) -> u64 {
    let rec = prepare(f, &actor("alice", Role::Operator), amount, "orig");
    f.service
        .approve(&mut f.ledger, &actor("bob", Role::Operator), rec.id, |_| {})
        .unwrap()
        .posted[0]
        .sequence
}

fn metadata(entry: &vledger_ledger::JournalEntry) -> serde_json::Value {
    serde_json::from_str(entry.metadata.as_deref().unwrap()).unwrap()
}

#[test]
fn a_correction_is_built_from_the_ledger_and_queued_with_its_reason() {
    let mut f = fixture(false);
    let seq = posted_original(&mut f, 40_000);
    let original_id = f.ledger.get_entry_by_sequence(seq).unwrap().id;

    let sub = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 40_192, REASON),
        )
        .unwrap();
    let rec = sub.record;
    assert_eq!(
        rec.kind,
        RequestKind::Correction {
            original_sequence: seq,
            original_entry_id: original_id,
            reason: REASON.into(),
        }
    );
    assert_eq!(
        rec.entries[0].amount, 40_000,
        "reversal uses the ledger's amount"
    );
    assert_eq!(rec.entries[1].amount, 40_192);
    assert_eq!(rec.entries[0].debit_account, rec.entries[1].credit_account);
    assert_eq!(
        f.ledger.entry_count(),
        1,
        "requesting a correction posts nothing"
    );

    let again = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 40_192, REASON),
        )
        .unwrap();
    assert!(!again.created, "the same correction is idempotent");

    let text = std::fs::read_to_string(f.dir.path().join("audit.log")).unwrap();
    let requested = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .rfind(|v| v["event"]["kind"] == "approval_requested")
        .unwrap();
    assert_eq!(requested["event"]["reason"], REASON);
    assert_eq!(
        requested["event"]["corrects_entry_id"],
        original_id.to_string()
    );
}

#[test]
fn an_approved_correction_compensates_without_touching_the_original() {
    let mut f = fixture(false);
    let seq = posted_original(&mut f, 40_000);
    let before = f.ledger.get_entry_by_sequence(seq).unwrap();
    let rec = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 40_192, REASON),
        )
        .unwrap()
        .record;

    let done = f
        .service
        .approve(
            &mut f.ledger,
            &actor("carol", Role::Operator),
            rec.id,
            |_| {},
        )
        .unwrap();
    assert_eq!(done.posted.len(), 2);

    let after = f.ledger.get_entry_by_sequence(seq).unwrap();
    assert_eq!(
        after.content_hash, before.content_hash,
        "the original is never rewritten"
    );
    assert_eq!(after.chain_hash, before.chain_hash);
    assert_eq!(
        f.ledger.status_of_entry(&after),
        vledger_ledger::entry::EntryStatus::Reversed
    );

    let reversal = f
        .ledger
        .get_entry_by_sequence(done.posted[0].sequence)
        .unwrap();
    let corrected = f
        .ledger
        .get_entry_by_sequence(done.posted[1].sequence)
        .unwrap();
    assert_eq!(
        reversal.reverses_entry_id,
        Some(before.id),
        "the reversal links the original"
    );
    assert_eq!(f.ledger.reversed_by(&before.id), Some(reversal.id));
    for (entry, role) in [(&reversal, "reversal"), (&corrected, "corrected_entry")] {
        let meta = metadata(entry);
        assert_eq!(meta["correction"]["role"], role);
        assert_eq!(
            meta["correction"]["original_entry_id"],
            before.id.to_string()
        );
        assert_eq!(meta["correction"]["reason"], REASON);
        assert_eq!(meta["correction"]["requested_by"], "alice");
        assert_eq!(meta["correction"]["agent_session"], "sess-1");
        assert_eq!(
            meta["correction"]["approved_by"],
            serde_json::json!(["carol"])
        );
        assert_eq!(meta["correction"]["approval_id"], rec.id.to_string());
        assert_eq!(entry.approved_by.as_deref(), Some("carol"));
        assert!(entry.verify_hashes(), "{role} must be hash-consistent");
    }
    assert_eq!(
        metadata(&corrected)["correction"]["reversal_entry_id"],
        reversal.id.to_string()
    );

    for (posted, entry) in done.posted.iter().zip([&reversal, &corrected]) {
        assert_eq!(posted.chain_hash, hex::encode(entry.chain_hash));
    }
    f.ledger.verify_chain_integrity().unwrap();

    let text = std::fs::read_to_string(f.dir.path().join("audit.log")).unwrap();
    let posted: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .filter(|v| v["event"]["approval_id"] == rec.id.to_string())
        .filter(|v| v["event"]["kind"] == "approved_entry_posted")
        .collect();
    assert_eq!(posted.len(), 2);
    for event in &posted {
        assert_eq!(event["event"]["corrects_entry_id"], before.id.to_string());
    }
    assert_eq!(
        posted[0]["event"]["entry_chain_hash"],
        hex::encode(reversal.chain_hash)
    );
}

#[test]
fn a_reason_is_mandatory() {
    let mut f = fixture(false);
    let seq = posted_original(&mut f, 500);
    for reason in ["", "   ", "typo", &"x".repeat(1001)] {
        let err = f
            .service
            .prepare_correction(
                &mut f.ledger,
                &agent_of("alice"),
                &correction(seq, 600, reason),
            )
            .unwrap_err();
        assert!(err.to_string().contains("reason"), "{reason:?}: {err}");
    }
}

#[test]
fn corrections_reject_bad_input() {
    let mut f = fixture(false);
    let agent = agent_of("alice");
    assert!(f
        .service
        .prepare_correction(&mut f.ledger, &agent, &correction(99, 10, REASON))
        .is_err());
    let seq = posted_original(&mut f, 500);
    for amount in [0, -5, 500] {
        assert!(
            f.service
                .prepare_correction(&mut f.ledger, &agent, &correction(seq, amount, REASON))
                .is_err(),
            "{amount}"
        );
    }
}

#[test]
fn a_corrected_entry_cannot_be_corrected_again() {
    let mut f = fixture(false);
    let seq = posted_original(&mut f, 500);
    let rec = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 600, REASON),
        )
        .unwrap()
        .record;
    f.service
        .approve(
            &mut f.ledger,
            &actor("carol", Role::Operator),
            rec.id,
            |_| {},
        )
        .unwrap();
    let err = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 700, REASON),
        )
        .unwrap_err();
    assert!(err.to_string().contains("Reversed"), "{err}");
}

#[test]
fn approval_fails_if_someone_else_reversed_the_original_meanwhile() {
    let mut f = fixture(false);
    let seq = posted_original(&mut f, 500);
    let original_id = f.ledger.get_entry_by_sequence(seq).unwrap().id;
    let rec = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 600, REASON),
        )
        .unwrap()
        .record;
    f.ledger
        .reverse_entry(original_id, "manual void", "main")
        .unwrap();
    let count = f.ledger.entry_count();

    let err = f
        .service
        .approve(
            &mut f.ledger,
            &actor("carol", Role::Operator),
            rec.id,
            |_| {},
        )
        .unwrap_err();
    assert!(err.to_string().contains("reject this request"), "{err}");
    assert_eq!(f.ledger.entry_count(), count, "nothing more is posted");
    let pending = f
        .service
        .get(&actor("carol", Role::Operator), rec.id)
        .unwrap()
        .unwrap();
    assert_eq!(pending.status, ApprovalStatus::Pending);
}

#[test]
fn a_retried_approval_reuses_its_own_reversal() {
    let mut f = fixture(false);
    let seq = posted_original(&mut f, 500);
    let original_id = f.ledger.get_entry_by_sequence(seq).unwrap().id;
    let rec = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 600, REASON),
        )
        .unwrap()
        .record;
    // Simulate a crash after this request's reversal was committed.
    let marker = serde_json::json!({ "correction": { "approval_id": rec.id } }).to_string();
    let reversal = f
        .ledger
        .reverse_with(
            original_id,
            vledger_ledger::ReversalDetails {
                description: "Reversal".into(),
                domain: "main".into(),
                approved_by: Some("carol".into()),
                metadata: Some(marker),
            },
        )
        .unwrap();

    let done = f
        .service
        .approve(
            &mut f.ledger,
            &actor("carol", Role::Operator),
            rec.id,
            |_| {},
        )
        .unwrap();
    assert_eq!(
        done.posted[0].entry_id, reversal.id,
        "the earlier reversal is reused"
    );
    assert_eq!(
        f.ledger.entry_count(),
        3,
        "original, one reversal, one corrected entry"
    );
}

#[test]
fn a_tampered_original_is_not_corrected() {
    let mut f = fixture(false);
    let seq = posted_original(&mut f, 500);
    let rec = f
        .service
        .prepare_correction(
            &mut f.ledger,
            &agent_of("alice"),
            &correction(seq, 600, REASON),
        )
        .unwrap()
        .record;
    assert!(f.ledger.tamper_entry_for_demo(seq, "altered".into()));
    let count = f.ledger.entry_count();

    let err = f
        .service
        .approve(
            &mut f.ledger,
            &actor("carol", Role::Operator),
            rec.id,
            |_| {},
        )
        .unwrap_err();
    assert!(err.to_string().contains("hash verification"), "{err}");
    assert_eq!(f.ledger.entry_count(), count);
}

#[test]
fn the_policy_file_sets_per_currency_thresholds() {
    let dir = TempDir::new().unwrap();
    assert_eq!(
        ApprovalPolicy::load(dir.path()).unwrap(),
        ApprovalPolicy::default()
    );
    std::fs::write(
        dir.path().join(POLICY_FILE),
        r#"{"dual_approval_threshold": {"default": 500, "jpy": 100000}}"#,
    )
    .unwrap();
    let policy = ApprovalPolicy::load(dir.path()).unwrap();
    assert_eq!(policy.threshold("USD"), 500);
    assert_eq!(policy.threshold("JPY"), 100_000);
}

#[test]
fn an_invalid_policy_file_is_an_error() {
    let dir = TempDir::new().unwrap();
    for text in [
        "{not json",
        r#"{"dual_approval_threshold": {"default": 0}}"#,
        r#"{"dual_approval_threshold": {}, "typo": 1}"#,
    ] {
        std::fs::write(dir.path().join(POLICY_FILE), text).unwrap();
        assert!(ApprovalPolicy::load(dir.path()).is_err(), "{text}");
    }
}

#[test]
fn a_scoped_agent_cannot_prepare_entries_for_another_tenant() {
    let mut f = fixture(false);
    let mut scoped = agent_of("alice");
    scoped.scope = AccessScope::from_option(Some("other".into()));
    let err = f
        .service
        .prepare(
            &mut f.ledger,
            &scoped,
            RequestKind::Entry,
            vec![spec(100)],
            "k1",
        )
        .unwrap_err();
    assert!(err.to_string().contains("failed validation"), "{err}");
    assert!(f
        .service
        .list_pending(&actor("bob", Role::Operator))
        .is_empty());
}
