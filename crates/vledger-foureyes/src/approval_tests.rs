//! Approval queue behaviour: submission, idempotency, sign-off rules,
//! posting, rejection, persistence, and audit records.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tempfile::TempDir;
use uuid::Uuid;
use vledger_audit::AuditLog;
use vledger_sql::planner::EntrySpec;

use crate::{
    AgentContext, ApprovalError, ApprovalQueue, ApprovalStatus, NewRequest, PostedEntry,
    RequestKind,
};

struct Fixture {
    dir: TempDir,
    audit: Arc<AuditLog>,
    queue: ApprovalQueue,
}

fn fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let audit = Arc::new(AuditLog::open(dir.path().join("audit.log")).unwrap());
    let queue = ApprovalQueue::open(dir.path().join("foureyes"), audit.clone()).unwrap();
    Fixture { dir, audit, queue }
}

fn reopen(f: &Fixture) -> ApprovalQueue {
    ApprovalQueue::open(f.dir.path().join("foureyes"), f.audit.clone()).unwrap()
}

fn spec(amount: i64) -> EntrySpec {
    EntrySpec {
        description: "Wire to vendor".into(),
        debit_account: "AP".into(),
        credit_account: "CASH".into(),
        amount,
        currency: "USD".into(),
        external_ref: None,
        idempotency_key: Some("req-1:0".into()),
        domain: "main".into(),
        metadata: None,
    }
}

fn request(key: &str, required: u8) -> NewRequest {
    NewRequest {
        kind: RequestKind::Entry,
        requested_by: "alice".into(),
        agent: Some(AgentContext {
            session_id: "sess-1".into(),
            client_name: "vledger-ollama-agent".into(),
        }),
        entries: vec![spec(5_000)],
        idempotency_key: key.into(),
        required_approvals: required,
        risk: "agent-prepared entry".into(),
    }
}

fn posted(seq: u64) -> Vec<PostedEntry> {
    vec![PostedEntry {
        entry_id: Uuid::nil(),
        sequence: seq,
        chain_hash: String::new(),
    }]
}

fn audit_kinds(f: &Fixture) -> Vec<String> {
    let text = std::fs::read_to_string(f.dir.path().join("audit.log")).unwrap();
    text.lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["event"]["kind"].as_str().unwrap().to_string()
        })
        .collect()
}

#[test]
fn submit_creates_a_pending_request_with_identity() {
    let f = fixture();
    let sub = f.queue.submit(request("k1", 1)).unwrap();
    assert!(sub.created);
    let rec = sub.record;
    assert_eq!(rec.status, ApprovalStatus::Pending);
    assert_eq!(rec.requested_by, "alice");
    assert_eq!(rec.agent.as_ref().unwrap().session_id, "sess-1");
    assert_eq!(rec.approvals_remaining(), 1);
    assert_eq!(f.queue.list_pending().len(), 1);
}

#[test]
fn resubmitting_a_key_returns_the_same_request() {
    let f = fixture();
    let first = f.queue.submit(request("k1", 1)).unwrap().record;
    let again = f.queue.submit(request("k1", 1)).unwrap();
    assert!(!again.created);
    assert_eq!(again.record.id, first.id);
    assert_eq!(f.queue.list_pending().len(), 1);
}

#[test]
fn reusing_a_key_for_different_entries_is_refused() {
    let f = fixture();
    f.queue.submit(request("k1", 1)).unwrap();
    let mut other = request("k1", 1);
    other.entries = vec![spec(9_999)];
    let err = f.queue.submit(other).unwrap_err();
    assert!(
        matches!(err, ApprovalError::IdempotencyConflict { .. }),
        "{err:?}"
    );
}

#[test]
fn an_approved_key_is_still_idempotent() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    f.queue.approve(id, "bob", |_| Ok(posted(1))).unwrap();
    let again = f.queue.submit(request("k1", 1)).unwrap();
    assert!(!again.created);
    assert_eq!(again.record.status, ApprovalStatus::Approved);
}

#[test]
fn invalid_requests_are_refused() {
    let f = fixture();
    let mut empty = request("k1", 1);
    empty.entries.clear();
    assert!(matches!(
        f.queue.submit(empty),
        Err(ApprovalError::Invalid(_))
    ));
    assert!(matches!(
        f.queue.submit(request("k2", 0)),
        Err(ApprovalError::Invalid(_))
    ));
    assert!(matches!(
        f.queue.submit(request(" ", 1)),
        Err(ApprovalError::Invalid(_))
    ));
}

#[test]
fn the_requester_cannot_approve_or_reject_in_any_spelling() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    for who in ["alice", "ALICE", "  alice ", ""] {
        let err = f.queue.approve(id, who, |_| Ok(posted(1))).unwrap_err();
        assert!(
            matches!(err, ApprovalError::SelfApproval(_)),
            "{who:?}: {err:?}"
        );
        let err = f.queue.reject(id, who, "no").unwrap_err();
        assert!(
            matches!(err, ApprovalError::SelfApproval(_)),
            "{who:?}: {err:?}"
        );
    }
    assert!(!f
        .queue
        .approve(id, "alice2", |_| Ok(posted(1)))
        .unwrap()
        .posted
        .is_empty());
}

#[test]
fn one_approval_posts_when_one_is_required() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    let calls = AtomicUsize::new(0);
    let rec = f
        .queue
        .approve(id, "bob", |r| {
            calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(r.approvers(), vec!["bob".to_string()]);
            Ok(posted(7))
        })
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(rec.status, ApprovalStatus::Approved);
    assert_eq!(rec.posted[0].sequence, 7);
    assert!(f.queue.list_pending().is_empty());
}

#[test]
fn two_distinct_approvers_are_needed_when_two_are_required() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 2)).unwrap().record.id;
    let first = f
        .queue
        .approve(id, "bob", |_| {
            panic!("must not post after the first approval")
        })
        .unwrap();
    assert_eq!(first.status, ApprovalStatus::Pending);
    assert_eq!(first.approvals_remaining(), 1);

    let err = f.queue.approve(id, "Bob", |_| Ok(posted(1))).unwrap_err();
    assert!(
        matches!(err, ApprovalError::DuplicateApprover(_)),
        "{err:?}"
    );

    let done = f.queue.approve(id, "carol", |_| Ok(posted(1))).unwrap();
    assert_eq!(done.status, ApprovalStatus::Approved);
    assert_eq!(
        done.approvers(),
        vec!["bob".to_string(), "carol".to_string()]
    );
}

#[test]
fn a_failed_post_leaves_the_request_pending_and_retryable() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    let err = f
        .queue
        .approve(id, "bob", |_| Err("ledger offline".into()))
        .unwrap_err();
    assert!(matches!(err, ApprovalError::PostFailed(_)), "{err:?}");
    let pending = f.queue.get(id).unwrap().unwrap();
    assert_eq!(pending.status, ApprovalStatus::Pending);
    assert!(
        pending.approvals.is_empty(),
        "a failed final sign-off is not kept"
    );
    f.queue.approve(id, "bob", |_| Ok(posted(1))).unwrap();
}

#[test]
fn approving_twice_never_posts_twice() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    f.queue.approve(id, "bob", |_| Ok(posted(1))).unwrap();
    let again = f
        .queue
        .approve(id, "carol", |_| {
            panic!("an approved request must not post again")
        })
        .unwrap();
    assert_eq!(again.approvers(), vec!["bob".to_string()]);
}

#[test]
fn concurrent_final_approvals_post_exactly_once() {
    let f = Arc::new(fixture());
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    let posts = Arc::new(AtomicUsize::new(0));
    let handles: Vec<_> = ["bob", "carol", "dave", "erin"]
        .into_iter()
        .map(|who| {
            let f = f.clone();
            let posts = posts.clone();
            std::thread::spawn(move || {
                let _ = f.queue.approve(id, who, |_| {
                    posts.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    Ok(posted(1))
                });
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(posts.load(Ordering::SeqCst), 1);
}

#[test]
fn rejection_needs_a_reason_and_blocks_later_approval() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    assert!(matches!(
        f.queue.reject(id, "bob", " "),
        Err(ApprovalError::Invalid(_))
    ));
    let rec = f.queue.reject(id, "bob", "wrong vendor").unwrap();
    assert_eq!(rec.status, ApprovalStatus::Rejected);
    assert_eq!(rec.reject_reason.as_deref(), Some("wrong vendor"));

    let err = f.queue.approve(id, "carol", |_| Ok(posted(1))).unwrap_err();
    assert!(matches!(err, ApprovalError::NotPending(_, _)), "{err:?}");
    assert_eq!(
        f.queue.get(id).unwrap().unwrap().status,
        ApprovalStatus::Rejected
    );
}

#[test]
fn unknown_ids_are_reported() {
    let f = fixture();
    let id = Uuid::new_v4();
    assert!(matches!(
        f.queue.approve(id, "bob", |_| Ok(posted(1))),
        Err(ApprovalError::NotFound(_))
    ));
    assert!(matches!(
        f.queue.reject(id, "bob", "x"),
        Err(ApprovalError::NotFound(_))
    ));
    assert!(f.queue.get(id).unwrap().is_none());
}

#[test]
fn partial_approvals_survive_a_restart() {
    let f = fixture();
    let id = f.queue.submit(request("k1", 2)).unwrap().record.id;
    f.queue.approve(id, "bob", |_| Ok(posted(1))).unwrap();

    let queue = reopen(&f);
    let rec = queue.get(id).unwrap().unwrap();
    assert_eq!(rec.approvers(), vec!["bob".to_string()]);
    let err = queue.approve(id, "bob", |_| Ok(posted(1))).unwrap_err();
    assert!(matches!(err, ApprovalError::DuplicateApprover(_)));
    queue.approve(id, "carol", |_| Ok(posted(1))).unwrap();
    assert!(reopen(&f).list_pending().is_empty());
}

#[test]
fn every_action_is_audited_with_requester_and_agent() {
    let f = fixture();
    let a = f.queue.submit(request("k1", 2)).unwrap().record.id;
    f.queue.approve(a, "bob", |_| Ok(posted(1))).unwrap();
    f.queue.approve(a, "carol", |_| Ok(posted(1))).unwrap();
    let b = f.queue.submit(request("k2", 1)).unwrap().record.id;
    f.queue.reject(b, "bob", "duplicate").unwrap();

    assert_eq!(
        audit_kinds(&f),
        [
            "approval_requested",
            "approval_granted",
            "approval_granted",
            "approval_requested",
            "approval_rejected"
        ]
    );
    let first: serde_json::Value = serde_json::from_str(
        std::fs::read_to_string(f.dir.path().join("audit.log"))
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(first["event"]["requested_by"], "alice");
    assert_eq!(first["event"]["agent_session"], "sess-1");
    assert_eq!(first["event"]["required_approvals"], 2);
    f.audit.verify_chain().unwrap();
}

#[cfg(unix)]
#[test]
fn queue_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    let id = f.queue.submit(request("k1", 1)).unwrap().record.id;
    f.queue.approve(id, "bob", |_| Ok(posted(1))).unwrap();
    for name in ["pending.jsonl", "approved.jsonl"] {
        let mode = std::fs::metadata(f.dir.path().join("foureyes").join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}
