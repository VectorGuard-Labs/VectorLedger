//! Four-eyes queue hardening tests added during the VectorGuard TestAssure audit.
//!
//! The audit found the module header claims cover concurrent-approval
//! protection but no concurrency test existed.  Two approvers acting at the
//! same instant must post the entry exactly once.

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    use tempfile::TempDir;

    use crate::queue::FourEyesQueue;

    fn queue() -> (TempDir, FourEyesQueue) {
        let dir = TempDir::new().unwrap();
        let q = FourEyesQueue::open(dir.path().join("approvals")).unwrap();
        (dir, q)
    }

    #[test]
    #[ignore = "DEFECT (P0): FourEyesQueue::approve() has a TOCTOU race — the pending \
                lookup, post_fn call and removal are not atomic, so two concurrent \
                approvers both post the same entry"]
    fn two_concurrent_approvals_post_the_entry_exactly_once() {
        let (_dir, q) = queue();
        let q = Arc::new(q);
        let record = q
            .submit(b"entry-bytes", "wire transfer", "tenant-a", "submitter")
            .unwrap();

        let posts = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(2));

        let mut handles = Vec::new();
        for approver in ["approver-1", "approver-2"] {
            let q = q.clone();
            let posts = Arc::clone(&posts);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                q.approve(record.id, approver, |_bytes| {
                    posts.fetch_add(1, Ordering::SeqCst);
                    // Widen the window in which both approvers believe the
                    // record is still pending.
                    thread::sleep(Duration::from_millis(100));
                    Ok(())
                })
            }));
        }
        for h in handles {
            let _ = h.join();
        }

        assert_eq!(
            posts.load(Ordering::SeqCst),
            1,
            "a four-eyes entry must be posted exactly once even under concurrent approval"
        );
        assert!(
            q.list_pending().is_empty(),
            "no pending record may remain after approval"
        );
    }

    #[test]
    #[ignore = "DEFECT (P1): self-approval detection uses exact string comparison, so the \
                same principal can approve their own submission by changing case"]
    fn self_approval_is_rejected_case_insensitively() {
        let (_dir, q) = queue();
        let record = q
            .submit(b"entry-bytes", "wire transfer", "tenant-a", "Alice")
            .unwrap();
        let result = q.approve(record.id, "alice", |_| Ok(()));
        assert!(
            result.is_err(),
            "self-approval must not be bypassable by changing the case of the user id"
        );
        assert_eq!(q.list_pending().len(), 1, "record must remain pending");
    }

    #[test]
    #[ignore = "DEFECT (P1): self-approval detection uses exact string comparison, so \
                whitespace padding bypasses the dual-control check"]
    fn self_approval_is_rejected_with_surrounding_whitespace() {
        let (_dir, q) = queue();
        let record = q
            .submit(b"entry-bytes", "wire transfer", "tenant-a", "alice")
            .unwrap();
        let result = q.approve(record.id, " alice ", |_| Ok(()));
        assert!(
            result.is_err(),
            "self-approval must not be bypassable with whitespace padding"
        );
        assert_eq!(q.list_pending().len(), 1, "record must remain pending");
    }

    #[test]
    fn failed_post_leaves_record_pending_and_is_retryable() {
        let (_dir, q) = queue();
        let record = q
            .submit(b"entry-bytes", "wire", "tenant-a", "submitter")
            .unwrap();
        let first = q.approve(
            record.id,
            "approver-1",
            |_| Err("ledger unavailable".into()),
        );
        assert!(first.is_err(), "a failing post_fn must surface an error");
        assert_eq!(
            q.list_pending().len(),
            1,
            "record must stay pending after failure"
        );

        let second = q.approve(record.id, "approver-2", |_| Ok(()));
        assert!(second.is_ok(), "a retry by another approver must succeed");
        assert!(q.list_pending().is_empty());
    }
}
