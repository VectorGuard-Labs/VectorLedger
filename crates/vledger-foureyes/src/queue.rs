//! The approval queue.
//!
//! Every state change writes its audit event first; if the audit write fails
//! the change is not made.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::Utc;
use tracing::{info, warn};
use uuid::Uuid;
use vledger_audit::{AuditEventKind, AuditLog};

use crate::error::ApprovalError;
use crate::record::{
    ApprovalRecord, ApprovalStatus, NewRequest, PostedEntry, RequestKind, Signoff,
};

const PENDING: &str = "pending.jsonl";
const APPROVED: &str = "approved.jsonl";
const REJECTED: &str = "rejected.jsonl";

/// Compare two principals case-insensitively, ignoring surrounding whitespace.
fn same_principal(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Releases an in-flight decision claim when dropped.
struct DecisionClaim<'a> {
    in_flight: &'a Mutex<HashSet<Uuid>>,
    id: Uuid,
}

impl Drop for DecisionClaim<'_> {
    fn drop(&mut self) {
        lock(self.in_flight).remove(&self.id);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding the lock leaves plain data behind; the on-disk
    // files remain the source of truth, so recovering the guard is safe.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Result of [`ApprovalQueue::submit`].
#[derive(Debug)]
pub struct Submission {
    pub record: ApprovalRecord,
    /// False when an earlier request with the same idempotency key and the
    /// same entries was returned instead of creating a new one.
    pub created: bool,
}

/// Durable queue of requests awaiting human approval. Thread-safe; wrap in
/// `Arc` to share.
pub struct ApprovalQueue {
    dir: PathBuf,
    pending: Mutex<HashMap<Uuid, ApprovalRecord>>,
    in_flight: Mutex<HashSet<Uuid>>,
    /// Serializes submissions so two requests with one idempotency key
    /// cannot both be created.
    submit_lock: Mutex<()>,
    audit_log: Arc<AuditLog>,
}

impl ApprovalQueue {
    /// Open (or create) the queue in `queue_dir`, recording every action in
    /// `audit_log`.
    ///
    /// # Errors
    /// Returns an I/O error if the directory or pending file cannot be read.
    pub fn open(
        queue_dir: impl AsRef<Path>,
        audit_log: Arc<AuditLog>,
    ) -> Result<Self, ApprovalError> {
        let dir = queue_dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let pending: HashMap<Uuid, ApprovalRecord> = read_records(&dir.join(PENDING))?
            .into_iter()
            .map(|r| (r.id, r))
            .collect();
        info!(dir = %dir.display(), pending = pending.len(), "Approval queue opened");
        Ok(Self {
            dir,
            pending: Mutex::new(pending),
            in_flight: Mutex::new(HashSet::new()),
            submit_lock: Mutex::new(()),
            audit_log,
        })
    }

    /// Submit a request. Resubmitting an idempotency key that is pending or
    /// approved with the same entries returns that request unchanged.
    ///
    /// # Errors
    /// [`ApprovalError::IdempotencyConflict`] when the key was used for
    /// different entries; [`ApprovalError::Invalid`] for an empty request or
    /// zero required approvals; audit or I/O errors otherwise.
    pub fn submit(&self, request: NewRequest) -> Result<Submission, ApprovalError> {
        validate_request(&request)?;
        let _serialized = lock(&self.submit_lock);
        if let Some(existing) = self.find_by_key(&request.idempotency_key)? {
            if existing.entries != request.entries {
                return Err(ApprovalError::IdempotencyConflict {
                    key: request.idempotency_key,
                    existing: existing.id,
                });
            }
            return Ok(Submission {
                record: existing,
                created: false,
            });
        }

        let record = ApprovalRecord {
            id: Uuid::new_v4(),
            status: ApprovalStatus::Pending,
            kind: request.kind,
            requested_by: request.requested_by,
            agent: request.agent,
            entries: request.entries,
            idempotency_key: request.idempotency_key,
            required_approvals: request.required_approvals,
            risk: request.risk,
            approvals: Vec::new(),
            rejected_by: None,
            reject_reason: None,
            submitted_at: Utc::now(),
            decided_at: None,
            posted: Vec::new(),
        };
        self.audit_log.append(requested_event(&record))?;

        let mut pending = lock(&self.pending);
        pending.insert(record.id, record.clone());
        self.write_pending(&pending)?;
        info!(id = %record.id, requested_by = %record.requested_by, "Approval requested");
        Ok(Submission {
            record,
            created: true,
        })
    }

    /// Record `approver`'s sign-off. When it is the last one required,
    /// `post_fn` posts the entries and the request becomes approved.
    ///
    /// Approving a request that is already approved returns it unchanged, so
    /// a retry after a crash never posts twice.
    ///
    /// # Errors
    /// [`ApprovalError::SelfApproval`] for the requester,
    /// [`ApprovalError::DuplicateApprover`] for someone who already signed,
    /// [`ApprovalError::PostFailed`] when `post_fn` fails (the request stays
    /// pending and can be approved again), and lookup, audit, or I/O errors.
    pub fn approve<F>(
        &self,
        id: Uuid,
        approver: &str,
        post_fn: F,
    ) -> Result<ApprovalRecord, ApprovalError>
    where
        F: FnOnce(&ApprovalRecord) -> Result<Vec<PostedEntry>, String>,
    {
        if let Some(done) = find_record(&self.dir.join(APPROVED), id)? {
            return Ok(done);
        }
        let mut record = self.pending_record(id)?;
        check_decider(&record, approver)?;
        if record
            .approvals
            .iter()
            .any(|s| same_principal(&s.approver, approver))
        {
            return Err(ApprovalError::DuplicateApprover(approver.to_string()));
        }
        let _claim = self.claim(id)?;

        record.approvals.push(Signoff {
            approver: approver.to_string(),
            at: Utc::now(),
        });
        self.audit_log.append(AuditEventKind::ApprovalGranted {
            approval_id: id,
            approver: approver.to_string(),
            approvals: u8::try_from(record.approvals.len()).unwrap_or(u8::MAX),
            required_approvals: record.required_approvals,
        })?;

        if record.approvals_remaining() > 0 {
            let mut pending = lock(&self.pending);
            pending.insert(id, record.clone());
            self.write_pending(&pending)?;
            info!(%id, %approver, remaining = record.approvals_remaining(), "Approval recorded");
            return Ok(record);
        }

        record.posted = post_fn(&record).map_err(ApprovalError::PostFailed)?;
        record.status = ApprovalStatus::Approved;
        record.decided_at = Some(Utc::now());
        self.finish(&record, APPROVED)?;
        info!(%id, %approver, "Approval complete; entries posted");
        Ok(record)
    }

    /// Reject a pending request. Nothing is posted.
    ///
    /// # Errors
    /// [`ApprovalError::SelfApproval`] for the requester,
    /// [`ApprovalError::Invalid`] for an empty reason, and lookup, audit, or
    /// I/O errors.
    pub fn reject(
        &self,
        id: Uuid,
        by: &str,
        reason: &str,
    ) -> Result<ApprovalRecord, ApprovalError> {
        if reason.trim().is_empty() {
            return Err(ApprovalError::Invalid(
                "a rejection reason is required".into(),
            ));
        }
        let mut record = self.pending_record(id)?;
        check_decider(&record, by)?;
        let _claim = self.claim(id)?;

        self.audit_log.append(AuditEventKind::ApprovalRejected {
            approval_id: id,
            rejected_by: by.to_string(),
            reason: reason.to_string(),
        })?;
        record.status = ApprovalStatus::Rejected;
        record.rejected_by = Some(by.to_string());
        record.reject_reason = Some(reason.to_string());
        record.decided_at = Some(Utc::now());
        self.finish(&record, REJECTED)?;
        info!(%id, %by, %reason, "Approval rejected");
        Ok(record)
    }

    /// Pending requests, oldest first.
    pub fn list_pending(&self) -> Vec<ApprovalRecord> {
        let mut records: Vec<ApprovalRecord> = lock(&self.pending).values().cloned().collect();
        records.sort_by_key(|r| r.submitted_at);
        records
    }

    /// Look up a request in any state.
    ///
    /// # Errors
    /// Returns an I/O error if the decided-records files cannot be read.
    pub fn get(&self, id: Uuid) -> Result<Option<ApprovalRecord>, ApprovalError> {
        if let Some(record) = lock(&self.pending).get(&id) {
            return Ok(Some(record.clone()));
        }
        if let Some(record) = find_record(&self.dir.join(APPROVED), id)? {
            return Ok(Some(record));
        }
        find_record(&self.dir.join(REJECTED), id)
    }

    fn pending_record(&self, id: Uuid) -> Result<ApprovalRecord, ApprovalError> {
        if let Some(record) = lock(&self.pending).get(&id) {
            return Ok(record.clone());
        }
        match self.get(id)? {
            Some(record) => Err(ApprovalError::NotPending(id, record.status.to_string())),
            None => Err(ApprovalError::NotFound(id)),
        }
    }

    fn claim(&self, id: Uuid) -> Result<DecisionClaim<'_>, ApprovalError> {
        if !lock(&self.in_flight).insert(id) {
            return Err(ApprovalError::ApprovalInProgress(id));
        }
        Ok(DecisionClaim {
            in_flight: &self.in_flight,
            id,
        })
    }

    fn find_by_key(&self, key: &str) -> Result<Option<ApprovalRecord>, ApprovalError> {
        let pending = lock(&self.pending);
        if let Some(record) = pending.values().find(|r| r.idempotency_key == key) {
            return Ok(Some(record.clone()));
        }
        drop(pending);
        Ok(read_records(&self.dir.join(APPROVED))?
            .into_iter()
            .find(|r| r.idempotency_key == key))
    }

    /// Append a decided record and drop it from the pending set.
    fn finish(&self, record: &ApprovalRecord, file: &str) -> Result<(), ApprovalError> {
        append_record(&self.dir.join(file), record)?;
        let mut pending = lock(&self.pending);
        pending.remove(&record.id);
        self.write_pending(&pending)
    }

    /// Atomically replace the pending file with `pending`.
    fn write_pending(&self, pending: &HashMap<Uuid, ApprovalRecord>) -> Result<(), ApprovalError> {
        let path = self.dir.join(PENDING);
        let tmp_path = self.dir.join(format!("{PENDING}.tmp"));
        let mut tmp = create_private(&tmp_path)?;
        for record in pending.values() {
            writeln!(tmp, "{}", to_line(record)?)?;
        }
        tmp.sync_all()?;
        std::fs::rename(&tmp_path, &path)?;
        Ok(())
    }
}

fn validate_request(request: &NewRequest) -> Result<(), ApprovalError> {
    if request.entries.is_empty() {
        return Err(ApprovalError::Invalid(
            "a request needs at least one entry".into(),
        ));
    }
    if request.required_approvals == 0 {
        return Err(ApprovalError::Invalid(
            "at least one approval must be required".into(),
        ));
    }
    if request.idempotency_key.trim().is_empty() {
        return Err(ApprovalError::Invalid(
            "an idempotency key is required".into(),
        ));
    }
    if request.requested_by.trim().is_empty() {
        return Err(ApprovalError::Invalid(
            "the requesting user is unknown".into(),
        ));
    }
    Ok(())
}

fn check_decider(record: &ApprovalRecord, decider: &str) -> Result<(), ApprovalError> {
    if decider.trim().is_empty() || same_principal(&record.requested_by, decider) {
        return Err(ApprovalError::SelfApproval(decider.to_string()));
    }
    Ok(())
}

fn requested_event(record: &ApprovalRecord) -> AuditEventKind {
    AuditEventKind::ApprovalRequested {
        approval_id: record.id,
        request_kind: record.kind.name().to_string(),
        requested_by: record.requested_by.clone(),
        agent_session: record.agent.as_ref().map(|a| a.session_id.clone()),
        agent_client: record.agent.as_ref().map(|a| a.client_name.clone()),
        entry_count: record.entries.len(),
        amount_sum: record.amount_sum(),
        currency: record.currency().to_string(),
        domain: record.domain().to_string(),
        required_approvals: record.required_approvals,
        risk: record.risk.clone(),
        idempotency_key: record.idempotency_key.clone(),
        corrects_entry_id: match &record.kind {
            RequestKind::Correction {
                original_entry_id, ..
            } => Some(*original_entry_id),
            RequestKind::Entry => None,
        },
        reason: match &record.kind {
            RequestKind::Correction { reason, .. } => Some(reason.clone()),
            RequestKind::Entry => None,
        },
    }
}

fn to_line(record: &ApprovalRecord) -> Result<String, ApprovalError> {
    serde_json::to_string(record).map_err(|e| ApprovalError::Serialisation(e.to_string()))
}

fn append_record(path: &Path, record: &ApprovalRecord) -> Result<(), ApprovalError> {
    if !path.exists() {
        drop(create_private(path)?);
    }
    let mut file = OpenOptions::new().append(true).open(path)?;
    writeln!(file, "{}", to_line(record)?)?;
    file.sync_all()?;
    Ok(())
}

fn read_records(path: &Path) -> Result<Vec<ApprovalRecord>, ApprovalError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    for line in BufReader::new(File::open(path)?).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<ApprovalRecord>(&line) {
            Ok(record) => records.push(record),
            Err(e) => warn!(path = %path.display(), "Skipping unreadable approval record: {e}"),
        }
    }
    Ok(records)
}

fn find_record(path: &Path, id: Uuid) -> Result<Option<ApprovalRecord>, ApprovalError> {
    Ok(read_records(path)?.into_iter().find(|r| r.id == id))
}

/// Create (truncate) a file readable only by its owner. Approval records hold
/// financial data.
fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
