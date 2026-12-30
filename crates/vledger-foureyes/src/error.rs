//! Approval queue error types.
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("I/O error in the approval queue: {0}")]
    Io(#[from] std::io::Error),

    #[error("Approval request {0} not found")]
    NotFound(Uuid),

    #[error("Approval request {0} is not pending (status: {1})")]
    NotPending(Uuid, String),

    #[error("'{0}' requested this entry and cannot approve or reject it")]
    SelfApproval(String),

    #[error("'{0}' has already approved this request; a different approver is required")]
    DuplicateApprover(String),

    #[error("Posting the approved entries failed; the request is still pending: {0}")]
    PostFailed(String),

    #[error("Approval request {0} is already being decided by another approver")]
    ApprovalInProgress(Uuid),

    #[error(
        "Idempotency key '{key}' was already used for request {existing} with different \
         entries. Use a new key for a different entry."
    )]
    IdempotencyConflict { key: String, existing: Uuid },

    #[error("Invalid approval request: {0}")]
    Invalid(String),

    #[error("Could not write the audit record, so nothing was changed: {0}")]
    Audit(#[from] vledger_audit::AuditError),

    #[error("Serialisation error: {0}")]
    Serialisation(String),
}
