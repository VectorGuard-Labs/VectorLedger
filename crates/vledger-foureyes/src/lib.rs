//! # vledger-foureyes
//!
//! Durable approval queue for journal entries that need human sign-off.
//!
//! ## Design
//! Entries are queued instead of posted when an AI agent prepares them
//! (MCP `prepare_entry` / `request_correction`) or when they touch an
//! account with `require_four_eyes = true`.
//!
//! 1. [`ApprovalQueue::submit`] stores the request with the requesting user,
//!    the agent session (if any), an idempotency key, and the number of
//!    approvals its risk requires. Resubmitting the same key returns the same
//!    request.
//! 2. [`ApprovalQueue::approve`] records a sign-off from a principal who is
//!    not the requester and has not already signed. The last required
//!    sign-off posts every entry through the caller's `post_fn`.
//! 3. [`ApprovalQueue::reject`] closes the request without posting.
//!
//! Every change writes an audit event first and is refused if that write
//! fails. Files live in `<data_dir>/foureyes/` with mode `0o600`.

#[cfg(test)]
mod approval_tests;
pub mod error;
pub mod queue;
pub mod record;

pub use error::ApprovalError;
pub use queue::{ApprovalQueue, Submission};
pub use record::{
    AgentContext, ApprovalRecord, ApprovalStatus, NewRequest, PostedEntry, RequestKind, Signoff,
};
