//! Approval records — the durable state of a request awaiting human sign-off.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vledger_sql::planner::EntrySpec;

/// Lifecycle status of an approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    /// Waiting for one or more approvers.
    Pending,
    /// Fully approved and every entry posted.
    Approved,
    /// Rejected — no entry was posted.
    Rejected,
}

impl std::fmt::Display for ApprovalStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Approved => write!(f, "approved"),
            Self::Rejected => write!(f, "rejected"),
        }
    }
}

/// What a request will post once approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RequestKind {
    /// One new journal entry.
    Entry,
    /// A reversal of the original entry followed by its corrected entry.
    /// The original is never modified.
    Correction {
        original_sequence: u64,
        original_entry_id: Uuid,
        /// Why the original is wrong. Required, and stored on both new
        /// entries' hash-protected metadata.
        reason: String,
    },
}

impl RequestKind {
    /// Short name used in audit events.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Entry => "entry",
            Self::Correction { .. } => "correction",
        }
    }
}

/// The AI agent session that prepared a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentContext {
    /// MCP session ID.
    pub session_id: String,
    /// Client name the agent reported in `initialize`.
    pub client_name: String,
}

/// One approver's sign-off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signoff {
    pub approver: String,
    pub at: DateTime<Utc>,
}

/// A ledger entry posted when a request was approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostedEntry {
    pub entry_id: Uuid,
    pub sequence: u64,
    /// Hex chain hash of the committed entry, so the record (and its audit
    /// event) can be checked against `VERIFY_ENTRY` / `VERIFY_CHAIN`.
    pub chain_hash: String,
}

/// A request as submitted, before the queue assigns an ID.
#[derive(Debug, Clone)]
pub struct NewRequest {
    pub kind: RequestKind,
    /// Authenticated user who asked for the entries.
    pub requested_by: String,
    /// Present when an AI agent prepared the request.
    pub agent: Option<AgentContext>,
    /// Entries to post, in order, once approved.
    pub entries: Vec<EntrySpec>,
    /// Caller-supplied key; resubmitting the same key returns the same request.
    pub idempotency_key: String,
    /// Number of distinct approvers (none of them the requester) needed.
    pub required_approvals: u8,
    /// Why `required_approvals` has its value.
    pub risk: String,
}

/// A durable approval record stored in the queue's JSONL files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub id: Uuid,
    pub status: ApprovalStatus,
    pub kind: RequestKind,
    pub requested_by: String,
    pub agent: Option<AgentContext>,
    pub entries: Vec<EntrySpec>,
    pub idempotency_key: String,
    pub required_approvals: u8,
    pub risk: String,
    pub approvals: Vec<Signoff>,
    pub rejected_by: Option<String>,
    pub reject_reason: Option<String>,
    pub submitted_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
    pub posted: Vec<PostedEntry>,
}

impl ApprovalRecord {
    /// Sum of the entries' amounts in minor units.
    pub fn amount_sum(&self) -> i64 {
        self.entries.iter().map(|e| e.amount).sum()
    }

    /// Currency of the first entry (all entries in a request share one).
    pub fn currency(&self) -> &str {
        self.entries.first().map_or("", |e| e.currency.as_str())
    }

    /// Domain of the first entry (all entries in a request share one).
    pub fn domain(&self) -> &str {
        self.entries.first().map_or("", |e| e.domain.as_str())
    }

    /// Names of everyone who has signed off, in order.
    pub fn approvers(&self) -> Vec<String> {
        self.approvals.iter().map(|s| s.approver.clone()).collect()
    }

    /// Sign-offs still needed before the entries post.
    pub fn approvals_remaining(&self) -> u8 {
        let given = u8::try_from(self.approvals.len()).unwrap_or(u8::MAX);
        self.required_approvals.saturating_sub(given)
    }
}
