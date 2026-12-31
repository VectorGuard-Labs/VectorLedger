//! Wire protocol for VectorLedger.
//!
//! Simple newline-delimited JSON over a TLS stream:
//!
//! Authentication (must happen first):
//!   Client → {"auth": {"username": "alice", "password": "s3cr3t"}}
//!   Server → {"ok": true, "role": "operator", "token": "<hex-token>"}
//!          | {"ok": false, "error": "invalid credentials"}
//!
//! Subsequent requests (use token):
//!   Client → {"sql": "SELECT * FROM ledger", "token": "<hex-token>"}
//!   Server → {"ok": true, "rows": [...], "proof": {...}, "message": "..."}
//!          | {"ok": false, "error": "..."}
//!
//! Approval workflow (see [`ApprovalCommand`]):
//!   Client → {"approval": {"op": "list"}, "token": "<hex-token>"}
//!   Server → {"ok": true, "approval": [...], "message": "..."}
//!
//! Evidence (see [`EvidenceCommand`]):
//!   Client → {"evidence": {"op": "audit_log", "limit": 50}, "token": "<hex-token>"}
//!   Server → {"ok": true, "evidence": {...}}
//!
//! An MCP server acting for an AI agent adds `"agent": {"session_id": …,
//! "client_name": …}` to its auth frame. That connection may read and
//! prepare entries but cannot write with SQL or approve/reject.

use serde::{Deserialize, Serialize};
use vledger_sql::result::{MerkleProof, Row};

/// An authentication sub-object in the first request frame.
#[derive(Debug, Deserialize)]
pub struct AuthCredentials {
    pub username: String,
    pub password: String,
    /// Present when an MCP server authenticates on behalf of an AI agent.
    #[serde(default)]
    pub agent: Option<vledger_foureyes::AgentContext>,
}

/// A request frame sent by the client.
#[derive(Debug, Deserialize)]
pub struct Request {
    /// SQL statement (absent on an auth-only request).
    pub sql: Option<String>,
    /// Credentials — present on the first request to establish a session.
    pub auth: Option<AuthCredentials>,
    /// Session token from a prior auth response.
    pub token: Option<String>,
    /// When true, attach a Merkle proof to the response.
    #[serde(default)]
    pub with_proof: bool,
    /// Admin command (e.g. set_password). Requires admin role.
    pub admin: Option<AdminCommand>,
    /// Approval workflow command.
    pub approval: Option<ApprovalCommand>,
    /// Evidence command (inclusion proof, reconciliation, compliance check, audit log).
    pub evidence: Option<EvidenceCommand>,
}

/// An evidence command, run by the server against its own ledger, audit
/// log, and compliance evidence.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EvidenceCommand {
    /// Merkle inclusion proof for `sequence` within `[from_seq, to_seq]`.
    InclusionProof {
        sequence: u64,
        from_seq: u64,
        to_seq: u64,
    },
    /// Recompute one account's balance from its journal lines and return its
    /// latest `recent` lines (tenant-scoped).
    ReconcileAccount {
        account: String,
        #[serde(default)]
        recent: usize,
    },
    /// Counts, volumes, and integrity evidence for one domain over a period
    /// (tenant-scoped).
    PeriodSummary {
        #[serde(flatten)]
        query: crate::evidence::PeriodQuery,
    },
    /// Entries that break the large-amount, stale-pending, missing-reference,
    /// or failed-entry policies (tenant-scoped).
    PolicyScan {
        #[serde(flatten)]
        query: crate::evidence::PolicyQuery,
    },
    /// Gather, cross-check, and label the evidence about one entry
    /// (tenant-scoped; a checkpoint needs unrestricted admin/auditor).
    InvestigateEntry {
        #[serde(flatten)]
        query: crate::investigation::InvestigationQuery,
    },
    /// Sign a checkpoint at the newest entry (admin/auditor, unrestricted).
    CreateCheckpoint,
    /// Check the ledger against a checkpoint (admin/auditor, unrestricted).
    /// `checkpoint` is a caller-supplied checkpoint; otherwise
    /// `stored_checkpoint` (`latest` or a sequence) names one stored on the
    /// server, defaulting to the latest.
    VerifyCheckpoint {
        #[serde(default)]
        checkpoint: Option<crate::investigation::Checkpoint>,
        #[serde(default)]
        stored_checkpoint: Option<String>,
        #[serde(default)]
        trusted_pubkey: Option<String>,
    },
    /// SOC 2 or PCI-DSS evaluation (admin/auditor, unrestricted).
    ComplianceCheck {
        standard: String,
        from: Option<chrono::DateTime<chrono::Utc>>,
        to: Option<chrono::DateTime<chrono::Utc>>,
    },
    /// Recent audit events with a chain check (admin/auditor, unrestricted).
    AuditLog {
        #[serde(flatten)]
        query: crate::evidence::AuditQuery,
    },
}

/// An approval workflow command.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ApprovalCommand {
    /// Validate one entry and queue it for approval.
    PrepareEntry {
        entry: vledger_sql::planner::EntrySpec,
        idempotency_key: String,
    },
    /// Queue a reversal and corrected entry for an existing entry.
    RequestCorrection {
        sequence: u64,
        correct_amount_minor_units: i64,
        /// Why the original is wrong (required).
        reason: String,
    },
    /// Pending requests visible to the caller.
    List,
    /// One request in any state.
    Show { id: uuid::Uuid },
    /// Sign off on a request (people only; refused for agent connections).
    Approve { id: uuid::Uuid },
    /// Reject a request (people only; refused for agent connections).
    Reject { id: uuid::Uuid, reason: String },
}

/// An admin command sent by the client.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AdminCommand {
    /// Change a user's password.
    SetPassword {
        username: String,
        new_password: String,
    },
    /// Create a new user.
    CreateUser {
        username: String,
        password: String,
        role: String,
    },
    /// Delete a user.
    DeleteUser { username: String },
    /// Enable or disable a user.
    SetEnabled { username: String, enabled: bool },
    /// List all users.
    ListUsers,
    /// Change a user's role.
    SetRole { username: String, role: String },
}

/// A response frame sent to the client.
#[derive(Debug, Serialize)]
pub struct Response {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub columns: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<Vec<serde_json::Value>>,
    pub rows_affected: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof: Option<ProofJson>,
    pub message: String,
    /// Session token returned after successful authentication.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Role of the authenticated user.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Approval record(s) returned by an [`ApprovalCommand`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<serde_json::Value>,
    /// Result of an [`EvidenceCommand`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<serde_json::Value>,
}

/// JSON-serialisable proof summary.
#[derive(Debug, Serialize)]
pub struct ProofJson {
    pub root_hex: String,
    pub leaf_count: usize,
    pub verified: bool,
}

impl Response {
    pub fn ok(
        columns: Vec<String>,
        rows: Vec<Row>,
        rows_affected: usize,
        proof: Option<MerkleProof>,
        message: String,
    ) -> Self {
        let json_rows: Vec<Vec<serde_json::Value>> = rows
            .iter()
            .map(|r| {
                r.values
                    .iter()
                    .map(|v| serde_json::Value::String(v.to_string()))
                    .collect()
            })
            .collect();

        let proof_json = proof.map(|p| {
            let verified = p.leaf_proofs.iter().all(|lp| {
                let mut cur = lp.leaf_hash;
                for step in &lp.path {
                    cur = if step.sibling_is_left {
                        vledger_crypto::hash::hash_node(&step.sibling, &cur)
                    } else {
                        vledger_crypto::hash::hash_node(&cur, &step.sibling)
                    };
                }
                cur == p.root
            });
            ProofJson {
                root_hex: hex::encode(p.root),
                leaf_count: p.leaf_proofs.len(),
                verified,
            }
        });

        Self {
            ok: true,
            error: None,
            columns,
            rows: json_rows,
            rows_affected,
            proof: proof_json,
            message,
            token: None,
            role: None,
            approval: None,
            evidence: None,
        }
    }

    pub fn auth_ok(token: String, role: String) -> Self {
        Self {
            ok: true,
            error: None,
            columns: vec![],
            rows: vec![],
            rows_affected: 0,
            proof: None,
            message: "authenticated".into(),
            token: Some(token),
            role: Some(role),
            approval: None,
            evidence: None,
        }
    }

    /// A successful approval command carrying `approval` data.
    pub fn approval(message: impl Into<String>, approval: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            columns: vec![],
            rows: vec![],
            rows_affected: 0,
            proof: None,
            message: message.into(),
            token: None,
            role: None,
            approval: Some(approval),
            evidence: None,
        }
    }

    /// A successful evidence command carrying its result.
    pub fn evidence(evidence: serde_json::Value) -> Self {
        Self {
            ok: true,
            error: None,
            columns: vec![],
            rows: vec![],
            rows_affected: 0,
            proof: None,
            message: String::new(),
            token: None,
            role: None,
            approval: None,
            evidence: Some(evidence),
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(message.into()),
            columns: vec![],
            rows: vec![],
            rows_affected: 0,
            proof: None,
            message: String::new(),
            token: None,
            role: None,
            approval: None,
            evidence: None,
        }
    }
}
