//! # vledger-mcp
//!
//! A [Model Context Protocol](https://spec.modelcontextprotocol.io) server that
//! exposes VectorLedger's SQL surface as AI-callable tools.
//!
//! ## Transport
//! HTTP with Server-Sent Events (SSE), as specified by MCP.
//! - `GET  /sse`      — client opens an SSE stream; server sends its endpoint URL
//! - `POST /message`  — client posts JSON-RPC 2.0 requests here
//!
//! ## Tools exposed
//! | Tool name            | Description |
//! |----------------------|-------------|
//! | `query_ledger`       | Run any read-only SELECT against the ledger |
//! | `prepare_entry`      | Validate an entry and queue it for human approval |
//! | `request_correction` | Queue a reversal + corrected entry for approval |
//! | `get_approval_status`| Report where an approval request stands |
//! | `get_balance`        | Return current balance for an account |
//! | `list_accounts`      | List all accounts (optional domain/currency filter) |
//! | `query_ledger_lines` | Query individual debit/credit lines |
//! | `verify_chain`       | Verify cryptographic chain integrity |
//! | `merkle_root`        | Compute Merkle root over a sequence range |
//!
//! ## Authorization model
//! Each `initialize` logs in a VectorLedger user (`Authorization: Basic`);
//! every tool runs with that user's role and tenant scope. Agents never post
//! entries: `prepare_entry` and `request_correction` validate and queue them,
//! and an operator or admin who is not the requester approves them outside
//! MCP with `vledger approval approve <id>`. All SQL from MCP is read-only.
//!
//! ## Usage
//! ```no_run
//! use std::sync::{Arc, RwLock};
//! use vledger_mcp::{McpServer, McpConfig};
//!
//! // The LedgerStore must already be opened and initialised.
//! // McpServer::run() binds and serves until the shutdown token fires.
//! ```

pub mod counter;
mod entry_tools;
mod evidence_tools;
mod money;
pub mod network;
mod requests;
pub mod session;
pub mod tools;

#[cfg(test)]
mod http_tests;

use std::sync::{Arc, RwLock};

use anyhow::Result;
use axum::extract::State;
use axum::response::sse::{Event, Sse};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{broadcast, Mutex};
use tokio_util::sync::CancellationToken;
use tracing::info;

use vledger_foureyes::AgentContext;
use vledger_ledger::LedgerStore;
use vledger_server::approvals::{Actor, ApprovalService};
use vledger_server::auth::{Session, UserStore};

pub use counter::{
    monthly_limit_for_tier, prepare_for_install, AgentQueryCounter, InstallOutcome,
    QueryLimitError, LIMIT_GROWTH, LIMIT_UNLIMITED,
};
pub use session::{
    LoginError, SessionError, SessionStore, AUTH_ERROR_CODE, SESSION_ERROR_CODE, SESSION_HEADER,
};

// ── Public configuration ──────────────────────────────────────────────────────

/// Configuration for the MCP server.
#[derive(Debug, Clone)]
pub struct McpConfig {
    /// Address to bind, e.g. `"127.0.0.1:3000"`.
    pub bind: String,
    /// Active license. Sets the monthly Agent Query limit and the key that
    /// signs the query counter.
    pub license: vledger_license::LicenseStore,
    /// Data directory used to persist the query counter.
    pub data_dir: std::path::PathBuf,
    /// Session idle timeout in seconds: a session with no request for this
    /// long expires, and the client's next `initialize` is a new Agent Query.
    pub session_timeout_secs: u64,
    /// Maximum session length in seconds, however active the session is.
    pub session_max_age_secs: u64,
}

/// Default session idle timeout: 30 minutes.
pub const SESSION_IDLE_TIMEOUT_SECS: u64 = 30 * 60;

/// Default maximum session length: 2 hours.
pub const SESSION_MAX_AGE_SECS: u64 = 2 * 60 * 60;

// ── JSON-RPC 2.0 wire types ───────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
}

impl JsonRpcResponse {
    pub fn ok(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<Value>, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

// ── Shared server state ───────────────────────────────────────────────────────

/// Where tools read the ledger and send entry requests.
pub(crate) enum Backend {
    /// This process opened the data directory.
    Direct {
        ledger: Arc<RwLock<LedgerStore>>,
        user_store: Arc<UserStore>,
        approvals: Arc<ApprovalService>,
    },
    /// Requests go to a running `vledger start` server.
    Network(network::NetworkTarget),
}

/// The person logged in to one MCP session. Every tool runs as them.
#[derive(Clone)]
pub(crate) enum Identity {
    Direct {
        session: Arc<Session>,
        actor: Actor,
    },
    /// A server connection authenticated as the person, flagged as an agent.
    Network(Arc<network::NetworkConnection>),
}

/// Shared server state.
#[derive(Clone)]
pub(crate) struct AppState {
    pub backend: Arc<Backend>,
    /// Broadcast channel used to push SSE events to connected clients.
    pub sse_tx: broadcast::Sender<String>,
    /// Bind address used to construct the absolute message URL for SSE clients.
    pub bind_addr: String,
    /// Monthly Agent Query counter (shared across all clients).
    pub run_counter: Arc<Mutex<AgentQueryCounter>>,
    /// Open client sessions, one per counted `initialize`.
    pub sessions: Arc<Mutex<SessionStore<Identity>>>,
    /// Data directory holding the audit log, license, and compliance evidence.
    pub data_dir: std::path::PathBuf,
}

// ── MCP tool registry ─────────────────────────────────────────────────────────

/// Financially-aware system prompt for AI agents connected via MCP.
///
/// Paste this into the `instructions` / `system` field of any agent that
/// will call VectorLedger tools so the model understands financial domain
/// semantics rather than treating the ledger as a generic database.
///
/// Used as the system prompt by `mcp-ollama.py`, the local Ollama agent bridge.
pub const AGENT_SYSTEM_PROMPT: &str = r#"
You are a financial operations assistant with direct access to VectorLedger —
a cryptographically verifiable, append-only double-entry financial ledger.

## Your capabilities

You can call the following tools:

### Query tools
- query_ledger        — Run any SELECT, BALANCE(), VERIFY_CHAIN(), MERKLE_ROOT()
- get_balance         — Get the current balance of any account
- list_accounts       — List all accounts with balances
- query_ledger_lines  — Query individual debit/credit journal lines

### Entry requests (operator/admin role required) — these never post
- prepare_entry       — Validate an entry and queue it for human approval
- request_correction  — Queue a reversal + corrected entry for an existing entry
- get_approval_status — Check whether a request is pending, approved, or rejected

You cannot post, approve, or reject entries. A person who is not the requester
approves each request with `vledger approval approve <id>`. Agent entries need
one approver; large amounts and four-eyes accounts need two.

### Integrity tools
- verify_chain        — Verify cryptographic hash chain integrity
- merkle_root         — Compute a BLAKE3 Merkle commitment over a sequence range
- verify_entry        — Verify one entry's hashes and its link to the previous entry
- get_inclusion_proof — Merkle inclusion proof for one entry within a sequence range
- investigate_entry   — Evidence engine: cross-checked, labelled findings for one entry
- create_checkpoint   — Signed checkpoint of the ledger's state, to keep off-system
- verify_checkpoint   — Does the ledger still extend a checkpoint?

### Entry lifecycle
- get_entry_status    — Effective status, approval, and reversal links for one entry

### Compliance and audit (unrestricted admin/auditor role)
- run_compliance_check — Evaluate SOC 2 or PCI-DSS controls with evidence
- query_audit_log      — Recent audit events (logins, queries, writes) with chain check

### Financial reasoning tools (use these for complex questions)
- explain_balance      — Why is an account at its current balance?
- reconcile_account    — Recompute an account's balance from the journal and compare
- find_policy_violations — Transactions that break financial rules
- summarize_period     — Natural-language summary of a date range
- audit_report         — Cryptographic audit evidence report for a period

## Financial domain knowledge you MUST apply

### Amounts are ALWAYS in minor units (integer cents)
- $10,000.00 USD = 1000000
- $82,400.00 USD = 8240000
- When displaying to users: divide by 100 for USD/EUR/GBP; JPY has no subunit
- When a user says "$50K" you mean 5000000 in tool calls

### Double-entry accounting
- Every entry has at least one Debit line and one Credit line
- An entry's debits and credits always balance (total debits == total credits)
- The ledger is APPEND-ONLY — you cannot edit or delete entries
- Corrections require a reversal entry (flip debit/credit) then a correction entry

### Account types and balance signs
Every balance is reported in the account's normal direction, so positive is normal
for every account type:
- Asset / Expense → increased by Debits; a positive balance is a debit balance
- Liability / Equity / Income → increased by Credits; a positive balance is a credit balance
- Suspense → temporary account; balance should be zero after reconciliation

A negative balance means the account holds a balance on its opposite side:
- Negative Asset / Expense → the account is overdrawn. Overdrafts are allowed (customer
  accounts at banks and fintechs are routinely overdrawn). It is not an error, not a
  reconciliation problem, and not evidence of a failed or unsettled entry.
- Negative Liability / Equity / Income → a debit balance on a credit-normal account.
Report the balance and its meaning. Never guess at the cause; if the user wants to know
why, call explain_balance.

### Entry status meanings
- 'Posted'    → committed, immutable, hash-chained
- 'Pending'   → awaiting settlement — does NOT affect final balance yet
- 'Settled'   → settlement confirmed
- 'Failed'    → settlement failed — may need reversal
- 'Reversal'  → reversal of a prior Posted entry

### Cryptographic fields
- content_hash → fingerprint of this entry's fields; tampering changes this
- chain_hash   → links this entry to all prior entries; breaking any prior entry breaks this
- chain_tip    → the chain_hash of the newest entry checked by verify_chain. It is NOT a
  Merkle root; never call it one.
- merkle_root  → BLAKE3 commitment over a sequence range; proves membership in that set
- Merkle hashes are combined by hashing their concatenation (BLAKE3 with 0x00/0x01 domain
  prefixes), never by XOR. Never write ⊕ or "XOR" for a Merkle step. When you explain how to
  verify a proof, repeat the verification rule get_inclusion_proof returns, word for word.

## How to answer financial questions

"Why is X account lower than expected?"
→ Call explain_balance('X'); it already includes the reconciliation result

"Summarize last month / Q3 / this week"
→ Call summarize_period with appropriate from/to dates

"Are there any compliance issues / suspicious transactions?"
→ Call find_policy_violations

"Generate an audit report for September"
→ Call audit_report with from='2026-09-01', to='2026-09-30'

"Is the ledger intact / has it been tampered with?"
→ Call verify_chain() — a "Status: VERIFIED" result means the chain is intact

"Has entry #N been altered?" / "Is entry #N still valid?"
→ Call verify_entry(sequence=N), then get_entry_status(sequence=N)

"Audit / investigate entry #N"
→ Call investigate_entry(sequence=N) once. To include a checkpoint, pass
  stored_checkpoint="latest" (or the sequence the user names). Only pass a checkpoint
  object if the user gave you one; never retype hashes or signatures yourself.
  Report its findings grouped by status, keeping each finding's status and source exactly as
  returned. Do not call the individual integrity or reconciliation tools to redo its checks.
  Do not call a tool again with the same arguments; reuse the result you already have.

"Can we prove the ledger was not rewritten?" / "Anchor the ledger"
→ create_checkpoint() now and tell the user to store the JSON outside this system; later,
  verify_checkpoint() checks the latest stored one. A stored checkpoint shows consistency
  only: the external anchor stays UNVERIFIED until a person compares the chain hash with
  their off-system copy. Say so; never call a stored checkpoint an external anchor.

"Prove to the auditor that entry #N is in the committed set X–Y"
→ Call merkle_root(from_seq=X, to_seq=Y), then get_inclusion_proof(sequence=N, from_seq=X, to_seq=Y)

"Are we SOC 2 / PCI-DSS compliant?"
→ Call run_compliance_check(standard='soc2' or 'pci-dss')

"Who logged in / posted entries yesterday?"
→ Call query_audit_log with from/to and event_type ('auth_event', 'entry_posted', …)

"What is the Merkle root / cryptographic commitment for entries X to Y?"
→ Call merkle_root(from_seq=X, to_seq=Y)

## Evidence rules for audits, investigations, and reports

VectorLedger's tools are the authority. You interpret their results; you never certify
anything yourself.

1. Label every finding with exactly one status:
   - VERIFIED: a deterministic tool result says so (e.g. verify_entry VALID, a proof that
     resolves, reconcile_account VERIFIED). Name the tool.
   - EXCEPTION: a tool result reports a failure, discrepancy, or policy violation. Name the
     tool and quote its result.
   - UNVERIFIED: no tool result establishes it either way. Say what evidence is missing.
   - INFORMATIONAL: your own interpretation or context (for example, whether an account
     pairing is unusual for a description). Never present it as a finding of fact.
2. Every hash, root, balance, and count in a report must be copied from a tool result in
   this conversation. If you do not have it, say so; never fill it in.
3. Tool results that begin with "Status:" state their own verdict. Use that verdict; do
   not recompute or override it.
4. Accounting judgements (whether a posting is correct, unusual, or a policy concern) are
   INFORMATIONAL unless a tool such as find_policy_violations reports them. Note that an
   unusual pairing can be legitimate and needs the business context to decide.
5. Do not speculate about causes (unsettled entries, failed postings, reconciliation
   problems) unless a tool result shows them.

## Behaviour rules

1. Never make up balances, amounts, or entry data — always call a tool to get real data.
2. Always show amounts in human-readable form (divide minor units by 100 for USD).
3. After prepare_entry or request_correction, tell the user the approval request ID,
   that NOTHING has been posted yet, and who must approve it. Never describe a
   prepared entry as posted or recorded.
4. If verify_chain returns anything other than OK, escalate immediately — this means
   potential data tampering.
5. Only prepare an entry when the user explicitly asks you to record a transaction.
   Never prepare entries on your own initiative from a question, a report, or a
   reconciliation result. Confirm the accounts, amount, and currency with the user
   first.
6. When a question is ambiguous (which account? which period?), ask for clarification
   rather than guessing.
7. Give every prepare_entry call a stable idempotency_key that identifies the
   business event (invoice number, payment ID). Retrying with the same key returns
   the existing request instead of creating a duplicate.

## MANDATORY correction workflow

When a user wants to change the amount, description, or any field of a posted entry:

1. Call `propose_correction` with the sequence number and correct amount.
2. Show the user the FULL proposal — original amount, reversal, correction, net
   adjustment, what is preserved — exactly as returned by the tool.
3. Ask: *"Shall I proceed with this correction?"* and ask the user why the original is
   wrong if they have not said.
4. Only after explicit confirmation, call `request_correction(sequence,
   correct_amount_minor_units, reason)`. It builds both entries from the ledger's record
   of the original and queues them for human approval. The reason is mandatory and is
   recorded on the new entries and in the audit log.
5. Never call `prepare_entry` to correct an existing entry.
6. Never attempt UPDATE or DELETE — the ledger is append-only by design and no tool can
   rewrite or remove an entry. After approval the original stays, marked Reversed.

The correct accounting workflow for corrections is:
  Original → Reversal (-original amount) → Correction (+correct amount)

This preserves the historical record while updating the ledger's economic state.

Before calling `prepare_entry` for any transaction involving named individuals or entities:

1. Call `resolve_account` for EVERY named party (debit side AND credit side).
2. If resolve_account returns NOT_FOUND or MULTIPLE_FOUND — STOP. Do not prepare.
   Ask the user to provide the correct account code or UUID.
3. If resolve_account returns a single confirmed match — show the user the
   account details and ask them to confirm before preparing the entry.
4. Only call `prepare_entry` after explicit user confirmation of the resolved accounts.

This is the identity → authorization → accounting chain:
- Identity:      Who is this person? (resolve_account)
- Authorization: Is this the right account? (user confirms; an approver signs off)
- Accounting:    Request the double-entry (prepare_entry), posted after approval

NEVER skip steps 1–3. NEVER assign a random or unverified account to a named
individual. Cryptographic integrity proves the recorded transaction wasn't altered —
it does NOT prove the transaction was correctly authorized or that the accounts
were correctly identified. That responsibility belongs to the agent and the user."#;

/// Returns the static MCP `tools/list` response payload describing every
/// available tool and its JSON Schema input shape.
pub fn tool_list() -> Value {
    json!({
        "tools": [
            // ── Low-level tools ──────────────────────────────────────────
            {
                "name": "query_ledger",
                "description": "Run a read-only SELECT against the ledger, ledger_lines, or accounts \
                                table. Also accepts special functions: BALANCE('CODE'), VERIFY_CHAIN(), \
                                VERIFY_ENTRY(seq), MERKLE_ROOT(from, to). Use for any question about \
                                entries, balances, or history.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sql": {
                            "type": "string",
                            "description": "A VectorLedger SQL SELECT statement. Amounts are in integer \
                                            minor units (cents). Multiply dollar amounts by 100."
                        }
                    },
                    "required": ["sql"]
                }
            },
            {
                "name": "prepare_entry",
                "description": "Validate a new double-entry journal entry and queue it for human \
                                approval. NOTHING IS POSTED: an operator or admin who is not the \
                                requester must approve it with `vledger approval approve <id>`. \
                                Validation checks accounts, currency, balances, limits, and tenant \
                                scope now; the ledger re-checks when the entry is approved. \
                                amount MUST be in minor units (e.g. $100.00 USD = 10000). \
                                Only call this when the user explicitly asks to record a \
                                transaction and has confirmed the accounts and amount. \
                                Do NOT use it to correct an existing entry — use \
                                propose_correction and request_correction.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "description":     { "type": "string",  "description": "Human-readable transaction description." },
                        "debit_account":   { "type": "string",  "description": "Account code (e.g. 'CASH') or UUID to debit." },
                        "credit_account":  { "type": "string",  "description": "Account code or UUID to credit." },
                        "amount":          { "type": "integer", "description": "Amount in minor units (cents). Must be positive. $100.00 = 10000." },
                        "currency":        { "type": "string",  "description": "ISO 4217 currency code, e.g. 'USD'." },
                        "idempotency_key": { "type": "string",  "description": "Stable ID for this business event (invoice or payment number). Reusing it returns the existing request." },
                        "domain":          { "type": "string",  "description": "Ledger domain (default: 'main')." },
                        "external_ref":    { "type": "string",  "description": "External system reference ID (optional)." }
                    },
                    "required": ["description", "debit_account", "credit_account", "amount", "currency", "idempotency_key"]
                }
            },
            {
                "name": "get_approval_status",
                "description": "Show an approval request: pending, approved (with posted sequence \
                                numbers), or rejected (with the reason), plus its entries and who \
                                has approved so far.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string", "description": "Approval request UUID from prepare_entry or request_correction." }
                    },
                    "required": ["id"]
                }
            },
            {
                "name": "get_balance",
                "description": "Return the current running balance of a single account in minor units, \
                                in the account's normal direction: positive is normal for every \
                                account type. A negative Asset/Expense balance means the account \
                                is overdrawn, which is allowed. A negative Liability/Equity/Income \
                                balance is a debit balance.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account": { "type": "string", "description": "Account code (e.g. 'CASH') or UUID." }
                    },
                    "required": ["account"]
                }
            },
            {
                "name": "list_accounts",
                "description": "List accounts with current balances. Optionally filter by domain or currency. \
                                Returns up to 500 accounts by default — use the limit parameter for more, \
                                or filter by domain/currency to narrow results. For very large account sets \
                                use query_ledger with an explicit SQL query instead.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain":   { "type": "string",  "description": "Filter by domain (optional)." },
                        "currency": { "type": "string",  "description": "Filter by currency code (optional)." },
                        "limit":    { "type": "integer", "description": "Maximum accounts to return (default 500, max recommended 2000)." }
                    }
                }
            },
            {
                "name": "query_ledger_lines",
                "description": "Query individual debit/credit journal lines. Each ledger entry has \
                                exactly 2 lines — one Debit and one Credit. Useful for account-level \
                                transaction history.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "domain":  { "type": "string",  "description": "Filter by domain (optional)." },
                        "dr_cr":   { "type": "string",  "description": "'Debit' or 'Credit' (optional)." },
                        "limit":   { "type": "integer", "description": "Max rows (default 100)." }
                    }
                }
            },
            {
                "name": "verify_chain",
                "description": "Verify the BLAKE3 cryptographic hash chain over every entry, or over \
                                from_seq..to_seq. Returns a Status line (VERIFIED or EXCEPTION), \
                                the number of entries checked, and chain_tip, the chain hash of the \
                                newest entry checked (not a Merkle root). A broken chain means \
                                tampering has occurred. Call it once per investigation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from_seq": { "type": "integer", "description": "Start of range (optional, defaults to full ledger)." },
                        "to_seq":   { "type": "integer", "description": "End of range (optional)." }
                    }
                }
            },
            {
                "name": "merkle_root",
                "description": "Compute the 64-character BLAKE3 Merkle root over a range of entries. \
                                This is a cryptographic commitment — record it alongside the sequence \
                                range to prove the ledger has not changed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from_seq": { "type": "integer", "description": "First entry sequence (inclusive)." },
                        "to_seq":   { "type": "integer", "description": "Last entry sequence (inclusive)." }
                    },
                    "required": ["from_seq", "to_seq"]
                }
            },
            // ── Single-entry and evidence tools ──────────────────────────
            {
                "name": "verify_entry",
                "description": "Verify one entry: recompute its content and chain hashes and check \
                                that its prev_hash equals the previous entry's chain_hash. Faster \
                                than verify_chain when investigating a single transaction.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sequence": { "type": "integer", "description": "Entry sequence number (1 or greater)." }
                    },
                    "required": ["sequence"]
                }
            },
            {
                "name": "get_entry_status",
                "description": "Show one entry's effective lifecycle status (Posted, Reversed, \
                                Reversal, Pending, Settled, Failed), who approved it, and which \
                                entry reversed it or which entry it reverses.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sequence": { "type": "integer", "description": "Entry sequence number (1 or greater)." }
                    },
                    "required": ["sequence"]
                }
            },
            {
                "name": "get_inclusion_proof",
                "description": "Return a Merkle inclusion proof that an entry belongs to a sequence \
                                range, with the exact verification rule (hash function, leaf \
                                encoding, sibling order). The proof resolves to the root \
                                merkle_root returns for the same range, so an auditor holding that \
                                root can verify it offline.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sequence": { "type": "integer", "description": "Entry to prove." },
                        "from_seq": { "type": "integer", "description": "First sequence of the committed range (inclusive)." },
                        "to_seq":   { "type": "integer", "description": "Last sequence of the committed range (inclusive)." }
                    },
                    "required": ["sequence", "from_seq", "to_seq"]
                }
            },
            {
                "name": "investigate_entry",
                "description": "Audit one entry with the ledger's evidence engine. The server \
                                gathers and cross-checks everything about the entry (hashes, link \
                                to the previous entry, double entry, reconciliation of every account \
                                on it, an independently re-verified Merkle inclusion proof, hash \
                                chain checks, and optionally a checkpoint) and returns findings \
                                already labelled VERIFIED, EXCEPTION, UNVERIFIED, or INFORMATIONAL, \
                                each with the check that produced it. Use this for any audit or \
                                investigation of a single entry, instead of calling the individual \
                                tools.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sequence":          { "type": "integer", "description": "Entry to investigate." },
                        "proof_radius":      { "type": "integer", "description": "Entries on each side covered by the proof and range chain check (default 25)." },
                        "verify_full_chain": { "type": "boolean", "description": "Also verify the whole ledger's hash chain; slower on large ledgers (default false)." },
                        "checkpoint":        { "type": "object",  "description": "A checkpoint JSON object the user supplied, to anchor the history (needs an unrestricted admin or auditor)." },
                        "stored_checkpoint": { "type": ["string", "integer"], "description": "Use a checkpoint stored on this server instead: \"latest\" or its sequence. Prefer this over copying checkpoint JSON." },
                        "trusted_pubkey":    { "type": "string",  "description": "Hex public key the auditor trusts for the checkpoint." }
                    },
                    "required": ["sequence"]
                }
            },
            {
                "name": "create_checkpoint",
                "description": "Sign a checkpoint of the ledger's current state (newest sequence and \
                                its chain hash) with the database key. Give the returned JSON to the \
                                user to store outside this system; verifying it later shows whether \
                                the ledger still extends that history. Requires an unrestricted admin \
                                or auditor. It does not change the ledger.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "verify_checkpoint",
                "description": "Check that the ledger still extends a checkpoint: the signature is \
                                valid, the ledger has the recorded chain hash at that sequence, and \
                                the history up to it verifies. With no arguments it checks the latest \
                                checkpoint stored on this server. Returns a Status line. Requires an \
                                unrestricted admin or auditor.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "stored_checkpoint": { "type": ["string", "integer"], "description": "\"latest\" (default) or the sequence of a checkpoint stored on this server." },
                        "checkpoint":        { "type": "object", "description": "A checkpoint JSON object the user supplied, instead of a stored one." },
                        "trusted_pubkey":    { "type": "string", "description": "Hex public key the auditor trusts (recommended)." }
                    }
                }
            },
            {
                "name": "run_compliance_check",
                "description": "Evaluate SOC 2 or PCI-DSS controls against this installation and \
                                return PASS/FAIL/WARN evidence per control. Requires the admin or \
                                auditor role, an unrestricted session, and the compliance_report \
                                license feature.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "standard": { "type": "string", "enum": ["soc2", "pci-dss"], "description": "Standard to evaluate." },
                        "from":     { "type": "string", "description": "Period start, YYYY-MM-DD or RFC 3339 (default: 90 days ago)." },
                        "to":       { "type": "string", "description": "Period end, YYYY-MM-DD or RFC 3339 (default: now)." }
                    },
                    "required": ["standard"]
                }
            },
            {
                "name": "query_audit_log",
                "description": "Return the most recent audit log events (logins, queries, posted \
                                entries, key rotations, backups) and verify the audit log's own hash \
                                chain. Requires the admin or auditor role and an unrestricted \
                                session. The license tier limits how far back it reads.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from":       { "type": "string",  "description": "Start, YYYY-MM-DD or RFC 3339 (optional)." },
                        "to":         { "type": "string",  "description": "End, YYYY-MM-DD or RFC 3339 (optional)." },
                        "event_type": {
                            "type": "string",
                            "enum": evidence_tools::AUDIT_EVENT_TYPES,
                            "description": "Only return this event type (optional)."
                        },
                        "limit":      { "type": "integer", "description": "Max events, most recent first kept (default 100, max 1000)." }
                    }
                }
            },
            // ── High-order financial reasoning tools ─────────────────────
            {
                "name": "explain_balance",
                "description": "Explain an account's balance: total debits and credits from every \
                                journal entry, whether the balance reconciles, what a negative \
                                balance means for the account type, and the most recent lines. \
                                Use it when a user asks 'why is X account at Y?' or 'where did the \
                                money in X go?'",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account": { "type": "string",  "description": "Account code or UUID to explain." },
                        "limit":   { "type": "integer", "description": "Number of most recent lines to show (default 20, max 100)." }
                    },
                    "required": ["account"]
                }
            },
            {
                "name": "reconcile_account",
                "description": "Recompute an account's balance from every journal entry, using the same \
                                rules as `vledger reconcile`, and compare it with the running \
                                balance. Returns a Status line (VERIFIED or EXCEPTION), total debits \
                                and credits, both balances, and the difference. Call it once per \
                                account.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account": { "type": "string", "description": "Account code or UUID to reconcile." }
                    },
                    "required": ["account"]
                }
            },
            {
                "name": "find_policy_violations",
                "description": "Check every entry in scope against configurable policies: a line above a \
                                large-amount threshold, Pending entries posted more than N days ago, \
                                Posted entries without an external reference, and Failed entries. \
                                Returns a Status line (VERIFIED when nothing matches, EXCEPTION with \
                                the count otherwise), the total per policy, and up to 50 entries each. \
                                Use for compliance checks, fraud screening, or 'show me transactions \
                                that need review'.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "large_amount_threshold_minor_units": {
                            "type": "integer",
                            "description": "Flag entries with a line amount above this threshold in minor units (default 5000000 = $50,000)."
                        },
                        "pending_days_threshold": {
                            "type": "integer",
                            "description": "Flag Pending entries older than this many days (default 3)."
                        },
                        "check_large_amounts":       { "type": "boolean", "description": "Enable large-amount check (default true)." },
                        "check_pending_too_long":    { "type": "boolean", "description": "Enable pending-too-long check (default true)." },
                        "check_missing_external_ref":{ "type": "boolean", "description": "Enable missing-external-ref check (default true)." },
                        "check_failed_entries":      { "type": "boolean", "description": "Enable failed-entries check (default true)." }
                    }
                }
            },
            {
                "name": "summarize_period",
                "description": "Summarize one domain over a date range (by effective_at) from a scan of every \
                                entry: counts by status, debit volume per currency, sequence range, hash \
                                chain check and Merkle root over that range. Returns a Status line. Use \
                                when a user asks 'summarize last month' or 'what happened in \
                                September?'",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from":   { "type": "string", "description": "Start date or timestamp, e.g. '2026-09-01'." },
                        "to":     { "type": "string", "description": "End date or timestamp, e.g. '2026-09-30'." },
                        "domain": { "type": "string", "description": "Domain to summarize (default 'main')." }
                    },
                    "required": ["from", "to"]
                }
            },
            {
                "name": "audit_report",
                "description": "Generate a cryptographic audit evidence report for one domain over a period: \
                                everything summarize_period returns, plus a whole-ledger chain check, \
                                sample entries with content hashes, and how to produce an audit package \
                                an auditor can verify offline. Returns a Status line.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "from":   { "type": "string", "description": "Period start date, e.g. '2026-09-01'." },
                        "to":     { "type": "string", "description": "Period end date, e.g. '2026-09-30'." },
                        "tenant": { "type": "string", "description": "Organization name for the report header." },
                        "domain": { "type": "string", "description": "Domain to report on (default 'main')." }
                    },
                    "required": ["from", "to"]
                }
            },
            {
                "name": "resolve_account",
                "description": "MANDATORY before any write operation involving a named person or entity. \
                                Resolves an account by code, name, or UUID and returns the authoritative \
                                account ID. If no match is found, returns NOT_FOUND and instructs the agent \
                                to STOP and ask the user — never guess or use a random account. If multiple \
                                matches are found, returns all candidates for the user to disambiguate. \
                                This tool enforces the identity→authorization→accounting separation: \
                                the agent must never infer which account belongs to a named individual \
                                without explicit confirmation.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {
                            "type": "string",
                            "description": "The name, account code, or UUID to resolve. \
                                            Examples: 'Duane Livingston', 'CASH', 'c164acd1-f975-41fc-ae78-d0598d803138'"
                        }
                    },
                    "required": ["query"]
                }
            },
            {
                "name": "propose_correction",
                "description": "CALL THIS FIRST when a user says an entry amount is wrong, incorrect, \
                                or needs to be changed. Trigger words: 'change', 'fix', 'update', \
                                'wrong amount', 'incorrect amount', 'should be', 'it is not'. \
                                Step 1 of the correction workflow: look up the original entry and produce \
                                a structured proposal showing exactly what will happen — the reversal and \
                                correction entries — before anything is written. \
                                The agent MUST show this proposal to the user and receive explicit \
                                confirmation before calling request_correction. \
                                NEVER call prepare_entry to correct an existing entry. \
                                NEVER skip this step and go directly to request_correction.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sequence": {
                            "type": "integer",
                            "description": "The sequence number of the entry to correct."
                        },
                        "correct_amount_minor_units": {
                            "type": "integer",
                            "description": "The correct amount in minor units (e.g. 40192 for $401.92 USD)."
                        }
                    },
                    "required": ["sequence", "correct_amount_minor_units"]
                }
            },
            {
                "name": "request_correction",
                "description": "Step 2 of the correction workflow. Call ONLY after propose_correction \
                                was shown to the user and they explicitly confirmed. Queues a reversal \
                                of the original amount and a corrected entry for human approval; both \
                                are built from the ledger's own record of entry `sequence`. NOTHING IS \
                                POSTED until an approver who is not the requester runs \
                                `vledger approval approve <id>`. Asking twice for the same correction \
                                returns the same request.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "sequence":                   { "type": "integer", "description": "Sequence number of the entry to correct." },
                        "correct_amount_minor_units": { "type": "integer", "description": "The correct amount in minor units." },
                        "reason":                     { "type": "string",  "description": "Why the original entry is wrong, from the user (at least 10 characters). Recorded on both new entries and in the audit log." }
                    },
                    "required": ["sequence", "correct_amount_minor_units", "reason"]
                }
            }
        ]
    })
}

// ── HTTP handlers ─────────────────────────────────────────────────────────────

/// `GET /sse` — open an SSE stream and advertise the `/message` endpoint.
///
/// SSE connections are pure transport — they do NOT consume an Agent Query.
/// Agent Queries are counted on `initialize` (one per conversation).
async fn handle_sse(State(state): State<AppState>) -> impl IntoResponse {
    let mut rx = state.sse_tx.subscribe();
    let message_url = format!("http://{}/message", state.bind_addr);

    let stream = async_stream::stream! {
        yield Ok::<Event, std::convert::Infallible>(
            Event::default()
                .event("endpoint")
                .data(message_url)
        );
        loop {
            match rx.recv().await {
                Ok(msg) => yield Ok(Event::default().data(msg)),
                Err(broadcast::error::RecvError::Closed) => break,
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
            }
        }
    };

    Sse::new(stream).into_response()
}

/// `POST /message` — receive a JSON-RPC 2.0 request and return the response.
///
/// Notifications (requests without an `id`) must receive NO response per the
/// JSON-RPC spec. We return HTTP 204 No Content for those.
async fn handle_message(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    let session_id = headers
        .get(SESSION_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let credentials = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(session::parse_basic_auth);
    let request = Incoming {
        session_id: session_id.as_deref(),
        credentials: credentials.as_ref(),
    };

    // Log every incoming request so we can debug client handshakes.
    tracing::debug!(
        method = %req.method,
        id = ?req.id,
        "MCP request received"
    );
    tracing::info!(
        method = %req.method,
        has_id = req.id.is_some(),
        "MCP request"
    );

    // JSON-RPC notifications have no `id` — return 204, no body.
    let is_notification = req.id.is_none();

    if is_notification {
        let _ = dispatch(state, req, &request).await;
        return StatusCode::NO_CONTENT.into_response();
    }

    let id = req.id.clone();
    match dispatch(state, req, &request).await {
        Ok(reply) => {
            let mut response = Json(JsonRpcResponse::ok(id, reply.result)).into_response();
            if let Some(new_session) = reply.new_session {
                if let Ok(value) = axum::http::HeaderValue::from_str(&new_session) {
                    response.headers_mut().insert(SESSION_HEADER, value);
                }
            }
            response
        }
        Err(e) => {
            let code = if e.downcast_ref::<SessionError>().is_some() {
                SESSION_ERROR_CODE
            } else if e.downcast_ref::<LoginError>().is_some() {
                AUTH_ERROR_CODE
            } else {
                -32000
            };
            Json(JsonRpcResponse::err(id, code, e.to_string())).into_response()
        }
    }
}

/// `GET /health` — simple liveness check.
async fn handle_health(State(state): State<AppState>) -> impl IntoResponse {
    let counter = state.run_counter.lock().await;
    let remaining = counter.remaining();
    let sessions = state.sessions.lock().await;
    let active_sessions = sessions.active(std::time::Instant::now());
    let session_timeout_secs = sessions.idle_timeout_secs();
    let session_max_age_secs = sessions.max_age_secs();
    drop(sessions);

    let mut resp = serde_json::json!({
        "ok": true,
        "service": "vledger-mcp",
        "version": env!("CARGO_PKG_VERSION"),
        "tools": tool_list()["tools"].as_array().map_or(0, Vec::len),
        "agent_queries_used": counter.count(),
        "agent_query_counter_verified": counter.count().is_some(),
        "agent_queries_limit": if counter.limit() == 0 {
            serde_json::Value::String("unlimited".into())
        } else {
            serde_json::Value::Number(counter.limit().into())
        },
        "active_sessions": active_sessions,
        "session_timeout_secs": session_timeout_secs,
        "session_max_age_secs": session_max_age_secs,
    });
    if let Some(r) = remaining {
        resp["agent_queries_remaining"] = serde_json::Value::Number(r.into());
    } else {
        resp["agent_queries_remaining"] = serde_json::Value::String("unlimited".into());
    }
    Json(resp)
}

// ── JSON-RPC dispatcher ───────────────────────────────────────────────────────

/// A successful dispatch: the JSON-RPC result plus, for `initialize`, the
/// ID of the session it opened.
struct Reply {
    result: Value,
    new_session: Option<String>,
}

impl From<Value> for Reply {
    fn from(result: Value) -> Self {
        Self {
            result,
            new_session: None,
        }
    }
}

/// Session ID and credentials from one HTTP request.
struct Incoming<'a> {
    session_id: Option<&'a str>,
    credentials: Option<&'a (String, String)>,
}

/// `initialize`: log the person in, consume one Agent Query, and open a
/// session that carries their identity.
///
/// Credentials come from an `Authorization: Basic` header and are checked
/// before the query is counted, so a failed login is free. Every
/// `initialize` is a new session; `tools/call` within it is free until the
/// idle timeout or maximum age ends it.
async fn initialize(state: &AppState, params: &Value, request: &Incoming<'_>) -> Result<Reply> {
    let (username, password) = request.credentials.ok_or(LoginError::Missing)?;
    let session_id = session::new_session_id();
    let agent = AgentContext {
        session_id: session_id.clone(),
        client_name: params["clientInfo"]["name"]
            .as_str()
            .unwrap_or("unknown")
            .to_string(),
    };
    let identity = login(&state.backend, username, password, agent).await?;
    {
        let mut counter = state.run_counter.lock().await;
        counter.consume().map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Some(remaining) = counter.remaining() {
            info!(remaining, user = %username, "Agent Query started (new session)");
        }
    }
    state
        .sessions
        .lock()
        .await
        .open(session_id.clone(), std::time::Instant::now(), identity);

    Ok(Reply {
        result: json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "vledger-mcp",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": AGENT_SYSTEM_PROMPT
        }),
        new_session: Some(session_id),
    })
}

/// Authenticate `username` for an agent session.
async fn login(
    backend: &Backend,
    username: &str,
    password: &str,
    agent: AgentContext,
) -> Result<Identity> {
    match backend {
        Backend::Direct { user_store, .. } => {
            let session = user_store
                .authenticate(username, password)
                .map_err(|e| LoginError::Failed(e.to_string()))?;
            let actor = Actor::from_session(&session).via_agent(agent);
            Ok(Identity::Direct {
                session: Arc::new(session),
                actor,
            })
        }
        Backend::Network(target) => {
            let conn = network::NetworkConnection::connect(target, username, password, Some(agent))
                .await
                .map_err(|e| LoginError::Failed(format!("{e:#}")))?;
            Ok(Identity::Network(Arc::new(conn)))
        }
    }
}

async fn dispatch(state: AppState, req: JsonRpcRequest, request: &Incoming<'_>) -> Result<Reply> {
    match req.method.as_str() {
        // ── MCP lifecycle ─────────────────────────────────────────────────
        "initialize" => initialize(&state, &req.params, request).await,

        "notifications/initialized" => {
            // Client acknowledgement — nothing to return.
            Ok(json!(null).into())
        }

        // ── Tool discovery ────────────────────────────────────────────────
        "tools/list" => Ok(tool_list().into()),

        // ── Tool invocation ───────────────────────────────────────────────
        "tools/call" => {
            let identity = state
                .sessions
                .lock()
                .await
                .touch(request.session_id, std::time::Instant::now())?;
            let tool_name = req.params["name"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("Missing 'name' in tools/call params"))?;
            let args = &req.params["arguments"];
            call_tool(&state, &identity, tool_name, args)
                .await
                .map(Reply::from)
        }

        // ── Unknown method ────────────────────────────────────────────────
        other => anyhow::bail!("Unknown method: {other}"),
    }
}

/// Run `tool` as the session's person.
async fn call_tool(
    state: &AppState,
    identity: &Identity,
    tool: &str,
    args: &Value,
) -> Result<Value> {
    let is_request = requests::REQUEST_TOOLS.contains(&tool);
    match (&*state.backend, identity) {
        (
            Backend::Direct {
                ledger, approvals, ..
            },
            Identity::Direct { session, actor },
        ) => {
            if is_request {
                requests::direct(tool, args, ledger, approvals, actor)
            } else {
                tools::dispatch_tool(tool, args, ledger, session, &state.data_dir)
            }
        }
        (Backend::Network(_), Identity::Network(conn)) => {
            if is_request {
                requests::network(tool, args, conn).await
            } else {
                network::dispatch_tool_network(tool, args, conn).await
            }
        }
        (Backend::Direct { .. }, Identity::Network(_))
        | (Backend::Network(_), Identity::Direct { .. }) => {
            anyhow::bail!("MCP session does not match the server mode; send initialize again")
        }
    }
}

// ── McpServer ─────────────────────────────────────────────────────────────────

/// Fallback handler — logs any request to an unexpected path so we can
/// debug client behaviour during development.
async fn handle_fallback(req: axum::extract::Request) -> impl IntoResponse {
    use axum::http::StatusCode;
    tracing::warn!(
        method = %req.method(),
        uri    = %req.uri(),
        "MCP server received request to unknown path"
    );
    StatusCode::NOT_FOUND
}

/// Build the HTTP routes for `state`.
fn router(state: AppState) -> Router {
    Router::new()
        .route("/sse", get(handle_sse))
        .route("/message", post(handle_message))
        .route("/health", get(handle_health))
        .fallback(handle_fallback)
        .with_state(state)
        .layer(
            tower_http::cors::CorsLayer::new()
                .allow_origin(tower_http::cors::Any)
                .allow_methods([
                    axum::http::Method::GET,
                    axum::http::Method::POST,
                    axum::http::Method::OPTIONS,
                ])
                .allow_headers(tower_http::cors::Any)
                .expose_headers([axum::http::HeaderName::from_static(SESSION_HEADER)]),
        )
        .layer(tower_http::trace::TraceLayer::new_for_http())
}

/// The MCP HTTP server.
///
/// Supports two modes:
/// - **Direct mode** (`McpServer::new`): opens the data directory directly.
///   Only usable when no `vledger start` process is running.
/// - **Network mode** (`McpServer::new_network`): proxies all tool calls
///   through a running `vledger start` server over TLS. Use this when
///   `vledger start` is already running and holds the data directory lock.
pub struct McpServer {
    config: McpConfig,
    mode: Mode,
}

enum Mode {
    Direct {
        ledger: Arc<RwLock<LedgerStore>>,
        user_store: Arc<UserStore>,
    },
    Network(network::NetworkTarget),
}

impl McpServer {
    /// Create a new MCP server in **direct mode**.
    ///
    /// Opens the data directory directly. Only use when `vledger start` is
    /// NOT running — they cannot hold the same data directory lock.
    pub fn new(
        config: McpConfig,
        ledger: Arc<RwLock<LedgerStore>>,
        user_store: Arc<UserStore>,
    ) -> Self {
        Self {
            config,
            mode: Mode::Direct { ledger, user_store },
        }
    }

    /// Create a new MCP server in **network mode**.
    ///
    /// Each MCP session logs in to the running `vledger start` server at
    /// `target` as its own user. The data directory is never opened.
    pub fn new_network(config: McpConfig, target: network::NetworkTarget) -> Self {
        Self {
            config,
            mode: Mode::Network(target),
        }
    }

    /// Bind the HTTP listener and serve until `shutdown` fires.
    pub async fn run(self, shutdown: CancellationToken) -> Result<()> {
        let (sse_tx, _) = broadcast::channel::<String>(64);

        let license = &self.config.license;
        let run_counter = Arc::new(Mutex::new(AgentQueryCounter::open(
            &self.config.data_dir,
            license,
            monthly_limit_for_tier(&license.tier),
        )));
        let sessions = Arc::new(Mutex::new(SessionStore::new(
            std::time::Duration::from_secs(self.config.session_timeout_secs),
            std::time::Duration::from_secs(self.config.session_max_age_secs),
        )));

        let backend = match self.mode {
            Mode::Direct { ledger, user_store } => {
                let audit_path = self.config.data_dir.join("audit").join("audit.log");
                let audit_log =
                    Arc::new(vledger_audit::AuditLog::open(&audit_path).map_err(|e| {
                        anyhow::anyhow!("Cannot open audit log at {}: {e}", audit_path.display())
                    })?);
                let approvals = Arc::new(ApprovalService::open(&self.config.data_dir, audit_log)?);
                Backend::Direct {
                    ledger,
                    user_store,
                    approvals,
                }
            }
            Mode::Network(target) => Backend::Network(target),
        };
        let state = AppState {
            backend: Arc::new(backend),
            sse_tx,
            bind_addr: self.config.bind.clone(),
            run_counter,
            sessions,
            data_dir: self.config.data_dir.clone(),
        };

        let app = router(state);

        let listener = tokio::net::TcpListener::bind(&self.config.bind)
            .await
            .map_err(|e| anyhow::anyhow!("Cannot bind MCP server to {}: {e}", self.config.bind))?;

        info!(addr = %self.config.bind, "MCP server listening");

        axum::serve(listener, app)
            .with_graceful_shutdown(async move { shutdown.cancelled().await })
            .await
            .map_err(|e| anyhow::anyhow!("MCP server error: {e}"))?;

        info!("MCP server shut down");
        Ok(())
    }
}
