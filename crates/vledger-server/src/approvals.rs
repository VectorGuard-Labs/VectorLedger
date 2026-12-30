//! Approval workflow: prepare entries for human sign-off, approve, reject.
//!
//! Used by the TLS server (network mode), the MCP server in direct mode, and
//! the `vledger approval` CLI in direct mode, so the rules are identical
//! everywhere:
//!
//! - The requester must hold a role that can post entries.
//! - Every entry is validated against the ledger before it is queued.
//! - Approvers must be operators or admins, must not be the requester, and
//!   must be distinct from each other.
//! - The number of approvers comes from [`ApprovalPolicy`].
//! - Each posted entry is recorded as `ApprovedEntryPosted` with the
//!   requester, agent session, and approvers.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use uuid::Uuid;
use vledger_audit::{AuditEventKind, AuditLog};
use vledger_foureyes::{
    AgentContext, ApprovalError, ApprovalQueue, ApprovalRecord, NewRequest, PostedEntry,
    RequestKind, Submission,
};
use vledger_ledger::{LedgerStore, ReversalDetails};
use vledger_sql::executor::Executor;
use vledger_sql::planner::EntrySpec;
use vledger_sql::scope::AccessScope;

use crate::auth::{Role, Session};

/// File holding the approval policy, relative to the data directory.
pub const POLICY_FILE: &str = "approval_policy.json";

/// Default amount (minor units) at or above which an agent-prepared request
/// needs two approvers: 1,000,000 = $10,000.00 for a 2-decimal currency.
pub const DEFAULT_DUAL_APPROVAL_THRESHOLD: i64 = 1_000_000;

/// Shortest accepted correction reason, in characters.
pub const MIN_REASON_CHARS: usize = 10;

/// Longest accepted correction reason, in characters.
pub const MAX_REASON_CHARS: usize = 1000;

/// A request to correct one posted entry.
#[derive(Debug, Clone)]
pub struct CorrectionRequest {
    /// Sequence number of the entry to correct.
    pub sequence: u64,
    /// The amount the entry should have had, in minor units.
    pub correct_amount: i64,
    /// Why the original is wrong. Required.
    pub reason: String,
}

/// Who is acting, with what authority.
#[derive(Debug, Clone)]
pub struct Actor {
    pub username: String,
    pub role: Role,
    pub scope: AccessScope,
    /// Set when an AI agent acts for `username`.
    pub agent: Option<AgentContext>,
}

impl Actor {
    /// The authenticated user behind `session`, not acting through an agent.
    pub fn from_session(session: &Session) -> Self {
        Self {
            username: session.username.clone(),
            role: session.role,
            scope: AccessScope::from_option(session.domain_filter.clone()),
            agent: None,
        }
    }

    /// The same user, acting through an AI agent session.
    #[must_use]
    pub fn via_agent(mut self, agent: AgentContext) -> Self {
        self.agent = Some(agent);
        self
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    /// Per-currency thresholds in minor units; `"default"` applies to any
    /// currency without its own entry.
    dual_approval_threshold: HashMap<String, i64>,
}

/// How many approvers a request needs.
///
/// - Agent-prepared requests: one approver; two when the largest entry is at
///   or above the currency's threshold or an entry touches a four-eyes account.
/// - Requests from a person (an SQL insert hitting a four-eyes account): one
///   approver other than the requester.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPolicy {
    thresholds: HashMap<String, i64>,
    default_threshold: i64,
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self {
            thresholds: HashMap::new(),
            default_threshold: DEFAULT_DUAL_APPROVAL_THRESHOLD,
        }
    }
}

impl ApprovalPolicy {
    /// Load `<data_dir>/approval_policy.json`, or the defaults if it is absent.
    ///
    /// # Errors
    /// Fails when the file exists but is unreadable, malformed, or has a
    /// non-positive threshold, so a typo never silently loosens the policy.
    pub fn load(data_dir: &Path) -> anyhow::Result<Self> {
        let path = data_dir.join(POLICY_FILE);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| anyhow::anyhow!("Cannot read {}: {e}", path.display()))?;
        let file: PolicyFile = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!(
                "Invalid {}: {e}. Expected {{\"dual_approval_threshold\": \
                 {{\"default\": 1000000, \"JPY\": 1500000}}}}",
                path.display()
            )
        })?;
        let mut policy = Self::default();
        for (currency, amount) in file.dual_approval_threshold {
            if amount <= 0 {
                anyhow::bail!(
                    "{}: threshold for '{currency}' must be positive",
                    path.display()
                );
            }
            if currency == "default" {
                policy.default_threshold = amount;
            } else {
                policy.thresholds.insert(currency.to_uppercase(), amount);
            }
        }
        Ok(policy)
    }

    /// Dual-approval threshold for `currency`, in minor units.
    pub fn threshold(&self, currency: &str) -> i64 {
        self.thresholds
            .get(&currency.to_uppercase())
            .copied()
            .unwrap_or(self.default_threshold)
    }

    /// Required approvals and the reason, for entries prepared by `actor`.
    pub fn required(&self, actor: &Actor, entries: &[EntrySpec], four_eyes: bool) -> (u8, String) {
        if actor.agent.is_none() {
            return (1, "four-eyes account: a second person must approve".into());
        }
        let largest = entries.iter().map(|e| e.amount).max().unwrap_or(0);
        let currency = entries.first().map_or("", |e| e.currency.as_str());
        let threshold = self.threshold(currency);
        match (four_eyes, largest >= threshold) {
            (true, _) => (2, "agent-prepared entry on a four-eyes account".into()),
            (false, true) => (
                2,
                format!("agent-prepared entry of {largest} {currency} minor units ≥ {threshold}"),
            ),
            (false, false) => (1, "agent-prepared entry".into()),
        }
    }
}

/// The approval queue plus the policy and audit log it is enforced with.
pub struct ApprovalService {
    queue: ApprovalQueue,
    policy: ApprovalPolicy,
    audit_log: Arc<AuditLog>,
}

impl ApprovalService {
    /// Open the queue in `<data_dir>/foureyes` and load the policy.
    ///
    /// # Errors
    /// Fails if the queue cannot be opened or the policy file is invalid.
    pub fn open(data_dir: &Path, audit_log: Arc<AuditLog>) -> anyhow::Result<Self> {
        let queue = ApprovalQueue::open(data_dir.join("foureyes"), audit_log.clone())?;
        Ok(Self {
            queue,
            policy: ApprovalPolicy::load(data_dir)?,
            audit_log,
        })
    }

    /// Validate `entries` against `ledger` and queue them for approval.
    ///
    /// Each entry gets the idempotency key `<key>#<index>`, so posting after
    /// approval is safe to retry.
    ///
    /// # Errors
    /// Fails when the actor cannot post entries, an entry fails validation,
    /// the entries mix currencies or domains, or the queue refuses the request.
    pub fn prepare(
        &self,
        ledger: &mut LedgerStore,
        actor: &Actor,
        kind: RequestKind,
        mut entries: Vec<EntrySpec>,
        idempotency_key: &str,
    ) -> anyhow::Result<Submission> {
        if !actor.role.can_insert_ledger() {
            anyhow::bail!("role '{}' cannot post journal entries", actor.role);
        }
        check_uniform(&entries)?;
        let mut four_eyes = false;
        for (index, entry) in entries.iter_mut().enumerate() {
            entry.idempotency_key = Some(format!("{idempotency_key}#{index}"));
            let prepared = Executor::new(ledger)
                .with_scope(actor.scope.clone())
                .prepare_entry(entry)
                .map_err(|e| anyhow::anyhow!("entry {} failed validation: {e}", index + 1))?;
            four_eyes |= prepared.four_eyes;
        }
        let (required_approvals, risk) = self.policy.required(actor, &entries, four_eyes);
        Ok(self.queue.submit(NewRequest {
            kind,
            requested_by: actor.username.clone(),
            agent: actor.agent.clone(),
            entries,
            idempotency_key: idempotency_key.to_string(),
            required_approvals,
            risk,
        })?)
    }

    /// Queue a correction of a posted entry: a reversal of the original
    /// amount followed by the corrected entry, both built from the ledger's
    /// own record of the original (never from caller-supplied accounts). The
    /// original entry is never modified.
    ///
    /// The idempotency key is `correction-of-<original entry id>`, so a second
    /// request for the same entry returns the pending or approved one.
    ///
    /// # Errors
    /// Fails when the reason is missing or too short, the entry does not
    /// exist, is outside the actor's scope, fails hash verification, is not
    /// a posted two-line entry, or the amount is not positive or unchanged,
    /// and when [`prepare`](Self::prepare) fails.
    pub fn prepare_correction(
        &self,
        ledger: &mut LedgerStore,
        actor: &Actor,
        request: &CorrectionRequest,
    ) -> anyhow::Result<Submission> {
        let reason = validated_reason(&request.reason)?;
        let (entries, original_id) = correction_entries(
            ledger,
            &actor.scope,
            request.sequence,
            request.correct_amount,
        )?;
        let key = format!("correction-of-{original_id}");
        self.prepare(
            ledger,
            actor,
            RequestKind::Correction {
                original_sequence: request.sequence,
                original_entry_id: original_id,
                reason,
            },
            entries,
            &key,
        )
    }

    /// Record `approver`'s sign-off; the final one posts every entry.
    ///
    /// `after_post` runs after each entry is committed, while `ledger` is
    /// still borrowed (the server uses it to ship WAL records to replicas).
    ///
    /// # Errors
    /// Fails for agent sessions, roles that cannot post, approvers outside
    /// the request's domain, and every [`ApprovalError`].
    pub fn approve(
        &self,
        ledger: &mut LedgerStore,
        approver: &Actor,
        id: Uuid,
        mut after_post: impl FnMut(&LedgerStore),
    ) -> anyhow::Result<ApprovalRecord> {
        self.decidable(approver, id)?;
        let mut post = Poster {
            ledger,
            scope: approver.scope.clone(),
            audit_log: &self.audit_log,
            after_post: &mut after_post,
        };
        Ok(self
            .queue
            .approve(id, &approver.username, |approved| match &approved.kind {
                RequestKind::Entry => post.entries(approved),
                RequestKind::Correction {
                    original_entry_id, ..
                } => post.correction(approved, *original_entry_id),
            })?)
    }

    /// Reject a pending request.
    ///
    /// # Errors
    /// Same authority checks as [`approve`](Self::approve), plus
    /// [`ApprovalError`]s from the queue.
    pub fn reject(&self, by: &Actor, id: Uuid, reason: &str) -> anyhow::Result<ApprovalRecord> {
        self.decidable(by, id)?;
        Ok(self.queue.reject(id, &by.username, reason)?)
    }

    /// Pending requests visible to `actor`, oldest first.
    pub fn list_pending(&self, actor: &Actor) -> Vec<ApprovalRecord> {
        self.queue
            .list_pending()
            .into_iter()
            .filter(|r| actor.scope.allows_domain(r.domain()))
            .collect()
    }

    /// One request in any state, if `actor` may see its domain.
    ///
    /// # Errors
    /// Returns an I/O error from the queue.
    pub fn get(&self, actor: &Actor, id: Uuid) -> Result<Option<ApprovalRecord>, ApprovalError> {
        Ok(self
            .queue
            .get(id)?
            .filter(|r| actor.scope.allows_domain(r.domain())))
    }

    /// Check that `actor` may decide request `id`, and return it.
    fn decidable(&self, actor: &Actor, id: Uuid) -> anyhow::Result<ApprovalRecord> {
        if actor.agent.is_some() {
            anyhow::bail!("an AI agent session cannot approve or reject entries");
        }
        if !actor.role.can_insert_ledger() {
            anyhow::bail!(
                "role '{}' cannot approve entries; an operator or admin must",
                actor.role
            );
        }
        self.get(actor, id)?
            .ok_or_else(|| anyhow::anyhow!("{}", ApprovalError::NotFound(id)))
    }
}

/// Posts the entries of a fully approved request and audits each one.
struct Poster<'a> {
    ledger: &'a mut LedgerStore,
    scope: AccessScope,
    audit_log: &'a AuditLog,
    after_post: &'a mut dyn FnMut(&LedgerStore),
}

impl Poster<'_> {
    fn entries(&mut self, record: &ApprovalRecord) -> Result<Vec<PostedEntry>, String> {
        let mut posted = Vec::with_capacity(record.entries.len());
        for spec in &record.entries {
            posted.push(self.post_spec(record, spec.clone(), None)?);
        }
        Ok(posted)
    }

    /// Reverse the original with the ledger's linked reversal (the original
    /// then reads as `Reversed`) and post the corrected entry. Both carry
    /// hash-protected metadata naming the original, the reason, the
    /// requester, and the approvers.
    fn correction(
        &mut self,
        record: &ApprovalRecord,
        original_id: Uuid,
    ) -> Result<Vec<PostedEntry>, String> {
        let (Some(reversal_spec), Some(corrected_spec)) =
            (record.entries.first(), record.entries.get(1))
        else {
            return Err("a correction request must hold a reversal and a corrected entry".into());
        };
        let original = self
            .ledger
            .entry_db()
            .get_by_uuid(&original_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("original entry {original_id} no longer exists"))?;
        if !original.verify_hashes() {
            return Err(format!(
                "original entry #{} failed hash verification; refusing to correct a record \
                 that may have been tampered with",
                original.sequence
            ));
        }
        let reversal = self.reversal(record, &original, reversal_spec)?;
        let mut corrected = corrected_spec.clone();
        corrected.metadata = Some(correction_metadata(
            record,
            "corrected_entry",
            Some(reversal.entry_id),
        ));
        let corrected = self.post_spec(record, corrected, Some(original_id))?;
        Ok(vec![reversal, corrected])
    }

    /// The reversal of `original` for this request: posted now, or found
    /// from an earlier attempt of the same request.
    fn reversal(
        &mut self,
        record: &ApprovalRecord,
        original: &vledger_ledger::JournalEntry,
        spec: &EntrySpec,
    ) -> Result<PostedEntry, String> {
        use vledger_ledger::entry::EntryStatus;

        if let Some(existing_id) = self.ledger.reversed_by(&original.id) {
            let existing = self
                .ledger
                .entry_db()
                .get_by_uuid(&existing_id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("reversal {existing_id} is missing"))?;
            if metadata_approval_id(existing.metadata.as_deref()) != Some(record.id) {
                return Err(format!(
                    "entry #{} was reversed by entry {existing_id} after this correction was \
                     requested; reject this request",
                    original.sequence
                ));
            }
            return Ok(posted_entry(&existing));
        }
        let status = self.ledger.status_of_entry(original);
        if status != EntryStatus::Posted {
            return Err(format!(
                "entry #{} now has status {status:?}; only a posted entry can be corrected",
                original.sequence
            ));
        }
        let reversal = self
            .ledger
            .reverse_with(
                original.id,
                ReversalDetails {
                    description: spec.description.clone(),
                    domain: original.domain.clone(),
                    approved_by: Some(record.approvers().join(",")),
                    metadata: Some(correction_metadata(record, "reversal", None)),
                },
            )
            .map_err(|e| e.to_string())?;
        (self.after_post)(self.ledger);
        let entry = posted_entry(&reversal);
        self.audit(record, &entry, Some(original.id))?;
        Ok(entry)
    }

    fn post_spec(
        &mut self,
        record: &ApprovalRecord,
        spec: EntrySpec,
        corrects: Option<Uuid>,
    ) -> Result<PostedEntry, String> {
        let result = Executor::new(self.ledger)
            .with_scope(self.scope.clone())
            .post_approved(spec, &record.approvers().join(","))
            .map_err(|e| e.to_string())?;
        (self.after_post)(self.ledger);
        let sequence = result.entry_sequence.unwrap_or(0);
        let entry = self
            .ledger
            .get_entry_by_sequence(sequence)
            .map(|e| posted_entry(&e))
            .ok_or_else(|| format!("posted entry {sequence} could not be read back"))?;
        self.audit(record, &entry, corrects)?;
        Ok(entry)
    }

    fn audit(
        &self,
        record: &ApprovalRecord,
        entry: &PostedEntry,
        corrects: Option<Uuid>,
    ) -> Result<(), String> {
        self.audit_log
            .append(AuditEventKind::ApprovedEntryPosted {
                approval_id: record.id,
                entry_id: entry.entry_id,
                entry_sequence: entry.sequence,
                requested_by: record.requested_by.clone(),
                approved_by: record.approvers(),
                agent_session: record.agent.as_ref().map(|a| a.session_id.clone()),
                entry_chain_hash: entry.chain_hash.clone(),
                corrects_entry_id: corrects,
            })
            .map(|_| ())
            .map_err(|e| format!("entry posted but audit write failed: {e}"))
    }
}

fn posted_entry(entry: &vledger_ledger::JournalEntry) -> PostedEntry {
    PostedEntry {
        entry_id: entry.id,
        sequence: entry.sequence,
        chain_hash: hex::encode(entry.chain_hash),
    }
}

/// Hash-protected metadata recorded on a correction's entries.
fn correction_metadata(record: &ApprovalRecord, role: &str, reversal: Option<Uuid>) -> String {
    let (original_sequence, original_entry_id, reason) = match &record.kind {
        RequestKind::Correction {
            original_sequence,
            original_entry_id,
            reason,
        } => (
            Some(*original_sequence),
            Some(*original_entry_id),
            Some(reason.as_str()),
        ),
        RequestKind::Entry => (None, None, None),
    };
    serde_json::json!({
        "correction": {
            "role": role,
            "approval_id": record.id,
            "original_entry_id": original_entry_id,
            "original_sequence": original_sequence,
            "reversal_entry_id": reversal,
            "reason": reason,
            "requested_by": record.requested_by,
            "agent_session": record.agent.as_ref().map(|a| a.session_id.as_str()),
            "approved_by": record.approvers(),
        }
    })
    .to_string()
}

fn metadata_approval_id(metadata: Option<&str>) -> Option<Uuid> {
    let value: serde_json::Value = serde_json::from_str(metadata?).ok()?;
    value["correction"]["approval_id"].as_str()?.parse().ok()
}

fn validated_reason(reason: &str) -> anyhow::Result<String> {
    let reason = reason.trim();
    let chars = reason.chars().count();
    if chars < MIN_REASON_CHARS {
        anyhow::bail!(
            "a correction needs a reason of at least {MIN_REASON_CHARS} characters explaining \
             why the original entry is wrong"
        );
    }
    if chars > MAX_REASON_CHARS {
        anyhow::bail!("the correction reason is longer than {MAX_REASON_CHARS} characters");
    }
    Ok(reason.to_string())
}

/// Build the reversal and corrected entries for `sequence` from the ledger.
fn correction_entries(
    ledger: &LedgerStore,
    scope: &AccessScope,
    sequence: u64,
    correct_amount: i64,
) -> anyhow::Result<(Vec<EntrySpec>, Uuid)> {
    use vledger_ledger::entry::{DrCr, EntryStatus};

    let original = ledger
        .get_entry_by_sequence(sequence)
        .filter(|e| scope.allows_domain(&e.domain))
        .ok_or_else(|| anyhow::anyhow!("no entry with sequence {sequence}"))?;
    if !original.verify_hashes() {
        anyhow::bail!("entry {sequence} failed hash verification; it cannot be corrected");
    }
    let status = ledger.status_of_entry(&original);
    if status != EntryStatus::Posted {
        anyhow::bail!(
            "entry {sequence} has status {status:?}; only a posted entry can be corrected"
        );
    }
    let [first, second] = original.lines.as_slice() else {
        anyhow::bail!("entry {sequence} has more than two lines; correct it manually");
    };
    let (debit, credit) = match (first.dr_cr, second.dr_cr) {
        (DrCr::Debit, DrCr::Credit) => (first, second),
        (DrCr::Credit, DrCr::Debit) => (second, first),
        (DrCr::Debit, DrCr::Debit) | (DrCr::Credit, DrCr::Credit) => {
            anyhow::bail!("entry {sequence} is not one debit and one credit")
        }
    };
    let original_amount = debit.amount.as_i64();
    if correct_amount <= 0 {
        anyhow::bail!("the corrected amount must be a positive integer in minor units");
    }
    if correct_amount == original_amount {
        anyhow::bail!("entry {sequence} already has amount {original_amount}");
    }
    let spec =
        |description: String, dr: &str, cr: &str, amount: i64, external_ref: String| EntrySpec {
            description,
            debit_account: dr.to_string(),
            credit_account: cr.to_string(),
            amount,
            currency: debit.currency_code.clone(),
            external_ref: Some(external_ref),
            idempotency_key: None,
            domain: original.domain.clone(),
            metadata: None,
        };
    let (dr, cr) = (debit.account_id.to_string(), credit.account_id.to_string());
    let entries = vec![
        spec(
            format!("Reversal of #{sequence} — {}", original.description),
            &cr,
            &dr,
            original_amount,
            format!("reversal-of-{}", original.id),
        ),
        spec(
            format!("Correction of #{sequence} — {}", original.description),
            &dr,
            &cr,
            correct_amount,
            format!("correction-of-{}", original.id),
        ),
    ];
    Ok((entries, original.id))
}

fn check_uniform(entries: &[EntrySpec]) -> anyhow::Result<()> {
    let Some(first) = entries.first() else {
        anyhow::bail!("a request needs at least one entry");
    };
    for entry in entries {
        if entry.amount <= 0 {
            anyhow::bail!("amount must be a positive integer in minor units");
        }
        if entry.currency != first.currency || entry.domain != first.domain {
            anyhow::bail!("all entries in one request must share a currency and domain");
        }
    }
    Ok(())
}
