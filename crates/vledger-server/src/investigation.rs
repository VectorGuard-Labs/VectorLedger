//! Signed checkpoints and the audit evidence engine.
//!
//! **Checkpoints** anchor the ledger to a point outside it. A checkpoint
//! records the newest entry's sequence and chain hash, signed with the
//! database key. Each chain hash commits to every earlier entry, so when the
//! operator keeps the file somewhere the ledger's operators cannot rewrite
//! (an auditor, a ticket, an email), a later [`verify_checkpoint`] shows
//! whether the ledger still extends that exact history.
//!
//! **Investigations** are the evidence engine between the ledger and an AI
//! agent. [`investigate_entry`] gathers every piece of evidence about one
//! entry, cross-checks the pieces against each other, re-verifies the Merkle
//! proof independently, and labels each finding Verified, Exception,
//! Unverified, or Informational with the check that produced it. The agent
//! summarises the findings; it never decides whether a check passed.

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use vledger_crypto::hash::{hash_leaf, hash_node};
use vledger_crypto::sign::DbVerifyingKey;
use vledger_crypto::Hash;
use vledger_ledger::entry::DrCr;
use vledger_ledger::{JournalEntry, LedgerStore};
use vledger_sql::scope::AccessScope;

use crate::approvals::Actor;
use crate::evidence::{
    self, require_evidence_access, AccountReconciliationReport, ChainCheck, InclusionProof,
};

// ── Checkpoints ───────────────────────────────────────────────────────────────

/// Checkpoint file format version.
pub const CHECKPOINT_FORMAT: u32 = 1;

/// Domain separator for the signed checkpoint bytes.
const CHECKPOINT_TAG: &[u8] = b"vledger-checkpoint-v1";

/// A signed record of the ledger's state at one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub format: u32,
    /// Sequence of the newest entry when the checkpoint was made.
    pub sequence: u64,
    /// Hex chain hash of that entry; it commits to every earlier entry.
    pub chain_hash: String,
    pub created_at: DateTime<Utc>,
    /// Hex Ed25519 public key of the database signing key.
    pub signing_pubkey: String,
    /// Hex Ed25519 signature over [`Checkpoint::signed_bytes`].
    pub signature: String,
}

impl Checkpoint {
    /// The exact bytes the signature covers:
    /// `"vledger-checkpoint-v1" || sequence (u64 LE) || chain_hash (32 bytes)
    /// || created_at RFC 3339 length (u32 LE) || created_at RFC 3339`.
    ///
    /// # Errors
    /// Fails when `chain_hash` is not 32 bytes of hex.
    pub fn signed_bytes(&self) -> Result<Vec<u8>> {
        let chain_hash = decode_hash(&self.chain_hash, "chain_hash")?;
        let created = self.created_at.to_rfc3339();
        let mut bytes = Vec::with_capacity(CHECKPOINT_TAG.len() + 48 + created.len());
        bytes.extend_from_slice(CHECKPOINT_TAG);
        bytes.extend_from_slice(&self.sequence.to_le_bytes());
        bytes.extend_from_slice(&chain_hash);
        bytes.extend_from_slice(&u32::try_from(created.len())?.to_le_bytes());
        bytes.extend_from_slice(created.as_bytes());
        Ok(bytes)
    }
}

fn decode_hash(hex_str: &str, field: &str) -> Result<Hash> {
    let bytes = hex::decode(hex_str).with_context(|| format!("'{field}' is not hex"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("'{field}' must be 32 bytes (64 hex characters)"))
}

/// Create a signed checkpoint at the ledger's newest entry.
///
/// # Errors
/// Fails for callers who are not unrestricted admins or auditors, for an
/// empty ledger, when the database has no signing key, or when the newest
/// entry cannot be read.
pub fn create_checkpoint(ledger: &LedgerStore, actor: &Actor) -> Result<Checkpoint> {
    require_evidence_access(actor, "create_checkpoint")?;
    let sequence = ledger
        .last_sequence()?
        .context("The ledger has no entries to checkpoint.")?;
    let entry = ledger
        .get_entry_by_sequence(sequence)
        .with_context(|| format!("Could not read entry #{sequence}."))?;
    let mut checkpoint = Checkpoint {
        format: CHECKPOINT_FORMAT,
        sequence,
        chain_hash: hex::encode(entry.chain_hash),
        created_at: Utc::now(),
        signing_pubkey: String::new(),
        signature: String::new(),
    };
    let (signature, pubkey) = ledger.sign_bytes(&checkpoint.signed_bytes()?).context(
        "This ledger has no database signing key (keys/db_signing_key.hex), so it cannot sign \
         a checkpoint. Run `vledger init` to create one.",
    )?;
    checkpoint.signing_pubkey = hex::encode(pubkey);
    checkpoint.signature = hex::encode(signature);
    store_checkpoint(ledger, &checkpoint)?;
    Ok(checkpoint)
}

/// Directory under the data directory where signed checkpoints are kept.
pub const CHECKPOINT_DIR: &str = "checkpoints";

fn checkpoint_dir(ledger: &LedgerStore) -> Result<std::path::PathBuf> {
    Ok(ledger
        .data_dir()
        .context("This ledger has no data directory, so it cannot store checkpoints.")?
        .join(CHECKPOINT_DIR))
}

/// Keep a copy of `checkpoint` in `<data_dir>/checkpoints`. The first
/// checkpoint at a sequence is kept; a later one at the same sequence
/// certifies the same chain hash and is not written again.
fn store_checkpoint(ledger: &LedgerStore, checkpoint: &Checkpoint) -> Result<()> {
    let Ok(dir) = checkpoint_dir(ledger) else {
        return Ok(());
    };
    std::fs::create_dir_all(&dir).with_context(|| format!("Could not create {}", dir.display()))?;
    let path = dir.join(format!("checkpoint-{}.json", checkpoint.sequence));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(serde_json::to_string_pretty(checkpoint)?.as_bytes())
                .with_context(|| format!("Could not write {}", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| format!("Could not create {}", path.display())),
    }
}

/// Sequences of the checkpoints stored on this server, ascending.
///
/// # Errors
/// Fails when the checkpoint directory cannot be read.
pub fn stored_checkpoint_sequences(ledger: &LedgerStore) -> Result<Vec<u64>> {
    let dir = checkpoint_dir(ledger)?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut sequences = Vec::new();
    for item in
        std::fs::read_dir(&dir).with_context(|| format!("Could not read {}", dir.display()))?
    {
        let name = item?.file_name();
        let name = name.to_string_lossy();
        if let Some(seq) = name
            .strip_prefix("checkpoint-")
            .and_then(|rest| rest.strip_suffix(".json"))
            .and_then(|digits| digits.parse::<u64>().ok())
        {
            sequences.push(seq);
        }
    }
    sequences.sort_unstable();
    Ok(sequences)
}

/// Load a stored checkpoint: `which` is `latest` or a sequence number.
///
/// # Errors
/// Fails when no checkpoint is stored, `which` is neither `latest` nor a
/// number, or the file is missing or malformed.
pub fn load_stored_checkpoint(ledger: &LedgerStore, which: &str) -> Result<Checkpoint> {
    let sequence = match which.trim() {
        "latest" => *stored_checkpoint_sequences(ledger)?
            .last()
            .context("No checkpoints are stored on this server. Create one first.")?,
        digits => digits.parse::<u64>().map_err(|_| {
            anyhow::anyhow!(
                "'stored_checkpoint' must be \"latest\" or a sequence number, got '{which}'"
            )
        })?,
    };
    let path = checkpoint_dir(ledger)?.join(format!("checkpoint-{sequence}.json"));
    let raw = std::fs::read_to_string(&path)
        .with_context(|| format!("No checkpoint is stored for sequence {sequence}."))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("{} is not a valid checkpoint", path.display()))
}

/// Check the ledger against a checkpoint stored on this server.
///
/// A stored copy shows the ledger is consistent with what this server
/// signed earlier. It is not an external anchor: whoever can rewrite the
/// ledger and holds the signing key can rewrite the stored copy too.
///
/// # Errors
/// As for [`load_stored_checkpoint`] and [`verify_checkpoint`].
pub fn verify_stored_checkpoint(
    ledger: &LedgerStore,
    actor: &Actor,
    which: &str,
    trusted_pubkey: Option<&str>,
) -> Result<CheckpointVerification> {
    require_evidence_access(actor, "verify_checkpoint")?;
    let checkpoint = load_stored_checkpoint(ledger, which)?;
    let mut result = verify_checkpoint(ledger, actor, &checkpoint, trusted_pubkey)?;
    result.stored_on_server = true;
    Ok(result)
}

/// The result of checking the live ledger against a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointVerification {
    pub checkpoint: Checkpoint,
    /// The signature is valid for the checkpoint's own public key.
    pub signature_valid: bool,
    /// The signer is the ledger's current signing key (`None`: no key).
    pub signer_is_ledger_key: Option<bool>,
    /// The signer is the key the caller trusts (`None`: none supplied).
    pub signer_is_trusted_key: Option<bool>,
    /// The ledger's entry at `checkpoint.sequence` has the recorded chain hash.
    pub chain_hash_matches: bool,
    /// Hash-chain check over entries 1 to `checkpoint.sequence`.
    pub history_chain: ChainCheck,
    /// Entries appended after the checkpoint.
    pub entries_since: u64,
    /// The checkpoint came from this server's own store, not from the caller.
    #[serde(default)]
    pub stored_on_server: bool,
}

impl CheckpointVerification {
    /// The ledger provably extends the checkpointed history.
    pub fn extends_checkpoint(&self) -> bool {
        self.signature_valid
            && self.signer_is_trusted_key != Some(false)
            && self.chain_hash_matches
            && self.history_chain.verified
    }
}

/// Check that the ledger still extends `checkpoint`.
///
/// `trusted_pubkey` is the hex public key the verifier trusts. Without it,
/// the signature only proves the file was not edited since signing, and the
/// result reports whether the signer is the ledger's current key.
///
/// # Errors
/// Fails for callers who are not unrestricted admins or auditors, for an
/// unsupported format, or for malformed hex fields.
pub fn verify_checkpoint(
    ledger: &LedgerStore,
    actor: &Actor,
    checkpoint: &Checkpoint,
    trusted_pubkey: Option<&str>,
) -> Result<CheckpointVerification> {
    require_evidence_access(actor, "verify_checkpoint")?;
    if checkpoint.format != CHECKPOINT_FORMAT {
        anyhow::bail!(
            "Unsupported checkpoint format {} (this server reads format {CHECKPOINT_FORMAT}).",
            checkpoint.format
        );
    }
    let pubkey = decode_hash(&checkpoint.signing_pubkey, "signing_pubkey")?;
    let signature: [u8; 64] = hex::decode(&checkpoint.signature)
        .context("'signature' is not hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("'signature' must be 64 bytes (128 hex characters)"))?;
    let signed = checkpoint.signed_bytes()?;
    let signature_valid = DbVerifyingKey::from_bytes(&pubkey)
        .and_then(|key| key.verify(&signed, &signature))
        .is_ok();
    let trusted = trusted_pubkey
        .map(|hex_key| decode_hash(hex_key, "trusted_pubkey"))
        .transpose()?;
    let recorded = decode_hash(&checkpoint.chain_hash, "chain_hash")?;
    let chain_hash_matches = ledger
        .get_entry_by_sequence(checkpoint.sequence)
        .is_some_and(|entry| entry.chain_hash == recorded);
    let history_chain = chain_check(
        ledger
            .verify_chain_range(Some(1), Some(checkpoint.sequence))
            .map(|(count, _)| count),
    );
    let last = ledger.last_sequence()?.unwrap_or(0);
    Ok(CheckpointVerification {
        checkpoint: checkpoint.clone(),
        signature_valid,
        signer_is_ledger_key: ledger.signing_public_key().map(|key| key == pubkey),
        signer_is_trusted_key: trusted.map(|key| key == pubkey),
        chain_hash_matches,
        history_chain,
        entries_since: last.saturating_sub(checkpoint.sequence),
        stored_on_server: false,
    })
}

/// Verify either a checkpoint the caller supplied or one stored on this
/// server (`latest` when neither is given).
///
/// # Errors
/// Fails when both are given, and as for [`verify_checkpoint`] and
/// [`verify_stored_checkpoint`].
pub fn verify_checkpoint_request(
    ledger: &LedgerStore,
    actor: &Actor,
    checkpoint: Option<&Checkpoint>,
    stored: Option<&str>,
    trusted_pubkey: Option<&str>,
) -> Result<CheckpointVerification> {
    match (checkpoint, stored) {
        (Some(_), Some(_)) => {
            anyhow::bail!("Pass either 'checkpoint' or 'stored_checkpoint', not both.")
        }
        (Some(checkpoint), None) => verify_checkpoint(ledger, actor, checkpoint, trusted_pubkey),
        (None, which) => {
            verify_stored_checkpoint(ledger, actor, which.unwrap_or("latest"), trusted_pubkey)
        }
    }
}

fn chain_check(result: Result<usize, vledger_ledger::LedgerError>) -> ChainCheck {
    match result {
        Ok(count) => ChainCheck {
            verified: true,
            detail: format!("{count} entries verified"),
        },
        Err(e) => ChainCheck {
            verified: false,
            detail: e.to_string(),
        },
    }
}

// ── Investigations ────────────────────────────────────────────────────────────

/// Default number of entries on each side of the investigated entry that the
/// inclusion proof and range chain check cover.
pub const DEFAULT_PROOF_RADIUS: u64 = 25;

/// How a finding was established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingStatus {
    /// A deterministic check passed.
    Verified,
    /// A deterministic check failed or found a discrepancy.
    Exception,
    /// No check in this investigation establishes it either way.
    Unverified,
    /// Context that is not a pass/fail result.
    Informational,
}

/// One labelled finding with the check that produced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub status: FindingStatus,
    /// Short name of what was checked.
    pub check: String,
    pub detail: String,
    /// The deterministic operation that produced the finding.
    pub source: String,
}

fn finding(status: FindingStatus, check: &str, detail: String, source: &str) -> Finding {
    Finding {
        status,
        check: check.to_string(),
        detail,
        source: source.to_string(),
    }
}

/// What to investigate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationQuery {
    pub sequence: u64,
    #[serde(default = "default_radius")]
    pub proof_radius: u64,
    /// Also verify the whole ledger's hash chain (slower on large ledgers).
    #[serde(default)]
    pub verify_full_chain: bool,
    /// A checkpoint to check the ledger against.
    #[serde(default)]
    pub checkpoint: Option<Checkpoint>,
    /// A checkpoint stored on this server: `latest` or a sequence number.
    #[serde(default)]
    pub stored_checkpoint: Option<String>,
    /// Hex public key the caller trusts for `checkpoint`.
    #[serde(default)]
    pub trusted_pubkey: Option<String>,
}

fn default_radius() -> u64 {
    DEFAULT_PROOF_RADIUS
}

/// One line of the investigated entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigatedLine {
    pub account_code: String,
    pub account_type: String,
    pub dr_cr: String,
    pub amount: i128,
    pub currency: String,
}

/// Everything the evidence engine established about one entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryInvestigation {
    pub query: InvestigationQuery,
    pub generated_at: DateTime<Utc>,
    pub vledger_version: String,
    /// Ledger state the investigation ran against.
    pub ledger_last_sequence: u64,
    pub ledger_chain_tip: String,
    pub entry_id: String,
    pub description: String,
    pub domain: String,
    pub recorded_status: String,
    pub effective_status: String,
    pub effective_at: DateTime<Utc>,
    pub posted_at: DateTime<Utc>,
    pub external_ref: Option<String>,
    pub approved_by: Option<String>,
    pub content_hash: String,
    pub chain_hash: String,
    pub prev_hash: String,
    pub lines: Vec<InvestigatedLine>,
    pub accounts: Vec<AccountReconciliationReport>,
    pub proof: Option<InclusionProof>,
    pub checkpoint: Option<CheckpointVerification>,
    pub findings: Vec<Finding>,
}

impl EntryInvestigation {
    /// Findings with the given status.
    pub fn count(&self, status: FindingStatus) -> usize {
        self.findings.iter().filter(|f| f.status == status).count()
    }
}

/// Gather, cross-check, and label the evidence about entry `query.sequence`.
///
/// # Errors
/// Fails when the entry does not exist or is outside the caller's scope,
/// when a checkpoint is supplied by a caller without unrestricted evidence
/// access, or when the ledger cannot be read.
pub fn investigate_entry(
    ledger: &LedgerStore,
    actor: &Actor,
    query: &InvestigationQuery,
) -> Result<EntryInvestigation> {
    let sequence = query.sequence;
    let entry = ledger
        .get_entry_by_sequence(sequence)
        .filter(|e| actor.scope.allows_domain(&e.domain))
        .with_context(|| format!("Entry #{sequence} not found."))?;
    let mut report = new_report(ledger, query, &entry)?;
    check_hashes(ledger, &entry, &mut report.findings);
    check_balanced(&entry, &mut report.findings);
    check_accounts(ledger, &actor.scope, &entry, &mut report)?;
    check_proof(ledger, &actor.scope, &entry, query, &mut report);
    check_chain(ledger, query, &mut report.findings);
    let trusted = query.trusted_pubkey.as_deref();
    let verification = match (&query.checkpoint, &query.stored_checkpoint) {
        (Some(_), Some(_)) => {
            anyhow::bail!("Pass either 'checkpoint' or 'stored_checkpoint', not both.")
        }
        (Some(checkpoint), None) => Some(verify_checkpoint(ledger, actor, checkpoint, trusted)?),
        (None, Some(which)) => Some(verify_stored_checkpoint(ledger, actor, which, trusted)?),
        (None, None) => None,
    };
    match &verification {
        Some(v) => report.findings.extend(checkpoint_findings(v)),
        None => report.findings.push(finding(
            FindingStatus::Unverified,
            "External anchor",
            "No checkpoint was supplied, so nothing outside this ledger confirms its history. \
             Compare against a checkpoint kept off-system to rule out a rewritten ledger."
                .into(),
            "investigate_entry",
        )),
    }
    report.checkpoint = verification;
    note_context(&entry, &mut report.findings);
    Ok(report)
}

fn new_report(
    ledger: &LedgerStore,
    query: &InvestigationQuery,
    entry: &JournalEntry,
) -> Result<EntryInvestigation> {
    Ok(EntryInvestigation {
        query: query.clone(),
        generated_at: Utc::now(),
        vledger_version: env!("CARGO_PKG_VERSION").to_string(),
        ledger_last_sequence: ledger.last_sequence()?.unwrap_or(0),
        ledger_chain_tip: hex::encode(ledger.chain_tip()),
        entry_id: entry.id.to_string(),
        description: entry.description.clone(),
        domain: entry.domain.clone(),
        recorded_status: format!("{:?}", entry.status),
        effective_status: format!("{:?}", ledger.effective_status(&entry.id)),
        effective_at: entry.effective_at,
        posted_at: entry.posted_at,
        external_ref: entry.external_ref.clone().filter(|r| !r.is_empty()),
        approved_by: entry.approved_by.clone(),
        content_hash: hex::encode(entry.content_hash),
        chain_hash: hex::encode(entry.chain_hash),
        prev_hash: hex::encode(entry.prev_hash),
        lines: Vec::new(),
        accounts: Vec::new(),
        proof: None,
        checkpoint: None,
        findings: Vec::new(),
    })
}

fn check_hashes(ledger: &LedgerStore, entry: &JournalEntry, findings: &mut Vec<Finding>) {
    let source = "JournalEntry::verify_hashes";
    findings.push(if entry.verify_hashes() {
        finding(
            FindingStatus::Verified,
            "Entry hashes",
            "content_hash and chain_hash recompute to the stored values.".into(),
            source,
        )
    } else {
        finding(
            FindingStatus::Exception,
            "Entry hashes",
            "The recomputed content_hash or chain_hash differs from the stored value: the \
             entry has been altered."
                .into(),
            source,
        )
    });
    let expected_prev = match entry.sequence {
        1 => Some(vledger_crypto::ZERO_HASH),
        n => ledger
            .get_entry_by_sequence(n - 1)
            .map(|prev| prev.chain_hash),
    };
    let source = "prev_hash compared with the previous entry's chain_hash";
    findings.push(match expected_prev {
        Some(expected) if expected == entry.prev_hash => finding(
            FindingStatus::Verified,
            "Link to previous entry",
            format!(
                "prev_hash equals the chain_hash of #{}.",
                entry.sequence.saturating_sub(1)
            ),
            source,
        ),
        Some(expected) => finding(
            FindingStatus::Exception,
            "Link to previous entry",
            format!(
                "prev_hash {} does not equal the previous chain_hash {}.",
                hex::encode(entry.prev_hash),
                hex::encode(expected)
            ),
            source,
        ),
        None => finding(
            FindingStatus::Exception,
            "Link to previous entry",
            format!("Entry #{} is missing.", entry.sequence - 1),
            source,
        ),
    });
}

fn check_balanced(entry: &JournalEntry, findings: &mut Vec<Finding>) {
    let mut by_currency: std::collections::BTreeMap<&str, i128> = Default::default();
    for line in &entry.lines {
        let signed = match line.dr_cr {
            DrCr::Debit => line.amount.as_i128(),
            DrCr::Credit => -line.amount.as_i128(),
        };
        *by_currency.entry(line.currency_code.as_str()).or_insert(0) += signed;
    }
    let unbalanced: Vec<String> = by_currency
        .iter()
        .filter(|(_, net)| **net != 0)
        .map(|(currency, net)| format!("{currency} off by {net} minor units"))
        .collect();
    findings.push(if unbalanced.is_empty() {
        finding(
            FindingStatus::Verified,
            "Double entry",
            format!(
                "Debits equal credits in every currency across {} lines.",
                entry.lines.len()
            ),
            "sum of the entry's lines",
        )
    } else {
        finding(
            FindingStatus::Exception,
            "Double entry",
            format!("Unbalanced: {}.", unbalanced.join(", ")),
            "sum of the entry's lines",
        )
    });
}

fn check_accounts(
    ledger: &LedgerStore,
    scope: &AccessScope,
    entry: &JournalEntry,
    report: &mut EntryInvestigation,
) -> Result<()> {
    let mut seen = Vec::new();
    for line in &entry.lines {
        let account = ledger.get_account(&line.account_id).with_context(|| {
            format!("Account {} on this entry does not exist.", line.account_id)
        })?;
        report.lines.push(InvestigatedLine {
            account_code: account.code.clone(),
            account_type: format!("{:?}", account.account_type),
            dr_cr: format!("{:?}", line.dr_cr),
            amount: line.amount.as_i128(),
            currency: line.currency_code.clone(),
        });
        if seen.contains(&line.account_id) {
            continue;
        }
        seen.push(line.account_id);
        let rec = evidence::reconcile_account(ledger, scope, &line.account_id.to_string(), 0)?;
        report.findings.push(reconciliation_finding(&rec));
        report.accounts.push(rec);
    }
    Ok(())
}

fn reconciliation_finding(rec: &AccountReconciliationReport) -> Finding {
    let source = "LedgerStore::reconcile_account (same rules as `vledger reconcile`)";
    let check = format!("Reconciliation of {}", rec.code);
    if rec.discrepancy() != 0 {
        return finding(
            FindingStatus::Exception,
            &check,
            format!(
                "Running balance {} differs from the journal recomputation {} by {} minor \
                 units.",
                rec.cached_balance,
                rec.recomputed_balance,
                rec.discrepancy()
            ),
            source,
        );
    }
    let mut detail = format!(
        "Running balance {} {} equals the recomputation from {} lines.",
        rec.cached_balance, rec.currency, rec.lines_counted
    );
    if rec.cached_balance < 0 {
        detail.push_str(match rec.account_type.as_str() {
            "Asset" | "Expense" | "Suspense" => {
                " The account is overdrawn; overdrafts are allowed."
            }
            _ => " It is a debit balance on a credit-normal account.",
        });
    }
    finding(FindingStatus::Verified, &check, detail, source)
}

fn check_proof(
    ledger: &LedgerStore,
    scope: &AccessScope,
    entry: &JournalEntry,
    query: &InvestigationQuery,
    report: &mut EntryInvestigation,
) {
    let from = entry.sequence.saturating_sub(query.proof_radius).max(1);
    let to = entry
        .sequence
        .saturating_add(query.proof_radius)
        .min(report.ledger_last_sequence);
    let source = "evidence::inclusion_proof, then re-verified independently";
    let check = "Merkle inclusion";
    match evidence::inclusion_proof(ledger, scope, entry.sequence, from, to) {
        Ok(proof) => {
            let finding = match independent_proof_check(&proof, entry) {
                Ok(()) => finding(
                    FindingStatus::Verified,
                    check,
                    format!(
                        "Entry is leaf {} of {} under root {} for sequences {from}–{to}. The \
                         leaf was recomputed from the entry's own content_hash and the path \
                         was walked to the root again, separately from the proof builder.",
                        proof.leaf_index, proof.leaf_count, proof.merkle_root
                    ),
                    source,
                ),
                Err(problem) => finding(FindingStatus::Exception, check, problem, source),
            };
            report.findings.push(finding);
            report.proof = Some(proof);
        }
        Err(e) => report.findings.push(finding(
            FindingStatus::Exception,
            check,
            format!("No proof could be built for sequences {from}–{to}: {e}"),
            source,
        )),
    }
}

/// Re-verify a proof from first principles, cross-checking it against the
/// entry rather than trusting the proof's own fields.
fn independent_proof_check(proof: &InclusionProof, entry: &JournalEntry) -> Result<(), String> {
    if proof.content_hash != hex::encode(entry.content_hash) {
        return Err("The proof's content_hash does not match the entry's content_hash.".into());
    }
    let leaf = hash_leaf(&entry.content_hash);
    if proof.leaf_hash != hex::encode(leaf) {
        return Err("The proof's leaf_hash is not BLAKE3(0x00 || content_hash).".into());
    }
    let mut current = leaf;
    for (i, step) in proof.path.iter().enumerate() {
        let sibling =
            decode_hash(&step.sibling, "sibling").map_err(|e| format!("step {i}: {e}"))?;
        current = if step.sibling_is_left {
            hash_node(&sibling, &current)
        } else {
            hash_node(&current, &sibling)
        };
    }
    if hex::encode(current) != proof.merkle_root {
        return Err(format!(
            "Walking the path gives {} but the proof's root is {}.",
            hex::encode(current),
            proof.merkle_root
        ));
    }
    Ok(())
}

fn check_chain(ledger: &LedgerStore, query: &InvestigationQuery, findings: &mut Vec<Finding>) {
    let from = query.sequence.saturating_sub(query.proof_radius).max(1);
    let to = query.sequence.saturating_add(query.proof_radius);
    let range = chain_check(
        ledger
            .verify_chain_range(Some(from), Some(to))
            .map(|(count, _)| count),
    );
    findings.push(chain_finding(
        &format!("Hash chain over sequences {from}–{to}"),
        &range,
        "LedgerStore::verify_chain_range",
    ));
    if query.verify_full_chain {
        let full = chain_check(
            ledger
                .verify_chain_integrity()
                .map(|()| ledger.entry_count()),
        );
        findings.push(chain_finding(
            "Hash chain over the whole ledger",
            &full,
            "LedgerStore::verify_chain_integrity",
        ));
    } else {
        findings.push(finding(
            FindingStatus::Unverified,
            "Hash chain over the whole ledger",
            "Not run in this investigation (verify_full_chain was false). Call verify_chain \
             to check every entry."
                .into(),
            "investigate_entry",
        ));
    }
}

fn chain_finding(check: &str, result: &ChainCheck, source: &str) -> Finding {
    let status = if result.verified {
        FindingStatus::Verified
    } else {
        FindingStatus::Exception
    };
    finding(status, check, result.detail.clone(), source)
}

/// Findings for a checkpoint check. A checkpoint the caller supplied is an
/// external anchor; one from this server's own store only shows consistency,
/// so the anchor stays unverified until a person compares it with their copy.
fn checkpoint_findings(v: &CheckpointVerification) -> Vec<Finding> {
    let source = if v.stored_on_server {
        "investigation::verify_stored_checkpoint"
    } else {
        "investigation::verify_checkpoint"
    };
    let cp = &v.checkpoint;
    if !v.extends_checkpoint() {
        return vec![finding(
            FindingStatus::Exception,
            "Checkpoint",
            format!(
                "The ledger does not extend the checkpoint at #{}: {}. Escalate: history may \
                 have been rewritten.",
                cp.sequence,
                checkpoint_problems(v).join("; ")
            ),
            source,
        )];
    }
    let signer = match (v.signer_is_trusted_key, v.signer_is_ledger_key) {
        (Some(true), _) => "the trusted key you supplied",
        (None, Some(true)) => "the ledger's current key (no independent key was supplied)",
        _ => "a key that is not the ledger's current key",
    };
    let extends = format!(
        "The ledger still extends the checkpoint at #{seq} made {at}: entry #{seq} has the \
         recorded chain hash and entries 1–{seq} verify. {since} entries were appended since. \
         Signed by {signer}.",
        seq = cp.sequence,
        at = cp.created_at.to_rfc3339(),
        since = v.entries_since
    );
    if !v.stored_on_server {
        return vec![finding(
            FindingStatus::Verified,
            "External anchor (checkpoint)",
            extends,
            source,
        )];
    }
    vec![
        finding(
            FindingStatus::Verified,
            "Consistency with stored checkpoint",
            extends,
            source,
        ),
        finding(
            FindingStatus::Unverified,
            "External anchor",
            format!(
                "The checkpoint came from this server's own store, which someone able to \
                 rewrite the ledger could also rewrite. To anchor it, a person must compare \
                 it with their off-system copy of checkpoint #{}: chain hash {} created {}.",
                cp.sequence,
                cp.chain_hash,
                cp.created_at.to_rfc3339()
            ),
            source,
        ),
    ]
}

fn checkpoint_problems(v: &CheckpointVerification) -> Vec<&'static str> {
    let mut problems = Vec::new();
    if !v.signature_valid {
        problems.push("the checkpoint's signature is invalid (the file was edited)");
    }
    if v.signer_is_trusted_key == Some(false) {
        problems.push("it was not signed by the trusted key");
    }
    if !v.chain_hash_matches {
        problems.push("the ledger's entry at that sequence has a different chain hash");
    }
    if !v.history_chain.verified {
        problems.push("the history up to the checkpoint does not verify");
    }
    problems
}

fn note_context(entry: &JournalEntry, findings: &mut Vec<Finding>) {
    let approval = match &entry.approved_by {
        Some(who) => format!("Approved by {who} (the entry's approved_by field)."),
        None => "The entry's approved_by field is empty: it was posted directly, not through \
                 the approval workflow."
            .into(),
    };
    findings.push(finding(
        FindingStatus::Verified,
        "Approval record",
        approval,
        "JournalEntry::approved_by",
    ));
    if entry.external_ref.as_deref().is_none_or(str::is_empty) {
        findings.push(finding(
            FindingStatus::Informational,
            "External reference",
            "The entry has no external_ref. Whether that matters depends on the institution's \
             policy."
                .into(),
            "JournalEntry::external_ref",
        ));
    }
    findings.push(finding(
        FindingStatus::Informational,
        "Business purpose",
        "Whether the accounts and description fit the business event cannot be established \
         from the ledger; it needs the underlying documents and accounting policy."
            .into(),
        "investigate_entry",
    ));
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use vledger_crypto::sign::DbSigningKey;
    use vledger_ledger::{Account, AccountType, Amount, JournalEntryBuilder};

    use super::*;
    use crate::auth::Role;

    /// A signed ledger with CASH (Asset) and REV (Income) in `main` and
    /// `entries` entries of 100 minor units each.
    fn ledger(entries: u64) -> (TempDir, LedgerStore) {
        let dir = TempDir::new().unwrap();
        for sub in ["wal", "pages", "keys"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(
            dir.path().join("keys").join("db_signing_key.hex"),
            hex::encode(DbSigningKey::generate().to_bytes()),
        )
        .unwrap();
        let mut store = LedgerStore::open(dir.path()).unwrap();
        let cash = store
            .create_account(Account::new(
                "CASH",
                "Cash",
                AccountType::Asset,
                "USD",
                "main",
            ))
            .unwrap();
        let rev = store
            .create_account(Account::new(
                "REV",
                "Revenue",
                AccountType::Income,
                "USD",
                "main",
            ))
            .unwrap();
        for _ in 0..entries {
            post(&mut store, cash, rev, 100);
        }
        (dir, store)
    }

    fn post(store: &mut LedgerStore, dr: uuid::Uuid, cr: uuid::Uuid, amount: i64) {
        let amount = Amount::new(amount).unwrap();
        let entry = JournalEntryBuilder::new("sale", "main")
            .debit(dr, amount, "USD")
            .credit(cr, amount, "USD")
            .build();
        store.post_entry(entry).unwrap();
    }

    fn actor(role: Role, domain: Option<&str>) -> Actor {
        Actor {
            username: "tester".into(),
            role,
            scope: AccessScope::from_option(domain.map(str::to_string)),
            agent: None,
        }
    }

    fn ids(store: &LedgerStore) -> (uuid::Uuid, uuid::Uuid) {
        let id = |code: &str| store.all_accounts().find(|a| a.code == code).unwrap().id;
        (id("CASH"), id("REV"))
    }

    #[test]
    fn checkpoint_round_trip_and_later_appends() {
        let (_dir, mut store) = ledger(3);
        let auditor = actor(Role::Auditor, None);
        let checkpoint = create_checkpoint(&store, &auditor).unwrap();
        assert_eq!(checkpoint.sequence, 3);
        let (cash, rev) = ids(&store);
        post(&mut store, cash, rev, 50);
        let result = verify_checkpoint(&store, &auditor, &checkpoint, None).unwrap();
        assert!(result.extends_checkpoint(), "{result:?}");
        assert_eq!(result.entries_since, 1);
        assert_eq!(result.signer_is_ledger_key, Some(true));
        let trusted = checkpoint.signing_pubkey.clone();
        let result = verify_checkpoint(&store, &auditor, &checkpoint, Some(&trusted)).unwrap();
        assert_eq!(result.signer_is_trusted_key, Some(true));
    }

    #[test]
    fn edited_checkpoint_fails_its_signature() {
        let (_dir, store) = ledger(3);
        let auditor = actor(Role::Auditor, None);
        let mut checkpoint = create_checkpoint(&store, &auditor).unwrap();
        checkpoint.sequence = 2;
        let result = verify_checkpoint(&store, &auditor, &checkpoint, None).unwrap();
        assert!(!result.signature_valid);
        assert!(!result.extends_checkpoint());
    }

    #[test]
    fn untrusted_signer_does_not_extend() {
        let (_dir, store) = ledger(2);
        let auditor = actor(Role::Auditor, None);
        let checkpoint = create_checkpoint(&store, &auditor).unwrap();
        let other = hex::encode(DbSigningKey::generate().public_key().to_bytes());
        let result = verify_checkpoint(&store, &auditor, &checkpoint, Some(&other)).unwrap();
        assert_eq!(result.signer_is_trusted_key, Some(false));
        assert!(!result.extends_checkpoint());
    }

    #[test]
    fn rewritten_history_is_detected() {
        // A validly signed checkpoint whose chain hash the ledger no longer
        // has: what an auditor holds after the ledger's history is replaced.
        let (_dir, store) = ledger(3);
        let auditor = actor(Role::Auditor, None);
        let mut checkpoint = create_checkpoint(&store, &auditor).unwrap();
        checkpoint.chain_hash = hex::encode([7u8; 32]);
        let (signature, _) = store
            .sign_bytes(&checkpoint.signed_bytes().unwrap())
            .unwrap();
        checkpoint.signature = hex::encode(signature);
        let result = verify_checkpoint(&store, &auditor, &checkpoint, None).unwrap();
        assert!(result.signature_valid);
        assert!(!result.chain_hash_matches);
        assert!(!result.extends_checkpoint());
        let finding = &checkpoint_findings(&result)[0];
        assert_eq!(finding.status, FindingStatus::Exception);
        assert!(
            finding.detail.contains("different chain hash"),
            "{}",
            finding.detail
        );
    }

    #[test]
    fn checkpoints_need_unrestricted_admin_or_auditor() {
        let (_dir, store) = ledger(1);
        assert!(create_checkpoint(&store, &actor(Role::Operator, None)).is_err());
        assert!(create_checkpoint(&store, &actor(Role::Auditor, Some("main"))).is_err());
        let empty = TempDir::new().unwrap();
        std::fs::create_dir_all(empty.path().join("wal")).unwrap();
        std::fs::create_dir_all(empty.path().join("pages")).unwrap();
        let unsigned = LedgerStore::open(empty.path()).unwrap();
        assert!(create_checkpoint(&unsigned, &actor(Role::Admin, None)).is_err());
    }

    fn query(sequence: u64) -> InvestigationQuery {
        InvestigationQuery {
            sequence,
            proof_radius: DEFAULT_PROOF_RADIUS,
            verify_full_chain: true,
            checkpoint: None,
            stored_checkpoint: None,
            trusted_pubkey: None,
        }
    }

    fn status_of(report: &EntryInvestigation, check: &str) -> FindingStatus {
        report
            .findings
            .iter()
            .find(|f| f.check.starts_with(check))
            .unwrap_or_else(|| panic!("no finding {check}: {:?}", report.findings))
            .status
    }

    #[test]
    fn investigation_labels_every_finding() {
        let (_dir, store) = ledger(5);
        let auditor = actor(Role::Auditor, None);
        let report = investigate_entry(&store, &auditor, &query(3)).unwrap();
        for check in [
            "Entry hashes",
            "Link to previous entry",
            "Double entry",
            "Reconciliation of CASH",
            "Reconciliation of REV",
            "Merkle inclusion",
            "Hash chain over sequences",
            "Hash chain over the whole ledger",
            "Approval record",
        ] {
            assert_eq!(
                status_of(&report, check),
                FindingStatus::Verified,
                "{check}"
            );
        }
        assert_eq!(
            status_of(&report, "External anchor"),
            FindingStatus::Unverified
        );
        assert_eq!(
            status_of(&report, "Business purpose"),
            FindingStatus::Informational
        );
        assert_eq!(report.count(FindingStatus::Exception), 0);
        assert_eq!(report.lines.len(), 2);
        assert_eq!(report.proof.as_ref().map(|p| p.leaf_count), Some(5));
    }

    #[test]
    fn investigation_with_checkpoint_anchors_and_notes_overdraft() {
        let (_dir, mut store) = ledger(1);
        let auditor = actor(Role::Auditor, None);
        let checkpoint = create_checkpoint(&store, &auditor).unwrap();
        let (cash, rev) = ids(&store);
        post(&mut store, rev, cash, 500);
        let mut q = query(2);
        q.verify_full_chain = false;
        q.trusted_pubkey = Some(checkpoint.signing_pubkey.clone());
        q.checkpoint = Some(checkpoint);
        let report = investigate_entry(&store, &auditor, &q).unwrap();
        assert_eq!(
            status_of(&report, "External anchor"),
            FindingStatus::Verified
        );
        assert_eq!(
            status_of(&report, "Hash chain over the whole ledger"),
            FindingStatus::Unverified
        );
        let cash_rec = report
            .findings
            .iter()
            .find(|f| f.check == "Reconciliation of CASH")
            .unwrap();
        assert!(cash_rec.detail.contains("overdrawn"), "{}", cash_rec.detail);
    }

    #[test]
    fn investigation_follows_scope() {
        let (_dir, store) = ledger(1);
        let other = actor(Role::Auditor, Some("other"));
        assert!(investigate_entry(&store, &other, &query(1)).is_err());
        assert!(investigate_entry(&store, &actor(Role::Auditor, None), &query(9)).is_err());
    }

    #[test]
    fn independent_proof_check_catches_a_wrong_root() {
        let (_dir, store) = ledger(4);
        let entry = store.get_entry_by_sequence(2).unwrap();
        let mut proof =
            evidence::inclusion_proof(&store, &AccessScope::unrestricted(), 2, 1, 4).unwrap();
        assert!(independent_proof_check(&proof, &entry).is_ok());
        proof.merkle_root = hex::encode([1u8; 32]);
        assert!(independent_proof_check(&proof, &entry).is_err());
        let other = store.get_entry_by_sequence(3).unwrap();
        assert!(independent_proof_check(&proof, &other).is_err());
    }

    #[test]
    fn checkpoints_are_stored_and_loaded_by_sequence_or_latest() {
        let (dir, mut store) = ledger(2);
        let auditor = actor(Role::Auditor, None);
        let first = create_checkpoint(&store, &auditor).unwrap();
        assert!(dir.path().join("checkpoints/checkpoint-2.json").exists());
        let again = create_checkpoint(&store, &auditor).unwrap();
        assert_ne!(first.created_at, again.created_at);
        // The first checkpoint at a sequence is kept.
        assert_eq!(load_stored_checkpoint(&store, "2").unwrap(), first);
        let (cash, rev) = ids(&store);
        post(&mut store, cash, rev, 10);
        let later = create_checkpoint(&store, &auditor).unwrap();
        assert_eq!(stored_checkpoint_sequences(&store).unwrap(), vec![2, 3]);
        assert_eq!(load_stored_checkpoint(&store, "latest").unwrap(), later);
        assert!(load_stored_checkpoint(&store, "7").is_err());
        assert!(load_stored_checkpoint(&store, "newest").is_err());
    }

    #[test]
    fn stored_checkpoint_shows_consistency_but_not_an_external_anchor() {
        let (_dir, store) = ledger(3);
        let auditor = actor(Role::Auditor, None);
        create_checkpoint(&store, &auditor).unwrap();
        let mut q = query(2);
        q.verify_full_chain = false;
        q.stored_checkpoint = Some("latest".into());
        let report = investigate_entry(&store, &auditor, &q).unwrap();
        assert_eq!(
            status_of(&report, "Consistency with stored checkpoint"),
            FindingStatus::Verified
        );
        assert_eq!(
            status_of(&report, "External anchor"),
            FindingStatus::Unverified
        );
        assert!(report
            .checkpoint
            .as_ref()
            .is_some_and(|v| v.stored_on_server));
        let both = InvestigationQuery {
            checkpoint: Some(load_stored_checkpoint(&store, "3").unwrap()),
            ..q
        };
        assert!(investigate_entry(&store, &auditor, &both).is_err());
    }

    #[test]
    fn verify_request_defaults_to_the_latest_stored_checkpoint() {
        let (_dir, store) = ledger(1);
        let auditor = actor(Role::Auditor, None);
        assert!(verify_checkpoint_request(&store, &auditor, None, None, None).is_err());
        create_checkpoint(&store, &auditor).unwrap();
        let result = verify_checkpoint_request(&store, &auditor, None, None, None).unwrap();
        assert!(result.stored_on_server && result.extends_checkpoint());
    }
}
