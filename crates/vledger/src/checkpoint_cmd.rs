//! `vledger checkpoint create` and `vledger checkpoint verify`.
//!
//! Both open the data directory directly, so they run while `vledger start`
//! is stopped. With the server running, use the `create_checkpoint` and
//! `verify_checkpoint` MCP tools, which ask the server to do the same work.

use std::path::Path;

use anyhow::{Context, Result};
use vledger_ledger::LedgerStore;
use vledger_server::approvals::Actor;
use vledger_server::auth::Role;
use vledger_server::investigation::{self, Checkpoint};
use vledger_sql::scope::AccessScope;

/// Whoever can open the data directory already has full control of it.
fn operator() -> Actor {
    Actor {
        username: "cli".into(),
        role: Role::Admin,
        scope: AccessScope::Unrestricted,
        agent: None,
    }
}

fn open(data_dir: &Path) -> Result<LedgerStore> {
    LedgerStore::open(data_dir).with_context(|| {
        format!(
            "Could not open the ledger at {}. If `vledger start` is running, stop it or use \
             the create_checkpoint / verify_checkpoint MCP tools instead.",
            data_dir.display()
        )
    })
}

/// Sign a checkpoint at the newest entry and write it to `output`.
///
/// # Errors
/// Fails when the ledger cannot be opened, has no entries or no signing key,
/// or the file cannot be written.
pub fn create(data_dir: &Path, output: Option<&Path>) -> Result<()> {
    let ledger = open(data_dir)?;
    let checkpoint = investigation::create_checkpoint(&ledger, &operator())?;
    let default = format!("vledger-checkpoint-{}.json", checkpoint.sequence);
    let path = output.unwrap_or_else(|| Path::new(&default));
    std::fs::write(path, serde_json::to_string_pretty(&checkpoint)? + "\n")
        .with_context(|| format!("Could not write {}", path.display()))?;
    println!("── VectorLedger Checkpoint ─────────────────────");
    println!("  Sequence   : {}", checkpoint.sequence);
    println!("  Chain hash : {}", checkpoint.chain_hash);
    println!("  Signed by  : {}", checkpoint.signing_pubkey);
    println!("  Written to : {}", path.display());
    println!("──────────────────────────────────────────────────");
    println!("  Store this file outside this system (with your auditor, in a ticket, or");
    println!(
        "  in email). Later: vledger checkpoint verify --file {} \\",
        path.display()
    );
    println!("    --trusted-pubkey {}", checkpoint.signing_pubkey);
    Ok(())
}

/// Check the ledger against the checkpoint in `file`; exits non-zero when the
/// ledger does not extend it.
///
/// # Errors
/// Fails when the file or ledger cannot be read, the checkpoint is malformed,
/// or the ledger does not extend the checkpoint.
pub fn verify(data_dir: &Path, file: &Path, trusted_pubkey: Option<&str>) -> Result<()> {
    let raw = std::fs::read_to_string(file)
        .with_context(|| format!("Could not read {}", file.display()))?;
    let checkpoint: Checkpoint = serde_json::from_str(&raw)
        .with_context(|| format!("{} is not a VectorLedger checkpoint", file.display()))?;
    let ledger = open(data_dir)?;
    let result =
        investigation::verify_checkpoint(&ledger, &operator(), &checkpoint, trusted_pubkey)?;
    let mark = |ok: bool| if ok { "✓" } else { "✗" };
    println!("── VectorLedger Checkpoint Verification ─────────");
    println!(
        "  Checkpoint : #{} ({})",
        checkpoint.sequence, checkpoint.created_at
    );
    println!("  {} Signature valid", mark(result.signature_valid));
    match result.signer_is_trusted_key {
        Some(ok) => println!("  {} Signed by the trusted key", mark(ok)),
        None => println!("  ⚠ No --trusted-pubkey given: the signer was not checked independently"),
    }
    println!(
        "  {} Ledger has the recorded chain hash at #{}",
        mark(result.chain_hash_matches),
        checkpoint.sequence
    );
    println!(
        "  {} History 1–{} verifies ({})",
        mark(result.history_chain.verified),
        checkpoint.sequence,
        result.history_chain.detail
    );
    println!("  Entries appended since: {}", result.entries_since);
    if !result.extends_checkpoint() {
        anyhow::bail!(
            "The ledger does not extend this checkpoint. Its history may have been rewritten; \
             escalate."
        );
    }
    println!("✓ The ledger extends the checkpointed history");
    Ok(())
}
