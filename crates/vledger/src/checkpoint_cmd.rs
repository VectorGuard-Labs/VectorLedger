//! `vledger checkpoint create` and `vledger checkpoint verify`.
//!
//! When `vledger start` is running, both commands ask it to do the work over
//! TLS, logged in as an unrestricted admin or auditor, so no downtime is
//! needed. Otherwise they open the data directory directly. Either way the
//! server keeps a copy of each checkpoint in `<data_dir>/checkpoints`.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::{json, Value};
use vledger_ledger::LedgerStore;
use vledger_server::approvals::Actor;
use vledger_server::auth::Role;
use vledger_server::investigation::{self, Checkpoint, CheckpointVerification};
use vledger_sql::scope::AccessScope;

/// A running server to use, and who to log in as.
pub struct Remote {
    pub addr: String,
    pub ca_cert: Option<String>,
    pub username: String,
    pub password: String,
}

/// Which checkpoint `verify` checks.
pub enum Target {
    /// A checkpoint file, normally the off-system copy.
    File(PathBuf),
    /// A checkpoint stored on the server: `latest` or a sequence.
    Stored(String),
}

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
            "Could not open the ledger at {}. If `vledger start` is running on another \
             address, pass --server <host:port>.",
            data_dir.display()
        )
    })
}

async fn evidence(remote: &Remote, command: &Value) -> Result<Value> {
    let target = vledger_mcp::network::NetworkTarget {
        addr: remote.addr.clone(),
        ca_cert: remote.ca_cert.clone(),
    };
    let client = vledger_mcp::network::NetworkConnection::connect(
        &target,
        &remote.username,
        &remote.password,
        None,
    )
    .await
    .with_context(|| format!("Cannot connect to vledger at {}", remote.addr))?;
    let resp = client.execute_evidence(command).await?;
    if !resp["ok"].as_bool().unwrap_or(false) {
        anyhow::bail!(
            "{}",
            resp["error"]
                .as_str()
                .unwrap_or("checkpoint request failed")
        );
    }
    Ok(resp["evidence"].clone())
}

/// Sign a checkpoint at the newest entry and write it to `output`.
///
/// # Errors
/// Fails when the ledger cannot be reached, has no entries or no signing
/// key, the login lacks unrestricted admin or auditor access, or the file
/// cannot be written.
pub async fn create(data_dir: &Path, output: Option<&Path>, remote: Option<&Remote>) -> Result<()> {
    let checkpoint: Checkpoint = match remote {
        Some(remote) => {
            serde_json::from_value(evidence(remote, &json!({ "op": "create_checkpoint" })).await?)?
        }
        None => investigation::create_checkpoint(&open(data_dir)?, &operator())?,
    };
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
    println!("  The server keeps its own copy in <data_dir>/checkpoints. Store this file");
    println!("  outside this system too (with your auditor, in a ticket, or in email):");
    println!("  only an off-system copy anchors the history. Later:");
    println!("    vledger checkpoint verify --file {} \\", path.display());
    println!("      --trusted-pubkey {}", checkpoint.signing_pubkey);
    Ok(())
}

/// Check the ledger against a checkpoint; exits non-zero when the ledger does
/// not extend it.
///
/// # Errors
/// Fails when the checkpoint or ledger cannot be read, the checkpoint is
/// malformed, or the ledger does not extend it.
pub async fn verify(
    data_dir: &Path,
    target: &Target,
    trusted_pubkey: Option<&str>,
    remote: Option<&Remote>,
) -> Result<()> {
    let (supplied, stored) = match target {
        Target::File(file) => {
            let raw = std::fs::read_to_string(file)
                .with_context(|| format!("Could not read {}", file.display()))?;
            let checkpoint: Checkpoint = serde_json::from_str(&raw)
                .with_context(|| format!("{} is not a VectorLedger checkpoint", file.display()))?;
            (Some(checkpoint), None)
        }
        Target::Stored(which) => (None, Some(which.as_str())),
    };
    let result: CheckpointVerification = match remote {
        Some(remote) => serde_json::from_value(
            evidence(
                remote,
                &json!({
                    "op": "verify_checkpoint", "checkpoint": supplied,
                    "stored_checkpoint": stored, "trusted_pubkey": trusted_pubkey
                }),
            )
            .await?,
        )?,
        None => investigation::verify_checkpoint_request(
            &open(data_dir)?,
            &operator(),
            supplied.as_ref(),
            stored,
            trusted_pubkey,
        )?,
    };
    print_verification(&result);
    if !result.extends_checkpoint() {
        anyhow::bail!(
            "The ledger does not extend this checkpoint. Its history may have been rewritten; \
             escalate."
        );
    }
    println!("✓ The ledger extends the checkpointed history");
    if result.stored_on_server {
        println!(
            "  This was the server's own copy, which shows consistency only. To anchor the \
             history, verify your off-system copy with --file."
        );
    }
    Ok(())
}

fn print_verification(result: &CheckpointVerification) {
    let cp = &result.checkpoint;
    let mark = |ok: bool| if ok { "✓" } else { "✗" };
    println!("── VectorLedger Checkpoint Verification ─────────");
    println!("  Checkpoint : #{} ({})", cp.sequence, cp.created_at);
    println!(
        "  Source     : {}",
        if result.stored_on_server {
            "stored on the server"
        } else {
            "file"
        }
    );
    println!("  {} Signature valid", mark(result.signature_valid));
    match result.signer_is_trusted_key {
        Some(ok) => println!("  {} Signed by the trusted key", mark(ok)),
        None => println!("  ⚠ No --trusted-pubkey given: the signer was not checked independently"),
    }
    println!(
        "  {} Ledger has the recorded chain hash at #{}",
        mark(result.chain_hash_matches),
        cp.sequence
    );
    println!(
        "  {} History 1–{} verifies ({})",
        mark(result.history_chain.verified),
        cp.sequence,
        result.history_chain.detail
    );
    println!("  Entries appended since: {}", result.entries_since);
}
