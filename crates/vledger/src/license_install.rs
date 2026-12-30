//! Validated, atomic installation of signed license files.
//!
//! A billing agent can download a license to any local path and invoke
//! `vledger license install <path>`. The source is fully verified before the
//! active `<data_dir>/license.json` is replaced, so a failed download or a
//! tampered signature cannot leave a partial license behind.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use vledger_license::{Feature, LicenseStore, LicenseTier};

/// Verify `source` and atomically install it as `<data_dir>/license.json`.
///
/// Returns the verified license that is now active on disk. The running
/// server's license watcher observes the replacement and applies the new
/// entitlements without requiring a process restart.
///
/// Also writes the signed Agent Query counter: a valid counter for the same
/// licensee keeps its count, and a missing or invalid one starts at zero.
pub fn install(source: &Path, data_dir: &Path) -> Result<LicenseStore> {
    if !data_dir.is_dir() {
        anyhow::bail!(
            "Data directory '{}' does not exist. Initialise VectorLedger first.",
            data_dir.display()
        );
    }

    // Read once, verify those exact bytes, and write those same bytes. This
    // avoids a verify/copy race if the source changes while it is installed.
    let bytes = std::fs::read(source)
        .with_context(|| format!("Cannot read license file '{}'", source.display()))?;
    let verified = LicenseStore::load_from_bytes(&bytes)
        .with_context(|| format!("License file '{}' failed verification", source.display()))?;

    let destination = data_dir.join("license.json");
    let mut tmp = tempfile::Builder::new()
        .prefix(".license-")
        .suffix(".tmp")
        .tempfile_in(data_dir)
        .with_context(|| {
            format!(
                "Cannot create temporary license file in '{}'",
                data_dir.display()
            )
        })?;

    std::io::Write::write_all(&mut tmp, &bytes).context("Failed to write verified license")?;
    tmp.as_file()
        .sync_all()
        .context("Failed to fsync verified license")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o644))
            .context("Failed to set license permissions")?;
    }

    tmp.persist(&destination).map_err(|e| {
        anyhow::anyhow!(
            "Cannot replace '{}' with verified license: {}",
            destination.display(),
            e.error
        )
    })?;

    // Best-effort directory fsync so the rename is durable.
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(data_dir) {
        let _ = dir.sync_all();
    }

    vledger_mcp::prepare_for_install(data_dir, &verified).with_context(|| {
        format!(
            "License installed, but the Agent Query counter in '{}' could not be written. \
             Fix the directory permissions and run `vledger license install` again.",
            data_dir.display()
        )
    })?;

    Ok(verified)
}

/// Print the result of an installation in a form suitable for scripts and
/// operators.
pub fn print_installed(license: &LicenseStore, data_dir: &Path) {
    println!("── VectorLedger License Installed ───────────────");
    println!("  Tier       : {}", license.tier);
    println!("  Licensee   : {}", license.licensee);
    println!("  Expires    : {}", license.expires_at);
    println!("  License    : {}", data_dir.join("license.json").display());
    if license.tier == LicenseTier::Free {
        println!("  Note       : Free tier — paid listeners remain disabled.");
    }
    print_agent_query_status(license, data_dir);
    println!("  Activation : automatic (license watcher)");
    println!("──────────────────────────────────────────────────");
}

/// Print this month's Agent Query usage when the license includes AgenticAI.
///
/// A metered license whose counter is missing or fails verification gets a
/// warning naming the fix: Agent Queries stay blocked until
/// `vledger license install` writes a signed counter, which is what happens
/// when `license.json` is copied into place by hand.
pub fn print_agent_query_status(license: &LicenseStore, data_dir: &Path) {
    if !license.has_feature(&Feature::AgenticAi) {
        return;
    }
    let limit = vledger_mcp::monthly_limit_for_tier(&license.tier);
    let counter = vledger_mcp::AgentQueryCounter::open(data_dir, license, limit);
    match (counter.count(), counter.remaining()) {
        (Some(used), Some(left)) => {
            println!("  Agent Qs   : {used} used this month, {left} remaining");
        }
        (Some(used), None) => println!("  Agent Qs   : {used} used this month (unlimited)"),
        (None, _) => {
            println!("  Agent Qs   : ⚠  BLOCKED — signed Agent Query counter missing or invalid");
            println!(
                "               Run: vledger license install <license.json> --data-dir {}",
                data_dir.display()
            );
        }
    }
}

/// Resolve a source path relative to the caller's current directory.
pub fn resolve_source(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    Ok(std::env::current_dir()
        .context("Cannot determine current directory")?
        .join(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_license_without_replacing_current() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("license.json"), "existing").unwrap();
        let source = dir.path().join("incoming.json");
        std::fs::write(&source, "not valid json").unwrap();

        let result = install(&source, dir.path());
        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("license.json")).unwrap(),
            "existing"
        );
    }

    #[test]
    fn rejects_missing_source() {
        let dir = tempfile::TempDir::new().unwrap();
        let result = install(&dir.path().join("missing.json"), dir.path());
        assert!(result.is_err());
        assert!(!dir.path().join("license.json").exists());
    }
}
