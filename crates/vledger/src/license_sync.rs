//! Pull-based license delivery from the VectorGuard Labs license server.
//!
//! This is the customer-side half of the billing integration. The billing
//! server exposes `GET /license/current?token=<api-token>` and returns the
//! latest signed license for the subscription. We validate the complete
//! signature and expiry before atomically installing it.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use vledger_license::LicenseStore;

use crate::license_install;

const MAX_LICENSE_BYTES: u64 = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Result of a license synchronization attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    /// The downloaded license was already installed.
    Unchanged,
    /// A different signed license was installed.
    Installed,
}

/// Download and install the current license.
///
/// HTTPS is required unless the license server is on loopback. The API token
/// is sent only to the configured server and is never logged.
pub async fn sync(
    server: &str,
    token: &str,
    data_dir: &Path,
) -> Result<(SyncOutcome, LicenseStore)> {
    if token.trim().is_empty() {
        anyhow::bail!("License API token is empty.");
    }
    validate_server_url(server)?;

    let url = format!("{}/license/current", server.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to build license HTTP client")?;

    let response = client
        .get(&url)
        .query(&[("token", token)])
        .send()
        .await
        .map_err(|error| anyhow::Error::new(error.without_url()))
        .with_context(|| format!("Cannot reach license server at {server}"))?;

    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        anyhow::bail!(
            "License server returned HTTP {}: {}",
            status.as_u16(),
            truncate_error_body(&body)
        );
    }

    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("Failed to read license response")?
    {
        if bytes.len() as u64 + chunk.len() as u64 > MAX_LICENSE_BYTES {
            anyhow::bail!("License response is too large (maximum {MAX_LICENSE_BYTES} bytes)");
        }
        bytes.extend_from_slice(&chunk);
    }

    let mut incoming = tempfile::Builder::new()
        .prefix(".license-download-")
        .suffix(".tmp")
        .tempfile_in(data_dir)
        .with_context(|| {
            format!(
                "Cannot create temporary license file in '{}'",
                data_dir.display()
            )
        })?;
    std::io::Write::write_all(&mut incoming, &bytes)
        .context("Failed to write downloaded license")?;
    incoming
        .as_file()
        .sync_all()
        .context("Failed to sync downloaded license")?;

    // Validate the downloaded bytes before reporting them as current.
    let downloaded = LicenseStore::load_from_bytes(&bytes)
        .context("Downloaded license failed signature or expiry verification")?;

    let destination = data_dir.join("license.json");
    let already_current = std::fs::read(&destination)
        .map(|current| current == bytes)
        .unwrap_or(false);

    if already_current {
        return Ok((SyncOutcome::Unchanged, downloaded));
    }

    let license = license_install::install(incoming.path(), data_dir)?;
    Ok((SyncOutcome::Installed, license))
}

/// Resolve the license server from a flag or environment.
pub fn resolve_server(value: Option<String>) -> Result<String> {
    value
        .or_else(|| std::env::var("VLEDGER_LICENSE_URL").ok())
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "License server URL is required. Pass --server or set VLEDGER_LICENSE_URL."
            )
        })
}

/// Resolve the API token from a flag, file, or environment.
pub fn resolve_token(value: Option<String>, token_file: Option<PathBuf>) -> Result<String> {
    let token = if let Some(token) = value {
        token
    } else if let Some(path) = token_file {
        std::fs::read_to_string(&path)
            .with_context(|| format!("Cannot read license token file '{}'", path.display()))?
    } else {
        std::env::var("VLEDGER_LICENSE_TOKEN").unwrap_or_default()
    };

    let token = token.trim().to_string();
    if token.is_empty() {
        anyhow::bail!(
            "License API token is required. Pass --token, --token-file, or set \
             VLEDGER_LICENSE_TOKEN."
        );
    }
    Ok(token)
}

fn validate_server_url(server: &str) -> Result<()> {
    let url = reqwest::Url::parse(server).context("Invalid license server URL")?;
    if url.host_str().is_none() {
        anyhow::bail!("License server URL must include a host.");
    }
    if !url.username().is_empty() || url.password().is_some() {
        anyhow::bail!("License server URL must not contain credentials.");
    }
    if url.query().is_some() || url.fragment().is_some() {
        anyhow::bail!("License server URL must not contain a query string or fragment.");
    }
    if url.scheme() == "https" {
        return Ok(());
    }

    let loopback_host = matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    );
    let loopback_http = url.scheme() == "http" && loopback_host;
    if loopback_http {
        return Ok(());
    }

    anyhow::bail!("License server URL must use HTTPS (HTTP is allowed only on loopback).")
}

fn truncate_error_body(body: &str) -> String {
    let trimmed = body.trim();
    let mut chars = trimmed.chars();
    let truncated: String = chars.by_ref().take(256).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_https_remote_url() {
        assert!(validate_server_url("http://licenses.example.com").is_err());
    }

    #[test]
    fn allows_https_and_loopback_http() {
        assert!(validate_server_url("https://licenses.example.com").is_ok());
        assert!(validate_server_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_server_url("http://localhost:8080").is_ok());
        assert!(validate_server_url("http://[::1]:8080").is_ok());
    }

    #[test]
    fn rejects_urls_with_embedded_secrets() {
        assert!(validate_server_url("https://user:pass@licenses.example.com").is_err());
        assert!(validate_server_url("https://licenses.example.com?token=leak").is_err());
        assert!(validate_server_url("https://licenses.example.com/#fragment").is_err());
    }

    #[test]
    fn truncates_long_error_bodies() {
        let body = "x".repeat(500);
        assert_eq!(truncate_error_body(&body).len(), 259);
    }
}
