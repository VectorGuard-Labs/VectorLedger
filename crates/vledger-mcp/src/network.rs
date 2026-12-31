//! Network-mode tool executor for the VectorLedger MCP server.
//!
//! When `vledger mcp --server host:port` is used, the MCP server does NOT
//! open the data directory directly (which would conflict with a running
//! `vledger start` process). Instead, every tool call is translated to a
//! SQL statement and sent to the running server over its native TLS JSON
//! protocol (the same protocol used by `vledger sql --server`).
//!
//! This module owns the connection lifecycle: it authenticates once at
//! startup and keeps the TLS stream open for the lifetime of the MCP server.
//! If the server closes the socket (e.g. idle timeout at 5 min), the next
//! call detects the broken pipe, reconnects automatically, and retries
//! transparently — no MCP tool call fails due to an idle timeout.

use anyhow::{Context, Result};
use futures::StreamExt;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::TlsConnector;
use tokio_util::codec::{FramedRead, LinesCodec};
use tracing::debug;

use std::sync::Arc;

use crate::money::format_amount;

use crate::entry_tools::{
    chain_link_sql, entry_status_sql, render_entry_status, render_verify_chain,
    render_verify_entry, sequence_arg, verify_entry_sql, Table, VerifyEntryRows,
};

// Maximum response frame size accepted from the vledger server.
// Matches MAX_LINE_BYTES in vledger-server/src/handler.rs (inbound cap) but
// applied here as the outbound cap on the MCP client side.
// Responses larger than this return an error rather than deadlocking.
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB

// ── Connection handle ─────────────────────────────────────────────────────────

/// A persistent, authenticated connection to a running `vledger start` server.
///
/// Thread-safe: each call acquires the inner mutex for its request/response
/// round-trip, then releases it.  If the server closes the connection due to
/// an idle timeout, `execute_sql` automatically reconnects and retries once.
/// Where a network-mode MCP server reaches `vledger start`.
#[derive(Debug, Clone)]
pub struct NetworkTarget {
    /// `host:port` of the TLS listener.
    pub addr: String,
    /// CA certificate for non-loopback servers.
    pub ca_cert: Option<String>,
}

struct Login<'a> {
    username: &'a str,
    password: &'a str,
    agent: Option<&'a vledger_foureyes::AgentContext>,
}

pub struct NetworkConnection {
    inner: Arc<Mutex<ConnectionInner>>,
    /// Stored so we can reconnect transparently on idle timeout.
    addr: String,
    username: String,
    password: String,
    ca_cert_path: Option<String>,
    /// Sent with every login so the server treats this connection as an AI
    /// agent's: reads and prepared entries only.
    agent: Option<vledger_foureyes::AgentContext>,
}

struct ConnectionInner {
    write_half: tokio::io::WriteHalf<TlsStream<TcpStream>>,
    reader: FramedRead<tokio::io::ReadHalf<TlsStream<TcpStream>>, LinesCodec>,
    token: String,
}

impl NetworkConnection {
    /// Connect to a running vledger server, authenticate, and return a handle.
    pub async fn connect(
        target: &NetworkTarget,
        username: &str,
        password: &str,
        agent: Option<vledger_foureyes::AgentContext>,
    ) -> Result<Self> {
        let login = Login {
            username,
            password,
            agent: agent.as_ref(),
        };
        let inner = Self::open_connection(&target.addr, &login, target.ca_cert.as_deref()).await?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            addr: target.addr.clone(),
            username: username.to_string(),
            password: password.to_string(),
            ca_cert_path: target.ca_cert.clone(),
            agent,
        })
    }

    /// Open a fresh TLS connection and authenticate.  Used both at startup
    /// and on automatic reconnect after an idle timeout.
    async fn open_connection(
        addr: &str,
        login: &Login<'_>,
        ca_cert_path: Option<&str>,
    ) -> Result<ConnectionInner> {
        use tokio_rustls::rustls::pki_types::ServerName;

        let host_part = addr.split(':').next().unwrap_or("127.0.0.1");
        let port: u16 = addr
            .split(':')
            .nth(1)
            .and_then(|p| p.parse().ok())
            .unwrap_or(5433);

        let is_loopback = host_part == "127.0.0.1"
            || host_part == "::1"
            || host_part.eq_ignore_ascii_case("localhost");

        let tls_config: ClientConfig = if let Some(ca_path) = ca_cert_path {
            let ca_pem = std::fs::read(ca_path)
                .with_context(|| format!("Cannot read CA certificate: {ca_path}"))?;
            let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
            for cert in rustls_pemfile::certs(&mut ca_pem.as_slice()) {
                root_store
                    .add(cert.context("Invalid CA certificate DER")?)
                    .context("Failed to add CA cert to root store")?;
            }
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth()
        } else if is_loopback {
            tracing::warn!(
                "TLS certificate verification DISABLED for loopback MCP→server connection to {addr}."
            );
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth()
        } else {
            anyhow::bail!(
                "TLS certificate verification is required for non-loopback connections.\n\
                 Provide the server's CA certificate with --ca-cert <path>."
            );
        };

        let connector = TlsConnector::from(Arc::new(tls_config));
        let tcp = TcpStream::connect((host_part, port))
            .await
            .with_context(|| format!("Cannot connect to vledger server at {addr}"))?;

        let server_name = ServerName::try_from(host_part.to_string())
            .map_err(|_| anyhow::anyhow!("Invalid server hostname: {host_part}"))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .context("TLS handshake with vledger server failed")?;

        let (read_half, mut write_half) = tokio::io::split(tls);
        // Use a bounded LinesCodec so a response larger than MAX_RESPONSE_BYTES
        // returns an error instead of deadlocking the TCP connection.
        let codec = LinesCodec::new_with_max_length(MAX_RESPONSE_BYTES);
        let mut reader = FramedRead::new(read_half, codec);

        // Authenticate
        let mut auth = serde_json::json!({
            "username": login.username, "password": login.password
        });
        if let Some(agent) = login.agent {
            auth["agent"] = serde_json::to_value(agent)?;
        }
        let auth_req = serde_json::json!({ "auth": auth });
        write_half
            .write_all(format!("{}\n", auth_req).as_bytes())
            .await
            .context("Failed to send auth frame")?;
        write_half.flush().await?;

        let auth_line: String = reader
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("Server closed connection during auth"))?
            .context("Failed to read auth response")?;
        let auth_resp: Value =
            serde_json::from_str(&auth_line).context("Invalid auth response from server")?;

        if !auth_resp["ok"].as_bool().unwrap_or(false) {
            anyhow::bail!(
                "Login to the vledger server failed: {}",
                auth_resp["error"].as_str().unwrap_or("unknown error")
            );
        }

        let token = auth_resp["token"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("Server did not return a session token"))?
            .to_string();

        tracing::info!(addr, "MCP server authenticated against vledger server");

        Ok(ConnectionInner {
            write_half,
            reader,
            token,
        })
    }

    /// Execute a SQL statement against the remote server.
    ///
    /// On a broken-pipe / idle-timeout error, automatically reconnects once
    /// and retries before surfacing the error to the caller.
    pub async fn execute_sql(&self, sql: &str) -> Result<Value> {
        self.send(&|token| serde_json::json!({ "sql": sql, "token": token }))
            .await
    }

    /// Send an evidence command (see the server's `EvidenceCommand`).
    pub async fn execute_evidence(&self, command: &Value) -> Result<Value> {
        self.send(&|token| serde_json::json!({ "evidence": command, "token": token }))
            .await
    }

    /// Send an approval workflow command (see the server's `ApprovalCommand`).
    pub async fn execute_approval(&self, command: &Value) -> Result<Value> {
        self.send(&|token| serde_json::json!({ "approval": command, "token": token }))
            .await
    }

    async fn send(&self, frame: &(dyn Fn(&str) -> Value + Sync)) -> Result<Value> {
        // First attempt
        match self.send_once(frame).await {
            Ok(v) => Ok(v),
            Err(e) => {
                // Detect connection errors (broken pipe, server closed, EOF)
                let err_str = e.to_string().to_lowercase();
                let is_conn_err = err_str.contains("send frame")
                    || err_str.contains("server closed")
                    || err_str.contains("broken pipe")
                    || err_str.contains("connection reset")
                    || err_str.contains("eof");

                if !is_conn_err {
                    return Err(e);
                }

                // Connection dropped (likely idle timeout) — reconnect and retry once
                tracing::warn!("MCP→server connection lost (idle timeout?). Reconnecting…");
                let login = Login {
                    username: &self.username,
                    password: &self.password,
                    agent: self.agent.as_ref(),
                };
                match Self::open_connection(&self.addr, &login, self.ca_cert_path.as_deref()).await
                {
                    Ok(new_inner) => {
                        *self.inner.lock().await = new_inner;
                        tracing::info!("MCP→server reconnected successfully");
                        self.send_once(frame).await
                    }
                    Err(reconnect_err) => {
                        anyhow::bail!(
                            "Lost connection to vledger server and could not reconnect: {reconnect_err}"
                        )
                    }
                }
            }
        }
    }

    /// Single attempt to send a frame and read the response.
    async fn send_once(&self, frame: &(dyn Fn(&str) -> Value + Sync)) -> Result<Value> {
        let mut guard = self.inner.lock().await;
        let ConnectionInner {
            write_half,
            reader,
            token,
        } = &mut *guard;

        let req = frame(token);
        write_half
            .write_all(format!("{}\n", req).as_bytes())
            .await
            .context("Failed to send frame to server")?;
        write_half.flush().await?;

        let resp_line: String = reader
            .next()
            .await
            .ok_or_else(|| anyhow::anyhow!("Server closed connection during SQL execution"))?
            .context("Failed to read SQL response (response may exceed 16 MiB frame limit)")?;

        debug!("Server response received");

        serde_json::from_str::<Value>(&resp_line).context("Invalid response from server")
    }
}

// ── AcceptAnyCert (loopback only) ─────────────────────────────────────────────

#[derive(Debug)]
struct AcceptAnyCert;

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::ServerCertVerified,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dh_params: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        _dh_params: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> std::result::Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── Network-mode tool dispatcher ──────────────────────────────────────────────

/// Convert a server JSON response into a human-readable MCP content string.
fn response_to_text(resp: &Value) -> String {
    if !resp["ok"].as_bool().unwrap_or(false) {
        return format!(
            "Error: {}",
            resp["error"].as_str().unwrap_or("unknown error")
        );
    }

    let cols: Vec<&str> = resp["columns"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();

    if cols.is_empty() {
        return resp["message"].as_str().unwrap_or("").to_string();
    }

    let mut out = String::new();
    out.push_str(&cols.join(" | "));
    out.push('\n');
    out.push_str(
        &cols
            .iter()
            .map(|c| "-".repeat(c.len()))
            .collect::<Vec<_>>()
            .join("-+-"),
    );
    out.push('\n');

    if let Some(rows) = resp["rows"].as_array() {
        for row in rows {
            if let Some(vals) = row.as_array() {
                let cells: Vec<String> = vals
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| v.to_string())
                    })
                    .collect();
                out.push_str(&cells.join(" | "));
                out.push('\n');
            }
        }
    }

    out.push_str(&format!("\n{}\n", resp["message"].as_str().unwrap_or("")));

    if let Some(proof) = resp.get("proof").filter(|p| !p.is_null()) {
        let root = proof["root_hex"].as_str().unwrap_or("");
        let leaves = proof["leaf_count"].as_u64().unwrap_or(0);
        let verified = proof["verified"].as_bool().unwrap_or(false);
        if !root.is_empty() {
            out.push_str(&format!(
                "\nMerkle proof: {} leaves — root {} ({})\n",
                leaves,
                root,
                if verified { "verified" } else { "unverified" }
            ));
        }
    }

    out
}

fn ok_text(text: impl Into<String>) -> Value {
    serde_json::json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": false
    })
}

fn err_text(text: impl Into<String>) -> Value {
    serde_json::json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": true
    })
}

fn escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// Escape a value for use in a SQL `LIKE` pattern (use with `ESCAPE '\'`).
fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
        .replace('\'', "''")
}

/// Dispatch a tool call in network mode (proxy to running vledger server).
pub async fn dispatch_tool_network(
    name: &str,
    args: &Value,
    conn: &NetworkConnection,
) -> Result<Value> {
    match name {
        "query_ledger" => {
            let sql = args["sql"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("'sql' is required"))?;
            match conn.execute_sql(sql).await {
                Ok(resp) => Ok(ok_text(response_to_text(&resp))),
                Err(e) => Ok(err_text(format!("Query failed: {e}"))),
            }
        }

        "get_balance" => {
            let account = args["account"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("'account' required"))?;
            let sql = format!("SELECT BALANCE('{}')", escape(account));
            match conn.execute_sql(&sql).await {
                Ok(resp) => Ok(ok_text(response_to_text(&resp))),
                Err(e) => Ok(err_text(format!("Balance query failed: {e}"))),
            }
        }

        "list_accounts" => {
            let mut conditions = Vec::new();
            if let Some(d) = args["domain"].as_str() {
                conditions.push(format!("domain = '{}'", escape(d)));
            }
            if let Some(c) = args["currency"].as_str() {
                conditions.push(format!("currency = '{}'", escape(c)));
            }
            let limit = args["limit"].as_u64().unwrap_or(500);
            let sql = if conditions.is_empty() {
                format!("SELECT id, code, name, account_type, currency, domain, balance FROM accounts LIMIT {limit}")
            } else {
                format!("SELECT id, code, name, account_type, currency, domain, balance FROM accounts WHERE {} LIMIT {limit}", conditions.join(" AND "))
            };
            match conn.execute_sql(&sql).await {
                Ok(resp) => Ok(ok_text(response_to_text(&resp))),
                Err(e) => Ok(err_text(format!("List accounts failed: {e}"))),
            }
        }

        "query_ledger_lines" => {
            let limit = args["limit"].as_u64().unwrap_or(100);
            let mut conditions = Vec::new();
            if let Some(d) = args["domain"].as_str() {
                conditions.push(format!("domain = '{}'", escape(d)));
            }
            if let Some(dc) = args["dr_cr"].as_str() {
                if dc != "Debit" && dc != "Credit" {
                    return Ok(err_text("'dr_cr' must be 'Debit' or 'Credit'"));
                }
                conditions.push(format!("dr_cr = '{dc}'"));
            }
            let sql = if conditions.is_empty() {
                format!("SELECT date, sequence, entry_id, description, dr_cr, amount, currency, domain FROM ledger_lines LIMIT {limit}")
            } else {
                format!("SELECT date, sequence, entry_id, description, dr_cr, amount, currency, domain FROM ledger_lines WHERE {} LIMIT {limit}", conditions.join(" AND "))
            };
            match conn.execute_sql(&sql).await {
                Ok(resp) => Ok(ok_text(response_to_text(&resp))),
                Err(e) => Ok(err_text(format!("Ledger lines query failed: {e}"))),
            }
        }

        "verify_chain" => {
            let range = match (args["from_seq"].as_u64(), args["to_seq"].as_u64()) {
                (Some(from), Some(to)) => Some((from, to)),
                _ => None,
            };
            let sql = match range {
                Some((from, to)) => format!("SELECT VERIFY_CHAIN({from}, {to})"),
                None => "SELECT VERIFY_CHAIN()".to_string(),
            };
            match conn.execute_sql(&sql).await {
                Ok(resp) => Ok(render_verify_chain(range, &response_to_text(&resp))),
                Err(e) => Ok(err_text(format!("Chain verification failed: {e}"))),
            }
        }

        "merkle_root" => {
            let from_seq = args["from_seq"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("'from_seq' required"))?;
            let to_seq = args["to_seq"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("'to_seq' required"))?;
            let sql = format!("SELECT MERKLE_ROOT({from_seq}, {to_seq})");
            match conn.execute_sql(&sql).await {
                Ok(resp) => Ok(ok_text(response_to_text(&resp))),
                Err(e) => Ok(err_text(format!("Merkle root failed: {e}"))),
            }
        }

        // High-order tools: translate to SQL chains and proxy each
        "resolve_account" => {
            let query = args["query"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("'query' is required"))?;
            let esc = escape(query);

            // Search by code, name, and UUID
            let by_code = conn
                .execute_sql(&format!(
                    "SELECT id, code, name, account_type, currency, domain, balance \
                          FROM accounts WHERE code = '{esc}'"
                ))
                .await
                .unwrap_or_default_json();

            let by_name = conn
                .execute_sql(&format!(
                    "SELECT id, code, name, account_type, currency, domain, balance \
                          FROM accounts WHERE name = '{esc}'"
                ))
                .await
                .unwrap_or_default_json();

            let by_uuid = conn
                .execute_sql(&format!(
                    "SELECT id, code, name, account_type, currency, domain, balance \
                          FROM accounts WHERE id = '{esc}'"
                ))
                .await
                .unwrap_or_default_json();

            // Search metadata for name mentions
            let by_meta = conn
                .execute_sql(&format!(
                    "SELECT sequence, description, metadata FROM ledger \
                          WHERE metadata LIKE '%{}%' ESCAPE '\\' LIMIT 5",
                    escape_like(query)
                ))
                .await
                .unwrap_or_default_json();

            // Collect unique matches across all three lookups
            let mut matches: Vec<Vec<String>> = Vec::new();
            for resp in [&by_code, &by_name, &by_uuid] {
                if let Some(rows) = resp["rows"].as_array() {
                    for row in rows {
                        if let Some(vals) = row.as_array() {
                            let v: Vec<String> = vals
                                .iter()
                                .map(|v| {
                                    v.as_str()
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| v.to_string())
                                })
                                .collect();
                            if !matches.iter().any(|m| m.first() == v.first()) {
                                matches.push(v);
                            }
                        }
                    }
                }
            }

            let mut out = format!("## Account Resolution — \"{query}\"\n\n");

            if matches.is_empty() {
                // Check metadata mentions
                let meta_rows = by_meta["rows"].as_array().map(|a| a.len()).unwrap_or(0);

                out.push_str("### ✗ NOT FOUND\n\n");
                out.push_str(&format!("No account found matching `{query}`.\n\n"));

                if meta_rows > 0 {
                    out.push_str(
                        "This name appears in transaction metadata, but metadata names \
                                  do NOT identify accounts — they are free-text fields. \
                                  A person's name in metadata cannot be used to determine \
                                  their account ID.\n\n",
                    );
                }

                out.push_str("**⛔ STOP — do not post this entry.**\n\n");
                out.push_str(
                    "Ask the user to provide the exact account code or UUID, \
                              or look up prior transactions for this person and identify \
                              their account_id from the ledger_lines table.\n\n",
                );
                out.push_str(
                    "Never assign a random or unverified account to a named individual.\n",
                );

                return Ok(err_text(out));
            }

            if matches.len() == 1 {
                let r = &matches[0];
                out.push_str("### ✓ FOUND — single match\n\n");
                out.push_str("| Field | Value |\n|---|---|\n");
                let fields = [
                    "Account ID",
                    "Code",
                    "Name",
                    "Type",
                    "Currency",
                    "Domain",
                    "Balance",
                ];
                for (i, field) in fields.iter().enumerate() {
                    let val = r.get(i).map(|s| s.as_str()).unwrap_or("?");
                    out.push_str(&format!("| {field} | `{val}` |\n"));
                }
                out.push_str("\n✓ Confirmed. Use the Account ID above in `prepare_entry`.\n\n");
                out.push_str(
                    "**Confirm with the user** that this is the correct account \
                              before posting.\n",
                );
                return Ok(ok_text(out));
            }

            // Multiple matches
            out.push_str(&format!(
                "### ⚠ {} MATCHES — disambiguation required\n\n",
                matches.len()
            ));
            out.push_str("| Account ID | Code | Name | Type | Balance |\n|---|---|---|---|---|\n");
            for r in &matches {
                out.push_str(&format!(
                    "| `{}` | {} | {} | {} | {} |\n",
                    r.first().map(|s| s.as_str()).unwrap_or("?"),
                    r.get(1).map(|s| s.as_str()).unwrap_or("?"),
                    r.get(2).map(|s| s.as_str()).unwrap_or("?"),
                    r.get(3).map(|s| s.as_str()).unwrap_or("?"),
                    r.get(6).map(|s| s.as_str()).unwrap_or("?"),
                ));
            }
            out.push_str("\n**⛔ STOP.** Ask the user which account ID to use.\n");
            Ok(err_text(out))
        }

        "propose_correction" => {
            let sequence = args["sequence"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("'sequence' is required"))?;
            let correct_amount = args["correct_amount_minor_units"]
                .as_i64()
                .ok_or_else(|| anyhow::anyhow!("'correct_amount_minor_units' is required"))?;

            // Look up entry header
            let entry_resp = conn
                .execute_sql(&format!(
                    "SELECT sequence, id, status, description, domain, effective_at, \
                          external_ref, content_hash, chain_hash, metadata \
                          FROM ledger WHERE sequence = {sequence}"
                ))
                .await
                .unwrap_or_default_json();

            let entry_rows = entry_resp["rows"].as_array();
            let entry = match entry_rows
                .and_then(|r| r.first())
                .and_then(|r| r.as_array())
            {
                Some(r) => r
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| v.to_string())
                    })
                    .collect::<Vec<_>>(),
                None => return Ok(err_text(format!("Entry #{sequence} not found"))),
            };

            let status = entry.get(2).cloned().unwrap_or_default();
            let description = entry.get(3).cloned().unwrap_or_default();
            let content_hash = entry.get(7).cloned().unwrap_or_default();
            let chain_hash = entry.get(8).cloned().unwrap_or_default();

            if status != "Posted" {
                return Ok(err_text(format!(
                    "Entry #{sequence} has status '{status}' — only 'Posted' entries can be corrected."
                )));
            }

            // Look up lines
            let lines_resp = conn
                .execute_sql(&format!(
                    "SELECT account_id, dr_cr, amount, currency FROM ledger_lines \
                          WHERE sequence = {sequence} ORDER BY dr_cr"
                ))
                .await
                .unwrap_or_default_json();

            let line_rows = lines_resp["rows"].as_array();
            let lines: Vec<Vec<String>> = line_rows
                .map(|rows| {
                    rows.iter()
                        .filter_map(|r| r.as_array())
                        .map(|r| {
                            r.iter()
                                .map(|v| {
                                    v.as_str()
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| v.to_string())
                                })
                                .collect()
                        })
                        .collect()
                })
                .unwrap_or_default();

            if lines.len() < 2 {
                return Ok(err_text(format!(
                    "Entry #{sequence} does not have 2 journal lines"
                )));
            }

            let debit_line = lines
                .iter()
                .find(|r| r.get(1).map(|s| s == "Debit").unwrap_or(false));
            let credit_line = lines
                .iter()
                .find(|r| r.get(1).map(|s| s == "Credit").unwrap_or(false));

            let (debit_id, credit_id, original_amount, currency) = match (debit_line, credit_line) {
                (Some(d), Some(c)) => (
                    d[0].clone(),
                    c[0].clone(),
                    d.get(2).and_then(|s| s.parse::<i64>().ok()).unwrap_or(0),
                    d.get(3).cloned().unwrap_or_else(|| "USD".to_string()),
                ),
                _ => {
                    return Ok(err_text(
                        "Could not determine debit/credit accounts".to_string(),
                    ))
                }
            };

            let fmt = |m: i64| format_amount(m, &currency);
            let adj = correct_amount - original_amount;
            let adj_str = if adj >= 0 {
                format!("+{}", fmt(adj))
            } else {
                format!("-{}", fmt(adj.abs()))
            };
            let ch_short = if content_hash.len() >= 16 {
                &content_hash[..16]
            } else {
                &content_hash
            };
            let hh_short = if chain_hash.len() >= 16 {
                &chain_hash[..16]
            } else {
                &chain_hash
            };

            let mut out = String::new();
            out.push_str("## Correction Proposal\n\n");
            out.push_str("────────────────────────────────────────────\n\n");
            out.push_str(&format!("**Original entry:** #{sequence}  \n"));
            out.push_str(&format!("**Description:** {}  \n", description));
            out.push_str(&format!(
                "**Original amount:** {}  \n",
                fmt(original_amount)
            ));
            out.push_str(&format!("**Correct amount:** {}  \n", fmt(correct_amount)));
            out.push_str(&format!("**Net adjustment:** {}  \n\n", adj_str));
            out.push_str("────────────────────────────────────────────\n\n");
            out.push_str("### Proposed actions\n\n");
            out.push_str(&format!(
                "**1. Reverse entry #{sequence}** *(flip debit and credit)*  \n"
            ));
            out.push_str(&format!(
                "   Debit:  `{credit_id}` — {}  \n",
                fmt(original_amount)
            ));
            out.push_str(&format!(
                "   Credit: `{debit_id}` — {}  \n\n",
                fmt(original_amount)
            ));
            out.push_str("**2. Post correction** *(restore correct amount)*  \n");
            out.push_str(&format!(
                "   Debit:  `{debit_id}` — {}  \n",
                fmt(correct_amount)
            ));
            out.push_str(&format!(
                "   Credit: `{credit_id}` — {}  \n\n",
                fmt(correct_amount)
            ));
            out.push_str("────────────────────────────────────────────\n\n");
            out.push_str("### What will be preserved\n\n");
            out.push_str("| Field | Value |\n|---|---|\n");
            out.push_str(&format!(
                "| Historical entry | ✓ PRESERVED — entry #{sequence} is never modified |\n"
            ));
            out.push_str(&format!(
                "| Original content_hash | ✓ PRESERVED — `{ch_short}...` |\n"
            ));
            out.push_str(&format!(
                "| Original chain_hash | ✓ PRESERVED — `{hh_short}...` |\n"
            ));
            out.push_str("| New entries | Will be APPENDED as new sequences |\n");
            out.push_str("| Double-entry balance | ✓ Both new entries will balance |\n");
            out.push_str("| Hash chain | ✓ Extended with reversal and correction |\n\n");
            out.push_str("────────────────────────────────────────────\n\n");
            out.push_str("### ⚠ Awaiting confirmation\n\n");
            out.push_str("**Ask the user:** *\"Shall I proceed with this correction?\"*\n\n");
            out.push_str("If confirmed, call `request_correction` with:\n");
            out.push_str(&format!(
                "```json\n{{\n  \"sequence\": {sequence},\n  \"correct_amount_minor_units\": \
                 {correct_amount},\n  \"reason\": \"<why the original is wrong>\"\n}}\n```\n\n"
            ));
            out.push_str(
                "This queues the correction for human approval; nothing is posted until an \
                 approver who is not the requester runs `vledger approval approve <id>`.\n",
            );
            Ok(ok_text(out))
        }

        "verify_entry" => {
            let sequence = sequence_arg(args)?;
            match fetch_verify_tables_network(sequence, conn).await {
                Ok((verify, this_link, prev_link)) => Ok(render_verify_entry(&VerifyEntryRows {
                    sequence,
                    verify: &verify,
                    this_link: &this_link,
                    prev_link: prev_link.as_ref(),
                })),
                Err(e) => Ok(err_text(format!("Entry verification failed: {e}"))),
            }
        }

        "get_entry_status" => {
            let sequence = sequence_arg(args)?;
            match fetch_table_network(&entry_status_sql(sequence), conn).await {
                Ok(table) => Ok(render_entry_status(sequence, &table)),
                Err(e) => Ok(err_text(format!("Entry status query failed: {e}"))),
            }
        }

        "get_inclusion_proof"
        | "reconcile_account"
        | "explain_balance"
        | "summarize_period"
        | "audit_report"
        | "find_policy_violations"
        | "investigate_entry"
        | "create_checkpoint"
        | "verify_checkpoint"
        | "run_compliance_check"
        | "query_audit_log" => crate::evidence_tools::network(name, args, conn).await,

        other => anyhow::bail!("Unknown tool: {other}"),
    }
}

async fn fetch_table_network(sql: &str, conn: &NetworkConnection) -> Result<Table> {
    Table::from_wire(&conn.execute_sql(sql).await?)
}

/// Network-mode counterpart of the direct-mode fetch in `tools.rs`.
async fn fetch_verify_tables_network(
    sequence: u64,
    conn: &NetworkConnection,
) -> Result<(Table, Table, Option<Table>)> {
    let verify = fetch_table_network(&verify_entry_sql(sequence), conn).await?;
    let this_link = fetch_table_network(&chain_link_sql(sequence), conn).await?;
    let prev_link = match sequence {
        1 => None,
        _ => Some(fetch_table_network(&chain_link_sql(sequence - 1), conn).await?),
    };
    Ok((verify, this_link, prev_link))
}

// ── Helper trait for default JSON ─────────────────────────────────────────────

trait UnwrapOrDefaultJson {
    fn unwrap_or_default_json(self) -> Value;
}

impl UnwrapOrDefaultJson for Result<Value> {
    fn unwrap_or_default_json(self) -> Value {
        self.unwrap_or_else(
            |_| serde_json::json!({"ok": false, "rows": [], "columns": [], "message": ""}),
        )
    }
}
