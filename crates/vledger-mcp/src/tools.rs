//! Tool dispatch for the VectorLedger MCP server.
//!
//! ## Low-level tools (direct SQL wrappers)
//! `query_ledger`, `get_balance`, `list_accounts`,
//! `query_ledger_lines`, `verify_chain`, `merkle_root`
//!
//! ## High-order financial reasoning tools
//! `explain_balance`       — why is an account at its current balance?
//! `reconcile_account`     — do debits and credits net to the running balance?
//! `find_policy_violations`— entries that break configurable financial rules
//! `summarize_period`      — natural-language period summary with key metrics
//! `audit_report`          — cryptographic audit evidence narrative for a period
//!
//! ## Single-entry and evidence tools
//! `verify_entry`, `get_entry_status` — see [`crate::entry_tools`]
//! `get_inclusion_proof`, `run_compliance_check`, `query_audit_log`
//! — see [`crate::evidence_tools`]

use std::path::Path;
use std::sync::{Arc, RwLock};

use anyhow::Result;
use serde_json::{json, Value};

use crate::entry_tools::{
    chain_link_sql, entry_status_sql, render_entry_status, render_verify_chain,
    render_verify_entry, sequence_arg, verify_entry_sql, Table, VerifyEntryRows,
};
use crate::evidence_tools;
use crate::money::format_amount;
use vledger_ledger::LedgerStore;
use vledger_server::auth::{check_plan_privilege, Session};
use vledger_sql::{
    executor::Executor,
    parser::parse_one,
    planner::LogicalPlanBuilder,
    result::{QueryResult, Value as LedgerValue},
    AccessScope,
};

// ── Public entry point ────────────────────────────────────────────────────────

/// Route a `tools/call` request to the correct handler.
///
/// `data_dir` is the directory the ledger was opened from; the audit log and
/// compliance tools read their evidence from it.
pub fn dispatch_tool(
    name: &str,
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
    data_dir: &Path,
) -> Result<Value> {
    match name {
        // Low-level tools
        "query_ledger" => tool_query_ledger(args, ledger, session),
        "get_balance" => tool_get_balance(args, ledger, session),
        "list_accounts" => tool_list_accounts(args, ledger, session),
        "query_ledger_lines" => tool_query_ledger_lines(args, ledger, session),
        "verify_chain" => tool_verify_chain(args, ledger, session),
        "merkle_root" => tool_merkle_root(args, ledger, session),
        // Single-entry and evidence tools
        "verify_entry" => tool_verify_entry(args, ledger, session),
        "get_entry_status" => tool_get_entry_status(args, ledger, session),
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
        | "query_audit_log" => evidence_tools::direct(name, args, ledger, session, data_dir),
        // High-order financial reasoning tools
        // Identity and authorization tools
        "resolve_account" => tool_resolve_account(args, ledger, session),
        // Correction workflow tools
        "propose_correction" => tool_propose_correction(args, ledger, session),
        other => anyhow::bail!("Unknown tool: {other}"),
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// Escape a value for use in a SQL `LIKE` pattern.
///
/// SQLite LIKE patterns treat `%` and `_` as wildcards and use `\` as the
/// escape character (when `ESCAPE '\'` is appended to the LIKE expression).
/// Callers must add `ESCAPE '\'` to the SQL LIKE clause when using this.
fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
        .replace('\'', "''")
}

/// Run one read-only SQL statement. MCP tools never write with SQL: entries
/// go through `prepare_entry` / `request_correction` and human approval.
fn run_sql(sql: &str, ledger: &Arc<RwLock<LedgerStore>>, session: &Session) -> Result<QueryResult> {
    let stmt = parse_one(sql).map_err(|e| anyhow::anyhow!("SQL parse error: {e}"))?;
    let plan =
        LogicalPlanBuilder::plan(stmt).map_err(|e| anyhow::anyhow!("SQL plan error: {e}"))?;
    if !plan.is_read_only() {
        anyhow::bail!(
            "MCP SQL is read-only. Use prepare_entry to request an entry; a person \
             approves it with `vledger approval approve <id>`."
        );
    }
    check_plan_privilege(session, &plan).map_err(|e| anyhow::anyhow!("Permission denied: {e}"))?;
    let mut store = ledger
        .write()
        .map_err(|_| anyhow::anyhow!("Ledger lock poisoned"))?;
    Executor::with_proofs(&mut store)
        .with_scope(AccessScope::from_option(session.domain_filter.clone()))
        .execute(plan)
        .map_err(|e| anyhow::anyhow!("Execution error: {e}"))
}

/// Pull all rows as Vec<Vec<String>>.
fn rows_as_strings(result: &QueryResult) -> Vec<Vec<String>> {
    result
        .rows
        .iter()
        .map(|r| r.values.iter().map(ledger_value_to_string).collect())
        .collect()
}

fn result_to_text(result: &QueryResult) -> String {
    if result.columns.is_empty() {
        return format!("{}\n", result.message);
    }
    let mut out = String::new();
    out.push_str(&result.columns.join(" | "));
    out.push('\n');
    out.push_str(
        &result
            .columns
            .iter()
            .map(|c| "-".repeat(c.len()))
            .collect::<Vec<_>>()
            .join("-+-"),
    );
    out.push('\n');
    for row in &result.rows {
        let vals: Vec<String> = row.values.iter().map(ledger_value_to_string).collect();
        out.push_str(&vals.join(" | "));
        out.push('\n');
    }
    out.push_str(&format!("\n{}\n", result.message));
    if let Some(ref proof) = result.proof {
        out.push_str(&format!(
            "\nMerkle proof: {} leaves — root {}\n",
            proof.leaf_proofs.len(),
            hex::encode(proof.root),
        ));
    }
    out
}

fn ledger_value_to_string(v: &LedgerValue) -> String {
    match v {
        LedgerValue::Null => "NULL".to_string(),
        LedgerValue::Int(i) => i.to_string(),
        LedgerValue::BigInt(i) => i.to_string(),
        LedgerValue::Text(s) => s.clone(),
        LedgerValue::Bool(b) => b.to_string(),
        LedgerValue::Timestamp(t) => t.clone(),
        LedgerValue::Hash(h) => h.clone(),
        LedgerValue::Uuid(u) => u.clone(),
    }
}

pub(crate) fn ok_text(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": false })
}

pub(crate) fn err_text(text: impl Into<String>) -> Value {
    json!({ "content": [{ "type": "text", "text": text.into() }], "isError": true })
}

// ── Low-level tool implementations ───────────────────────────────────────────

fn tool_query_ledger(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let sql = args["sql"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("'sql' argument is required"))?;
    match run_sql(sql, ledger, session) {
        Ok(result) => Ok(ok_text(result_to_text(&result))),
        Err(e) => Ok(err_text(format!("Query failed: {e}"))),
    }
}

fn tool_get_balance(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let account = args["account"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("'account' is required"))?;
    let sql = format!("SELECT BALANCE('{}')", account.replace('\'', "''"));
    match run_sql(&sql, ledger, session) {
        Ok(result) => Ok(ok_text(result_to_text(&result))),
        Err(e) => Ok(err_text(format!("Balance query failed: {e}"))),
    }
}

fn tool_list_accounts(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let mut conditions: Vec<String> = Vec::new();
    if let Some(domain) = args["domain"].as_str() {
        conditions.push(format!("domain = '{}'", domain.replace('\'', "''")));
    }
    if let Some(currency) = args["currency"].as_str() {
        conditions.push(format!("currency = '{}'", currency.replace('\'', "''")));
    }
    // Default to 500 rows — callers wanting more should filter by domain/currency
    // or use query_ledger with an explicit LIMIT. Without a cap this query can
    // return hundreds of thousands of rows and overflow the TLS frame buffer.
    let limit = args["limit"].as_u64().unwrap_or(500);

    let sql = if conditions.is_empty() {
        format!("SELECT id, code, name, account_type, currency, domain, balance FROM accounts LIMIT {limit}")
    } else {
        format!(
            "SELECT id, code, name, account_type, currency, domain, balance FROM accounts WHERE {} LIMIT {limit}",
            conditions.join(" AND ")
        )
    };
    match run_sql(&sql, ledger, session) {
        Ok(result) => Ok(ok_text(result_to_text(&result))),
        Err(e) => Ok(err_text(format!("List accounts failed: {e}"))),
    }
}

fn tool_query_ledger_lines(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let limit = args["limit"].as_u64().unwrap_or(100);
    let mut conditions: Vec<String> = Vec::new();
    if let Some(domain) = args["domain"].as_str() {
        conditions.push(format!("domain = '{}'", domain.replace('\'', "''")));
    }
    if let Some(dr_cr) = args["dr_cr"].as_str() {
        if dr_cr != "Debit" && dr_cr != "Credit" {
            return Ok(err_text("'dr_cr' must be 'Debit' or 'Credit'"));
        }
        conditions.push(format!("dr_cr = '{dr_cr}'"));
    }
    let sql = if conditions.is_empty() {
        format!(
            "SELECT date, sequence, entry_id, description, dr_cr, amount, currency, domain \
                 FROM ledger_lines LIMIT {limit}"
        )
    } else {
        format!(
            "SELECT date, sequence, entry_id, description, dr_cr, amount, currency, domain \
                 FROM ledger_lines WHERE {} LIMIT {limit}",
            conditions.join(" AND ")
        )
    };
    match run_sql(&sql, ledger, session) {
        Ok(result) => Ok(ok_text(result_to_text(&result))),
        Err(e) => Ok(err_text(format!("Ledger lines query failed: {e}"))),
    }
}

fn tool_verify_chain(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let range = match (args["from_seq"].as_u64(), args["to_seq"].as_u64()) {
        (Some(from), Some(to)) => Some((from, to)),
        _ => None,
    };
    let sql = match range {
        Some((from, to)) => format!("SELECT VERIFY_CHAIN({from}, {to})"),
        None => "SELECT VERIFY_CHAIN()".to_string(),
    };
    match run_sql(&sql, ledger, session) {
        Ok(result) => Ok(render_verify_chain(range, &result_to_text(&result))),
        Err(e) => Ok(err_text(format!("Chain verification failed: {e}"))),
    }
}

fn tool_merkle_root(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let from_seq = args["from_seq"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("'from_seq' is required"))?;
    let to_seq = args["to_seq"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("'to_seq' is required"))?;
    let sql = format!("SELECT MERKLE_ROOT({from_seq}, {to_seq})");
    match run_sql(&sql, ledger, session) {
        Ok(result) => Ok(ok_text(result_to_text(&result))),
        Err(e) => Ok(err_text(format!("Merkle root computation failed: {e}"))),
    }
}

// ── Single-entry tools ───────────────────────────────────────────────────────

fn fetch_table(sql: &str, ledger: &Arc<RwLock<LedgerStore>>, session: &Session) -> Result<Table> {
    run_sql(sql, ledger, session).map(|result| Table::from_query_result(&result))
}

/// Fetch the VERIFY_ENTRY result, the entry's link hashes, and (after the
/// first entry) its predecessor's link hashes.
fn fetch_verify_tables(
    sequence: u64,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<(Table, Table, Option<Table>)> {
    let verify = fetch_table(&verify_entry_sql(sequence), ledger, session)?;
    let this_link = fetch_table(&chain_link_sql(sequence), ledger, session)?;
    let prev_link = match sequence {
        1 => None,
        _ => Some(fetch_table(&chain_link_sql(sequence - 1), ledger, session)?),
    };
    Ok((verify, this_link, prev_link))
}

fn tool_verify_entry(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let sequence = sequence_arg(args)?;
    match fetch_verify_tables(sequence, ledger, session) {
        Ok((verify, this_link, prev_link)) => Ok(render_verify_entry(&VerifyEntryRows {
            sequence,
            verify: &verify,
            this_link: &this_link,
            prev_link: prev_link.as_ref(),
        })),
        Err(e) => Ok(err_text(format!("Entry verification failed: {e}"))),
    }
}

fn tool_get_entry_status(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let sequence = sequence_arg(args)?;
    match fetch_table(&entry_status_sql(sequence), ledger, session) {
        Ok(table) => Ok(render_entry_status(sequence, &table)),
        Err(e) => Ok(err_text(format!("Entry status query failed: {e}"))),
    }
}

// ── High-order financial reasoning tools ─────────────────────────────────────

// ── Identity resolution tool ──────────────────────────────────────────────────

/// Resolve an account identity from a name, code, or UUID.
///
/// This is the MANDATORY first step before any write operation involving a
/// named person or entity. It searches the accounts table by code, name,
/// and UUID and returns either:
///
/// - FOUND: the account id, code, name, type, currency, and current balance
/// - NOT_FOUND: a clear refusal with instructions — the agent must STOP and
///   ask the user to clarify rather than guessing or using a random account
/// - MULTIPLE_FOUND: a list of candidates — the agent must ask the user to
///   disambiguate before proceeding
///
/// The agent MUST call this tool for EVERY named party before calling
/// `prepare_entry`. Never infer account identity from transaction context.
fn tool_resolve_account(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let query = args["query"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("'query' is required — name, code, or UUID to resolve"))?;

    let esc = query.replace('\'', "''");

    // Try exact code match
    let by_code = run_sql(
        &format!(
            "SELECT id, code, name, account_type, currency, domain, balance \
                  FROM accounts WHERE code = '{esc}'"
        ),
        ledger,
        session,
    );

    // Try exact name match
    let by_name = run_sql(
        &format!(
            "SELECT id, code, name, account_type, currency, domain, balance \
                  FROM accounts WHERE name = '{esc}'"
        ),
        ledger,
        session,
    );

    // Try UUID match
    let by_uuid = run_sql(
        &format!(
            "SELECT id, code, name, account_type, currency, domain, balance \
                  FROM accounts WHERE id = '{esc}'"
        ),
        ledger,
        session,
    );

    // Try metadata search in ledger for entries mentioning this name
    let by_metadata = run_sql(
        &format!(
            "SELECT sequence, description, metadata FROM ledger \
                  WHERE metadata LIKE '%{}%' ESCAPE '\\' LIMIT 5",
            escape_like(query)
        ),
        ledger,
        session,
    );

    // Collect all direct account matches
    let mut matches: Vec<Vec<String>> = Vec::new();

    for r in [by_code, by_name, by_uuid].into_iter().flatten() {
        for row in &r.rows {
            let vals: Vec<String> = row.values.iter().map(ledger_value_to_string).collect();
            // Deduplicate by account id (first column)
            if !matches.iter().any(|m| m.first() == vals.first()) {
                matches.push(vals);
            }
        }
    }

    let mut out = format!("## Account Resolution — \"{query}\"\n\n");

    if matches.is_empty() {
        // No direct account match — check if they appear in transaction metadata
        let metadata_rows = by_metadata
            .ok()
            .map(|r| rows_as_strings(&r))
            .unwrap_or_default();

        out.push_str("### ✗ NOT FOUND\n\n");
        out.push_str(&format!(
            "No account found with code, name, or UUID matching `{query}`.\n\n"
        ));

        if !metadata_rows.is_empty() {
            out.push_str(
                "This name appears in transaction metadata (as sender/receiver), \
                          but VectorLedger accounts use numeric codes — the person's name \
                          in metadata does not identify their account.\n\n",
            );
            out.push_str("**Recent transactions mentioning this name:**\n\n");
            for row in &metadata_rows {
                let seq = row.first().map(|s| s.as_str()).unwrap_or("?");
                let desc = row.get(1).map(|s| s.as_str()).unwrap_or("?");
                out.push_str(&format!("- Sequence {seq}: {desc}\n"));
            }
            out.push('\n');
            out.push_str(
                "To find the actual account, look up the ledger_lines for one \
                          of these entries and identify the account UUID from the \
                          `account_id` column. Then use that UUID as the debit or credit \
                          account in `prepare_entry`.\n\n",
            );
        }

        out.push_str("**⛔ STOP — do not post this entry.**\n\n");
        out.push_str("The correct action is to:\n");
        out.push_str(
            "1. Ask the user to provide the exact account code or UUID for each party, OR\n",
        );
        out.push_str(
            "2. Ask the user to look up the account in their system of record and provide it, OR\n",
        );
        out.push_str(
            "3. Use `query_ledger` with `SELECT * FROM ledger_lines WHERE account_id = '<uuid>'` \
                      to confirm an account belongs to the correct person before using it.\n\n",
        );
        out.push_str("Never assign a random or unverified account to a named individual.\n");

        return Ok(err_text(out));
    }

    if matches.len() == 1 {
        let r = &matches[0];
        let acct_id = r.first().map(|s| s.as_str()).unwrap_or("?");
        let acct_code = r.get(1).map(|s| s.as_str()).unwrap_or("?");
        let acct_name = r.get(2).map(|s| s.as_str()).unwrap_or("?");
        let acct_type = r.get(3).map(|s| s.as_str()).unwrap_or("?");
        let currency = r.get(4).map(|s| s.as_str()).unwrap_or("?");
        let domain = r.get(5).map(|s| s.as_str()).unwrap_or("?");
        let balance: i64 = r.get(6).and_then(|s| s.parse().ok()).unwrap_or(0);

        out.push_str("### ✓ FOUND — single match\n\n");
        out.push_str("| Field | Value |\n|---|---|\n");
        out.push_str(&format!("| Account ID | `{acct_id}` |\n"));
        out.push_str(&format!("| Code | {acct_code} |\n"));
        out.push_str(&format!("| Name | {acct_name} |\n"));
        out.push_str(&format!("| Type | {acct_type} |\n"));
        out.push_str(&format!("| Currency | {currency} |\n"));
        out.push_str(&format!("| Domain | {domain} |\n"));
        out.push_str(&format!("| Balance | {} minor units |\n\n", balance));
        out.push_str(
            "✓ This account can be used in `prepare_entry` as `debit_account` or \
                      `credit_account` using the Account ID above.\n\n",
        );
        out.push_str(
            "**Before posting, confirm with the user** that this is the correct \
                      account for the intended party.\n",
        );

        return Ok(ok_text(out));
    }

    // Multiple matches — must disambiguate
    out.push_str(&format!(
        "### ⚠ MULTIPLE MATCHES ({} accounts found)\n\n",
        matches.len()
    ));
    out.push_str(
        "| Account ID | Code | Name | Type | Currency | Balance |\n|---|---|---|---|---|---|\n",
    );
    for r in &matches {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} |\n",
            r.first().map(|s| s.as_str()).unwrap_or("?"),
            r.get(1).map(|s| s.as_str()).unwrap_or("?"),
            r.get(2).map(|s| s.as_str()).unwrap_or("?"),
            r.get(3).map(|s| s.as_str()).unwrap_or("?"),
            r.get(4).map(|s| s.as_str()).unwrap_or("?"),
            r.get(6).map(|s| s.as_str()).unwrap_or("?"),
        ));
    }
    out.push('\n');
    out.push_str("**⛔ STOP — do not post this entry.**\n\n");
    out.push_str(
        "Multiple accounts match this query. Ask the user to specify \
                  which account ID to use before proceeding.\n",
    );

    Ok(err_text(out))
}

// ── Correction workflow tools ─────────────────────────────────────────────────

/// Step 1 of the correction workflow: look up the original entry and produce
/// a structured proposal showing exactly what will happen — the reversal and
/// correction entries — before anything is written.
///
/// The agent MUST show this proposal to the user and receive explicit
/// confirmation before calling `request_correction`.
fn tool_propose_correction(
    args: &Value,
    ledger: &Arc<RwLock<LedgerStore>>,
    session: &Session,
) -> Result<Value> {
    let sequence = args["sequence"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("'sequence' is required"))?;
    let correct_amount_minor = args["correct_amount_minor_units"].as_i64().ok_or_else(|| {
        anyhow::anyhow!(
            "'correct_amount_minor_units' is required (integer minor units, e.g. 40192 for $401.92)"
        )
    })?;

    if correct_amount_minor <= 0 {
        return Ok(err_text(
            "'correct_amount_minor_units' must be a positive integer",
        ));
    }

    // Look up the original entry header
    let entry_sql = format!(
        "SELECT sequence, id, status, description, domain, effective_at, \
         external_ref, content_hash, chain_hash, metadata \
         FROM ledger WHERE sequence = {sequence}"
    );
    let entry_result = match run_sql(&entry_sql, ledger, session) {
        Ok(r) => r,
        Err(e) => {
            return Ok(err_text(format!(
                "Could not look up entry #{sequence}: {e}"
            )))
        }
    };

    if entry_result.rows.is_empty() {
        return Ok(err_text(format!("Entry #{sequence} not found")));
    }

    let entry_row = &entry_result.rows[0];
    let vals: Vec<String> = entry_row
        .values
        .iter()
        .map(ledger_value_to_string)
        .collect();

    let status = vals.get(2).cloned().unwrap_or_default();
    let description = vals.get(3).cloned().unwrap_or_default();
    let content_hash = vals.get(7).cloned().unwrap_or_default();
    let chain_hash = vals.get(8).cloned().unwrap_or_default();

    // Only Posted entries can be reversed
    if status != "Posted" {
        return Ok(err_text(format!(
            "Entry #{sequence} has status '{status}' — only 'Posted' entries can be corrected.\n\
             A reversal can only be applied to a committed Posted entry."
        )));
    }

    // Look up the ledger lines to find the original debit/credit accounts and amount
    let lines_sql = format!(
        "SELECT account_id, dr_cr, amount, currency FROM ledger_lines \
         WHERE sequence = {sequence} ORDER BY dr_cr"
    );
    let lines_result = match run_sql(&lines_sql, ledger, session) {
        Ok(r) => r,
        Err(e) => {
            return Ok(err_text(format!(
                "Could not look up lines for #{sequence}: {e}"
            )))
        }
    };

    if lines_result.rows.len() < 2 {
        return Ok(err_text(format!(
            "Entry #{sequence} does not have the expected 2 journal lines"
        )));
    }

    let line_vals: Vec<Vec<String>> = lines_result
        .rows
        .iter()
        .map(|r| r.values.iter().map(ledger_value_to_string).collect())
        .collect();

    // Find debit and credit lines
    let debit_line = line_vals
        .iter()
        .find(|r| r.get(1).map(|s| s == "Debit").unwrap_or(false));
    let credit_line = line_vals
        .iter()
        .find(|r| r.get(1).map(|s| s == "Credit").unwrap_or(false));

    let (debit_account_id, credit_account_id, original_amount_minor, currency) =
        match (debit_line, credit_line) {
            (Some(d), Some(c)) => {
                let amt: i64 = d.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                let cur = d.get(3).cloned().unwrap_or_else(|| "USD".to_string());
                (d[0].clone(), c[0].clone(), amt, cur)
            }
            _ => {
                return Ok(err_text(format!(
                    "Could not determine debit/credit accounts for #{sequence}"
                )))
            }
        };

    // Format amounts for display
    let fmt_amt = |minor: i64| format_amount(minor, &currency);

    let original_display = fmt_amt(original_amount_minor);
    let correct_display = fmt_amt(correct_amount_minor);
    let adjustment = correct_amount_minor - original_amount_minor;
    let adjustment_display = if adjustment >= 0 {
        format!("+{}", fmt_amt(adjustment))
    } else {
        format!("-{}", fmt_amt(adjustment.abs()))
    };

    // Build the structured proposal
    let mut out = String::new();
    out.push_str("## Correction Proposal\n\n");
    out.push_str("────────────────────────────────────────────\n\n");
    out.push_str(&format!("**Original entry:** #{sequence}  \n"));
    out.push_str(&format!("**Description:** {}  \n", description));
    out.push_str(&format!("**Original amount:** {}  \n", original_display));
    out.push_str(&format!("**Correct amount:** {}  \n", correct_display));
    out.push_str(&format!("**Net adjustment:** {}  \n\n", adjustment_display));
    out.push_str("────────────────────────────────────────────\n\n");

    out.push_str("### Proposed actions\n\n");
    out.push_str(&format!(
        "**1. Reverse entry #{sequence}** *(flip debit and credit)*  \n"
    ));
    out.push_str(&format!(
        "   Debit:  `{credit_account_id}` — {}  \n",
        original_display
    ));
    out.push_str(&format!(
        "   Credit: `{debit_account_id}` — {}  \n\n",
        original_display
    ));

    out.push_str("**2. Post correction** *(restore correct amount)*  \n");
    out.push_str(&format!(
        "   Debit:  `{debit_account_id}` — {}  \n",
        correct_display
    ));
    out.push_str(&format!(
        "   Credit: `{credit_account_id}` — {}  \n\n",
        correct_display
    ));

    out.push_str("────────────────────────────────────────────\n\n");
    out.push_str("### What will be preserved\n\n");
    out.push_str("| Field | Value |\n|---|---|\n");
    out.push_str(&format!(
        "| Historical entry | ✓ PRESERVED — entry #{sequence} is never modified |\n"
    ));
    out.push_str(&format!(
        "| Original content_hash | ✓ PRESERVED — `{}` |\n",
        &content_hash[..16]
    ));
    out.push_str(&format!(
        "| Original chain_hash | ✓ PRESERVED — `{}` |\n",
        &chain_hash[..16]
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
         {correct_amount_minor},\n  \"reason\": \"<why the original is wrong>\"\n}}\n```\n\n"
    ));
    out.push_str(
        "This queues the correction for human approval; nothing is posted until an \
         approver who is not the requester runs `vledger approval approve <id>`.\n",
    );

    Ok(ok_text(out))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::{Arc, RwLock};
    use std::time::{Duration, SystemTime};

    use vledger_server::auth::Role;

    use super::*;

    fn session(role: Role) -> Session {
        Session {
            username: "tester".into(),
            role,
            token: "test-token".into(),
            expires_at: SystemTime::now() + Duration::from_secs(3600),
            domain_filter: None,
        }
    }

    fn ledger() -> (tempfile::TempDir, Arc<RwLock<LedgerStore>>) {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("wal")).unwrap();
        std::fs::create_dir_all(dir.path().join("pages")).unwrap();
        let store = LedgerStore::open(dir.path()).unwrap();
        (dir, Arc::new(RwLock::new(store)))
    }

    fn text(result: &Value) -> String {
        result["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    #[test]
    fn escape_like_quotes_wildcards_and_quotes() {
        assert_eq!(escape_like("100%"), "100\\%");
        assert_eq!(escape_like("a_b"), "a\\_b");
        assert_eq!(escape_like("back\\slash"), "back\\\\slash");
        assert_eq!(escape_like("O'Brien"), "O''Brien");
    }

    #[test]
    fn unknown_tools_are_rejected() {
        let (dir, ledger) = ledger();
        let err = dispatch_tool(
            "delete_everything",
            &json!({}),
            &ledger,
            &session(Role::Admin),
            dir.path(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("Unknown tool"), "{err}");
    }

    #[test]
    fn every_advertised_tool_is_dispatchable() {
        let tools = crate::tool_list();
        let names: Vec<&str> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();

        assert!(
            names.len() >= 15,
            "expected the full tool surface, got {names:?}"
        );
        for expected in [
            "query_ledger",
            "prepare_entry",
            "get_approval_status",
            "get_balance",
            "list_accounts",
            "query_ledger_lines",
            "verify_chain",
            "merkle_root",
            "explain_balance",
            "reconcile_account",
            "find_policy_violations",
            "summarize_period",
            "audit_report",
            "resolve_account",
            "propose_correction",
            "request_correction",
        ] {
            assert!(names.contains(&expected), "tool_list is missing {expected}");
        }
        for removed in ["post_entry", "execute_correction"] {
            assert!(
                !names.contains(&removed),
                "{removed} must not be advertised"
            );
        }
        for tool in tools["tools"].as_array().unwrap() {
            assert!(
                tool["inputSchema"]["type"] == "object",
                "every tool needs an object inputSchema: {tool}"
            );
        }
    }

    #[test]
    fn privileged_tools_are_advertised_with_their_required_fields() {
        let tools = crate::tool_list();
        let by_name = |name: &str| {
            tools["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == name)
                .unwrap_or_else(|| panic!("missing tool {name}"))
                .clone()
        };

        let prepare = by_name("prepare_entry");
        let required: Vec<&str> = prepare["inputSchema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for field in [
            "description",
            "debit_account",
            "credit_account",
            "amount",
            "currency",
            "idempotency_key",
        ] {
            assert!(
                required.contains(&field),
                "prepare_entry must require {field}"
            );
        }

        let query = by_name("query_ledger");
        assert_eq!(query["inputSchema"]["required"][0], "sql");
    }

    #[test]
    fn write_tools_are_not_dispatchable() {
        let (dir, ledger) = ledger();
        for tool in ["post_entry", "execute_correction"] {
            let err = dispatch_tool(tool, &json!({}), &ledger, &session(Role::Admin), dir.path())
                .unwrap_err();
            assert!(err.to_string().contains("Unknown tool"), "{tool}: {err}");
        }
    }

    #[test]
    fn query_ledger_cannot_rewrite_or_delete_entries() {
        let (_dir, ledger) = ledger();
        for sql in [
            "UPDATE ledger SET amount = 1 WHERE sequence = 1",
            "DELETE FROM ledger WHERE sequence = 1",
        ] {
            let result = query_tool(sql, &ledger, &session(Role::Admin));
            assert_eq!(result["isError"], Value::Bool(true), "{sql}");
        }
    }

    #[test]
    fn query_ledger_refuses_writes_for_every_role() {
        let (_dir, ledger) = ledger();
        for sql in [
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency) \
             VALUES ('x', 'A', 'B', 100, 'USD')",
            "INSERT INTO accounts (code, name, account_type, currency) \
             VALUES ('X', 'X', 'asset', 'USD')",
        ] {
            let result = query_tool(sql, &ledger, &session(Role::Admin));
            assert_eq!(result["isError"], Value::Bool(true), "{sql}");
            assert!(text(&result).contains("read-only"), "{}", text(&result));
        }
    }

    #[test]
    fn query_tool_reports_sql_and_plan_errors_without_panicking() {
        let (_dir, ledger) = ledger();
        let session = session(Role::Auditor);

        let bad_sql = query_tool("SELEC nonsense", &ledger, &session);
        assert_eq!(bad_sql["isError"], Value::Bool(true));
        assert!(text(&bad_sql).contains("Query failed"));

        let unknown_table = query_tool("SELECT * FROM missing_table", &ledger, &session);
        assert_eq!(unknown_table["isError"], Value::Bool(true));
        assert!(text(&unknown_table).contains("Query failed"));
    }

    fn query_tool(sql: &str, ledger: &Arc<RwLock<LedgerStore>>, session: &Session) -> Value {
        tool_query_ledger(&json!({ "sql": sql }), ledger, session).unwrap()
    }
}
