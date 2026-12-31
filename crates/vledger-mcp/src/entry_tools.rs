//! Single-entry tools shared by direct and network mode.
//!
//! `verify_entry` and `get_entry_status` only issue SQL, so each mode fetches
//! rows its own way and hands them to the functions here as a [`Table`].
//! Keeping the interpretation in one place means both modes report the same
//! verdicts for the same ledger.

use anyhow::Result;
use serde_json::{json, Value};

use vledger_sql::result::QueryResult;

/// The all-zero hash that the first entry's `prev_hash` must equal.
const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Rows from one SQL statement, with every value rendered as text.
pub(crate) struct Table {
    columns: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl Table {
    /// Build a table from a direct-mode query result.
    pub(crate) fn from_query_result(result: &QueryResult) -> Self {
        Self {
            columns: result.columns.clone(),
            rows: result
                .rows
                .iter()
                .map(|row| row.values.iter().map(ToString::to_string).collect())
                .collect(),
        }
    }

    /// Build a table from a network-mode server response.
    ///
    /// # Errors
    /// Returns the server's error message when the response reports `ok: false`.
    pub(crate) fn from_wire(resp: &Value) -> Result<Self> {
        if !resp["ok"].as_bool().unwrap_or(false) {
            anyhow::bail!(
                "{}",
                resp["error"].as_str().unwrap_or("unknown server error")
            );
        }
        let columns = resp["columns"]
            .as_array()
            .map(|cols| {
                cols.iter()
                    .filter_map(|c| c.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let rows = resp["rows"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .filter_map(Value::as_array)
                    .map(|cells| cells.iter().map(wire_cell_text).collect())
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self { columns, rows })
    }

    /// Value of `column` in the first row, or `None` if either is missing.
    fn first(&self, column: &str) -> Option<&str> {
        let index = self.columns.iter().position(|c| c == column)?;
        self.rows.first()?.get(index).map(String::as_str)
    }
}

fn wire_cell_text(cell: &Value) -> String {
    match cell.as_str() {
        Some(text) => text.to_string(),
        None => cell.to_string(),
    }
}

/// SQL that recomputes one entry's content and chain hashes.
pub(crate) fn verify_entry_sql(sequence: u64) -> String {
    format!("SELECT VERIFY_ENTRY({sequence})")
}

/// SQL that fetches the hashes needed to check an entry's chain link.
pub(crate) fn chain_link_sql(sequence: u64) -> String {
    format!("SELECT sequence, prev_hash, chain_hash FROM ledger WHERE sequence = {sequence}")
}

/// SQL that fetches an entry's lifecycle and approval fields.
pub(crate) fn entry_status_sql(sequence: u64) -> String {
    format!(
        "SELECT sequence, id, status, effective_status, reverses_entry_id, reversed_by, \
         approved_by, description, domain, effective_at, posted_at FROM ledger \
         WHERE sequence = {sequence}"
    )
}

/// Read the required `sequence` argument.
///
/// # Errors
/// Fails when `sequence` is missing, not an integer, or zero.
pub(crate) fn sequence_arg(args: &Value) -> Result<u64> {
    let sequence = args["sequence"]
        .as_u64()
        .ok_or_else(|| anyhow::anyhow!("'sequence' is required and must be a positive integer"))?;
    if sequence == 0 {
        anyhow::bail!("'sequence' must be 1 or greater; ledger sequences start at 1");
    }
    Ok(sequence)
}

/// Outcome of comparing an entry's `prev_hash` with its predecessor.
enum ChainLink {
    Linked,
    Broken { expected: String, found: String },
    Unchecked(&'static str),
}

/// Inputs for [`render_verify_entry`], one table per SQL statement.
pub(crate) struct VerifyEntryRows<'a> {
    pub sequence: u64,
    pub verify: &'a Table,
    pub this_link: &'a Table,
    /// `None` for sequence 1, which links to the genesis hash instead.
    pub prev_link: Option<&'a Table>,
}

fn check_link(rows: &VerifyEntryRows<'_>) -> ChainLink {
    let Some(prev_hash) = rows.this_link.first("prev_hash") else {
        return ChainLink::Unchecked("the entry's prev_hash was not returned");
    };
    let expected = match rows.prev_link {
        None => GENESIS_PREV_HASH,
        Some(prev) => match prev.first("chain_hash") {
            Some(chain_hash) => chain_hash,
            None => {
                return ChainLink::Unchecked(
                    "the previous sequence is missing or outside your domain",
                )
            }
        },
    };
    if prev_hash == expected {
        ChainLink::Linked
    } else {
        ChainLink::Broken {
            expected: expected.to_string(),
            found: prev_hash.to_string(),
        }
    }
}

/// Build the `verify_entry` tool response.
pub(crate) fn render_verify_entry(rows: &VerifyEntryRows<'_>) -> Value {
    let sequence = rows.sequence;
    let Some(hash_status) = rows.verify.first("status") else {
        return tool_error(format!("Entry #{sequence} not found."));
    };
    let hashes_ok = hash_status == "VALID";
    let link = check_link(rows);

    let mut text = format!("Entry #{sequence} verification\n\n");
    text.push_str(&format!(
        "Content and chain hashes: {}\n",
        if hashes_ok {
            "VALID — recomputed hashes match"
        } else {
            "CORRUPTED — recomputed hashes do not match"
        }
    ));
    for column in ["content_hash", "chain_hash"] {
        if let Some(value) = rows.verify.first(column) {
            text.push_str(&format!("  {column}: {value}\n"));
        }
    }
    let link_ok = match &link {
        ChainLink::Linked if rows.prev_link.is_none() => {
            text.push_str(
                "Link to previous entry:   LINKED — first entry, prev_hash is the genesis hash\n",
            );
            true
        }
        ChainLink::Linked => {
            text.push_str(&format!(
                "Link to previous entry:   LINKED — prev_hash equals the chain_hash of #{}\n",
                sequence - 1
            ));
            true
        }
        ChainLink::Broken { expected, found } => {
            text.push_str(&format!(
                "Link to previous entry:   BROKEN — prev_hash {found} does not equal {expected}\n"
            ));
            false
        }
        ChainLink::Unchecked(reason) => {
            text.push_str(&format!(
                "Link to previous entry:   NOT CHECKED — {reason}\n"
            ));
            true
        }
    };

    let verdict = match (hashes_ok, link_ok, &link) {
        (true, true, ChainLink::Unchecked(_)) => {
            "Entry hashes are intact. Run verify_chain to check the surrounding chain."
        }
        (true, true, _) => "Entry is intact and correctly linked into the chain.",
        _ => "TAMPERING DETECTED — escalate immediately and run verify_chain over the full ledger.",
    };
    text.push_str(&format!("\n{verdict}\n"));

    json!({ "content": [{ "type": "text", "text": text }], "isError": !(hashes_ok && link_ok) })
}

/// Build the `get_entry_status` tool response.
pub(crate) fn render_entry_status(sequence: u64, table: &Table) -> Value {
    let Some(effective) = table.first("effective_status") else {
        return tool_error(format!("Entry #{sequence} not found."));
    };
    let field = |name: &str| table.first(name).filter(|v| !v.is_empty());

    let mut text = format!("Entry #{sequence} status\n\n");
    text.push_str(&format!("Effective status: {effective}\n"));
    text.push_str(&format!(
        "Recorded status:  {}\n",
        field("status").unwrap_or("unknown")
    ));
    for (label, column) in [
        ("Entry ID", "id"),
        ("Description", "description"),
        ("Domain", "domain"),
        ("Effective at", "effective_at"),
        ("Posted at", "posted_at"),
    ] {
        if let Some(value) = field(column) {
            text.push_str(&format!("{label}: {value}\n"));
        }
    }
    match field("approved_by") {
        Some(approvers) => text.push_str(&format!(
            "Approved by: {approvers} (from the entry's approved_by field)\n"
        )),
        None => text.push_str(
            "Approved by: none recorded. The entry's approved_by field is empty, which means \
             it was posted directly rather than through the approval workflow.\n",
        ),
    }
    if let Some(original) = field("reverses_entry_id") {
        text.push_str(&format!("This entry reverses: {original}\n"));
    }
    if let Some(reversal) = field("reversed_by") {
        text.push_str(&format!("Reversed by entry: {reversal}\n"));
    }
    text.push_str(&format!("\n{}\n", status_meaning(effective)));

    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

fn status_meaning(status: &str) -> &'static str {
    match status {
        "Posted" => "Posted: committed and counted in balances.",
        "Reversed" => "Reversed: a later reversal entry cancels this entry's effect on balances.",
        "Reversal" => "Reversal: this entry cancels an earlier entry.",
        "Pending" => "Pending: awaiting external settlement; not yet final.",
        "Settled" => "Settled: settlement has been confirmed.",
        "Failed" => "Failed: settlement failed; the entry may need a reversal.",
        "PendingApproval" => "PendingApproval: awaiting four-eyes approval.",
        "Rejected" => "Rejected: four-eyes review rejected this entry.",
        _ => "Unrecognised status; check the ledger version.",
    }
}

fn tool_error(text: String) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

/// Build the `verify_chain` tool response from the `VERIFY_CHAIN` result
/// text, stating which operation ran and what its result does and does not
/// establish.
pub(crate) fn render_verify_chain(range: Option<(u64, u64)>, result_text: &str) -> Value {
    let failed = result_text.contains("INTEGRITY FAILURE") || !result_text.contains("OK");
    let status = if failed {
        "EXCEPTION — chain verification did not pass"
    } else {
        "VERIFIED — every entry checked recomputes to its stored hashes and links to its \
         predecessor"
    };
    let operation = match range {
        Some((from, to)) => format!(
            "VERIFY_CHAIN({from}, {to}): recomputed the content hash and chain link of each \
             entry from #{from} to #{to}."
        ),
        None => "VERIFY_CHAIN(): recomputed the content hash and chain link of every entry, \
                 from the first to the newest."
            .to_string(),
    };
    let text = format!(
        "Status: {status}\n\
         Operation: {operation} entries_verified is the number of entries checked.\n\
         chain_tip is the chain hash of the newest entry checked. It is not a Merkle root.\n\n\
         {result_text}\n\n\
         What this establishes: the stored entries have not been altered since they were \
         chained. What it does not establish: that the transactions were legitimate, or \
         that the whole chain was not rewritten by someone with write access to the data \
         directory. For that, compare chain_tip with a value recorded outside this system \
         (for example an earlier audit package or a replica).\n"
    );
    json!({ "content": [{ "type": "text", "text": text }], "isError": failed })
}
