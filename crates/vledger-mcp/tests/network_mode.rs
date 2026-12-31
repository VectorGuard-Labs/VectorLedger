//! Full-stack network mode: a real VectorLedger TLS server owns the data
//! directory, and the MCP server reaches it only over the wire. Every tool —
//! including inclusion proofs, compliance checks, and audit-log reads — is
//! served by the ledger server, not by MCP opening the data directory.

use std::sync::{Arc, Once};
use std::time::Duration;

use base64::Engine as _;
use rcgen::generate_simple_self_signed;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use vledger_audit::AuditLog;
use vledger_ledger::{Account, AccountType, Amount, JournalEntryBuilder, LedgerStore};
use vledger_license::{LicenseStore, LicenseTier};
use vledger_mcp::network::NetworkTarget;
use vledger_mcp::{prepare_for_install, McpConfig, McpServer};
use vledger_server::approvals::ApprovalService;
use vledger_server::auth::{Role, UserStore};
use vledger_server::{Server, ServerConfig};

const PASSWORD: &str = "network-mode-test-password";

struct Stack {
    _ledger_dir: TempDir,
    _mcp_dir: TempDir,
    mcp_url: String,
    shutdown: CancellationToken,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn free_addr() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

/// A ledger with three posted entries, users, and an audit log.
fn ledger_data(dir: &std::path::Path) -> (LedgerStore, UserStore, Arc<AuditLog>) {
    std::fs::create_dir_all(dir.join("wal")).unwrap();
    std::fs::create_dir_all(dir.join("pages")).unwrap();
    std::fs::create_dir_all(dir.join("keys")).unwrap();
    std::fs::write(
        dir.join("keys").join("db_signing_key.hex"),
        hex::encode(vledger_crypto::sign::DbSigningKey::generate().to_bytes()),
    )
    .unwrap();
    let mut ledger = LedgerStore::open(dir).unwrap();
    let cash = ledger
        .create_account(Account::new(
            "CASH",
            "Cash",
            AccountType::Asset,
            "USD",
            "main",
        ))
        .unwrap();
    let rev = ledger
        .create_account(Account::new(
            "REV",
            "Revenue",
            AccountType::Income,
            "USD",
            "main",
        ))
        .unwrap();
    for cents in [100, 200, 300] {
        let amount = Amount::new(cents).unwrap();
        let entry = JournalEntryBuilder::new("sale", "main")
            .debit(cash, amount, "USD")
            .credit(rev, amount, "USD")
            .build();
        ledger.post_entry(entry).unwrap();
    }
    let catalog = dir.join("catalog");
    std::fs::create_dir_all(&catalog).unwrap();
    let users = UserStore::open(&catalog).unwrap();
    users
        .create_user("alice", PASSWORD, Role::Operator, None)
        .unwrap();
    users
        .create_user("audrey", PASSWORD, Role::Auditor, None)
        .unwrap();
    let audit = Arc::new(AuditLog::open(dir.join("audit").join("audit.log")).unwrap());
    (ledger, users, audit)
}

async fn start() -> Stack {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
    let ledger_dir = TempDir::new().unwrap();
    let (ledger, users, audit) = ledger_data(ledger_dir.path());
    let approvals = Arc::new(ApprovalService::open(ledger_dir.path(), audit).unwrap());

    let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = ledger_dir.path().join("cert.pem");
    let key_path = ledger_dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();
    let server_addr = free_addr();
    let config = ServerConfig {
        bind_addr: server_addr.clone(),
        tls_cert_path: Some(cert_path.to_string_lossy().into_owned()),
        tls_key_path: Some(key_path.to_string_lossy().into_owned()),
        tls_hostname: "localhost".into(),
        require_auth: true,
        wal_sync_mode: vledger_wal::WalSyncMode::PerRecord,
        ..ServerConfig::default()
    };
    let shutdown = CancellationToken::new();
    let server = Server::with_user_store(config, ledger, users)
        .with_approvals(approvals)
        .with_data_dir(ledger_dir.path().to_path_buf());
    tokio::spawn(server.run(shutdown.clone()));
    wait_for_tcp(&server_addr).await;

    // The MCP server gets its own directory: only its query counter lives here.
    let mcp_dir = TempDir::new().unwrap();
    let mut license = LicenseStore::free();
    license.tier = LicenseTier::Growth;
    license.licensee = "acme".into();
    license.is_signed = true;
    prepare_for_install(mcp_dir.path(), &license).unwrap();
    let mcp_addr = free_addr();
    let mcp = McpServer::new_network(
        McpConfig {
            bind: mcp_addr.clone(),
            license,
            data_dir: mcp_dir.path().to_path_buf(),
            session_timeout_secs: 1800,
            session_max_age_secs: 7200,
        },
        NetworkTarget {
            addr: server_addr,
            ca_cert: None,
        },
    );
    tokio::spawn(mcp.run(shutdown.clone()));
    wait_for_tcp(&mcp_addr).await;

    Stack {
        _ledger_dir: ledger_dir,
        _mcp_dir: mcp_dir,
        mcp_url: format!("http://{mcp_addr}/message"),
        shutdown,
    }
}

async fn wait_for_tcp(addr: &str) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{addr} never came up");
}

struct Session {
    client: reqwest::Client,
    url: String,
    id: String,
}

async fn login(stack: &Stack, user: &str) -> Session {
    let client = reqwest::Client::new();
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{PASSWORD}"));
    let resp = client
        .post(&stack.mcp_url)
        .header("authorization", format!("Basic {auth}"))
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"clientInfo": {"name": "network-mode-test"}}
        }))
        .send()
        .await
        .unwrap();
    let id = resp
        .headers()
        .get("mcp-session-id")
        .unwrap_or_else(|| panic!("no session for {user}"))
        .to_str()
        .unwrap()
        .to_string();
    Session {
        client,
        url: stack.mcp_url.clone(),
        id,
    }
}

impl Session {
    /// Call a tool and return (text, is_error).
    async fn call(&self, tool: &str, args: Value) -> (String, bool) {
        let resp: Value = self
            .client
            .post(&self.url)
            .header("mcp-session-id", &self.id)
            .json(&json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": tool, "arguments": args}
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let result = &resp["result"];
        assert!(result.is_object(), "{tool}: {resp}");
        (
            result["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            result["isError"].as_bool().unwrap_or(false),
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn evidence_tools_work_in_network_mode() {
    let stack = start().await;
    let audrey = login(&stack, "audrey").await;

    let (text, is_error) = audrey
        .call(
            "get_inclusion_proof",
            json!({ "sequence": 2, "from_seq": 1, "to_seq": 3 }),
        )
        .await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Status: VERIFIED"), "{text}");
    assert!(text.contains("BLAKE3(0x00 || content_hash)"), "{text}");
    assert!(!text.contains("XOR ") && !text.contains('⊕'), "{text}");

    // CASH received three debits totalling 600 minor units. The previous SQL
    // implementation could not filter lines by account and reported 0.
    let (text, is_error) = audrey
        .call("reconcile_account", json!({ "account": "CASH" }))
        .await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Status: VERIFIED"), "{text}");
    assert!(text.contains("| Total debits | USD 6.00 |"), "{text}");
    assert!(text.contains("| Recomputed balance | USD 6.00 |"), "{text}");
    assert!(text.contains("scanned all 3 journal entries"), "{text}");

    let (text, is_error) = audrey
        .call("explain_balance", json!({ "account": "REV", "limit": 2 }))
        .await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Total credits: USD 6.00"), "{text}");
    assert!(text.contains("Most recent 2 lines"), "{text}");
    assert!(text.contains("| 3 |"), "{text}");

    let (text, is_error) = audrey
        .call("reconcile_account", json!({ "account": "NOPE" }))
        .await;
    assert!(is_error);
    assert!(text.contains("not found"), "{text}");

    let (text, is_error) = audrey
        .call(
            "summarize_period",
            json!({ "from": "2000-01-01", "to": "2999-12-31" }),
        )
        .await;
    assert!(!is_error, "{text}");
    assert!(text.contains("| Posted | 3 |"), "{text}");

    let (text, is_error) = audrey.call("find_policy_violations", json!({})).await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Posted without an external_ref: 3"), "{text}");

    let (text, is_error) = audrey
        .call(
            "audit_report",
            json!({ "from": "2000-01-01", "to": "2999-12-31" }),
        )
        .await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Merkle root over sequences 1–3:"), "{text}");

    let (text, is_error) = audrey
        .call("investigate_entry", json!({ "sequence": 2 }))
        .await;
    assert!(!is_error, "{text}");
    assert!(text.starts_with("Status: VERIFIED"), "{text}");
    assert!(text.contains("| Reconciliation of REV |"), "{text}");

    let (text, is_error) = audrey.call("create_checkpoint", json!({})).await;
    assert!(!is_error, "{text}");
    let checkpoint: serde_json::Value =
        serde_json::from_str(&text[text.find('{').unwrap()..]).unwrap();
    let (text, is_error) = audrey
        .call("verify_checkpoint", json!({ "checkpoint": checkpoint }))
        .await;
    assert!(!is_error, "{text}");
    assert!(
        text.contains("Ledger has the recorded chain hash at #3: yes"),
        "{text}"
    );

    let (text, is_error) = audrey.call("verify_checkpoint", json!({})).await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Source: stored on this server"), "{text}");
    let (text, is_error) = audrey
        .call(
            "investigate_entry",
            json!({ "sequence": 1, "stored_checkpoint": "latest" }),
        )
        .await;
    assert!(!is_error, "{text}");
    assert!(
        text.contains("| Consistency with stored checkpoint |"),
        "{text}"
    );

    let (text, is_error) = audrey.call("verify_chain", json!({})).await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Status: VERIFIED"), "{text}");
    assert!(text.contains("It is not a Merkle root"), "{text}");

    let (text, is_error) = audrey.call("query_audit_log", json!({ "limit": 10 })).await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Audit chain: INTACT"), "{text}");

    // The ledger server's own (Free) license decides; MCP's Growth license
    // and data directory play no part.
    let (text, is_error) = audrey
        .call("run_compliance_check", json!({ "standard": "soc2" }))
        .await;
    assert!(is_error);
    assert!(text.contains("not licensed"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn network_mode_applies_the_servers_access_rules() {
    let stack = start().await;
    let alice = login(&stack, "alice").await;
    let (text, is_error) = alice.call("query_audit_log", json!({})).await;
    assert!(is_error);
    assert!(text.contains("admin or auditor"), "{text}");

    let (text, is_error) = alice
        .call(
            "prepare_entry",
            json!({
                "description": "Invoice 9", "debit_account": "CASH", "credit_account": "REV",
                "amount": 500, "currency": "USD", "idempotency_key": "inv-9"
            }),
        )
        .await;
    assert!(!is_error, "{text}");
    assert!(text.contains("Nothing has been posted"), "{text}");
}
