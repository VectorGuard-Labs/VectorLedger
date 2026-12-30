//! End-to-end tests for the approval workflow over the real TLS listener:
//! an agent connection prepares entries, people approve them, and the
//! guards that keep an agent from posting on its own hold on the wire.

use std::sync::{Arc, Once};
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use vledger_audit::AuditLog;
use vledger_ledger::{Account, AccountType, LedgerStore};
use vledger_server::approvals::ApprovalService;
use vledger_server::auth::{Role, UserStore};
use vledger_server::{Server, ServerConfig};
use vledger_wal::WalSyncMode;

const PASSWORD: &str = "approval-e2e-password";

struct TestServer {
    _dir: TempDir,
    addr: String,
    cert: CertificateDer<'static>,
    shutdown: CancellationToken,
    handle: tokio::task::JoinHandle<Result<(), vledger_server::ServerError>>,
}

impl TestServer {
    async fn start() -> Self {
        install_crypto_provider();
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(data_dir.join("wal")).unwrap();
        std::fs::create_dir_all(data_dir.join("pages")).unwrap();
        let mut ledger = LedgerStore::open(&data_dir).unwrap();
        for (code, kind, four_eyes) in [
            ("OPS", AccountType::Asset, false),
            ("VAULT", AccountType::Asset, true),
            ("REV", AccountType::Income, false),
        ] {
            let mut acct = Account::new(code, code, kind, "USD", "main");
            acct.require_four_eyes = four_eyes;
            ledger.create_account(acct).unwrap();
        }

        let catalog = dir.path().join("catalog");
        std::fs::create_dir_all(&catalog).unwrap();
        let users = UserStore::open(&catalog).unwrap();
        for name in ["alice", "bob", "carol"] {
            users
                .create_user(name, PASSWORD, Role::Operator, None)
                .unwrap();
        }
        users
            .create_user("rita", PASSWORD, Role::ReadOnly, None)
            .unwrap();
        users
            .create_user("audrey", PASSWORD, Role::Auditor, None)
            .unwrap();
        users
            .create_user("tina", PASSWORD, Role::Auditor, Some("other".into()))
            .unwrap();

        let audit = Arc::new(AuditLog::open(data_dir.join("audit").join("audit.log")).unwrap());
        let approvals = Arc::new(ApprovalService::open(&data_dir, audit).unwrap());

        let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();
        let cert = CertificateDer::from(certified.cert.der().to_vec());

        let addr = free_addr();
        let config = ServerConfig {
            bind_addr: addr.clone(),
            tls_cert_path: Some(cert_path.to_string_lossy().into_owned()),
            tls_key_path: Some(key_path.to_string_lossy().into_owned()),
            tls_hostname: "localhost".into(),
            require_auth: true,
            wal_sync_mode: WalSyncMode::PerRecord,
            ..ServerConfig::default()
        };

        let shutdown = CancellationToken::new();
        let handle = tokio::spawn({
            let token = shutdown.clone();
            async move {
                Server::with_user_store(config, ledger, users)
                    .with_approvals(approvals)
                    .with_data_dir(data_dir)
                    .run(token)
                    .await
            }
        });
        for _ in 0..100 {
            if connect_tls(&addr, &cert).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Self {
            _dir: dir,
            addr,
            cert,
            shutdown,
            handle,
        }
    }

    async fn client(&self, username: &str, agent: bool) -> Client {
        let stream = connect_tls(&self.addr, &self.cert)
            .await
            .expect("TLS handshake");
        let mut client = Client::new(stream);
        let mut auth = json!({ "username": username, "password": PASSWORD });
        if agent {
            auth["agent"] = json!({ "session_id": "sess-e2e", "client_name": "e2e-agent" });
        }
        let resp = client.request(json!({ "auth": auth })).await;
        assert_eq!(resp["ok"], true, "auth failed: {resp}");
        client.token = resp["token"].as_str().unwrap().to_string();
        client
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.handle.abort();
    }
}

struct Client {
    reader: BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
    writer: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    token: String,
}

impl Client {
    fn new(stream: tokio_rustls::client::TlsStream<TcpStream>) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(read),
            writer: write,
            token: String::new(),
        }
    }

    async fn request(&mut self, frame: Value) -> Value {
        let mut line = serde_json::to_vec(&frame).unwrap();
        line.push(b'\n');
        self.writer.write_all(&line).await.unwrap();
        self.writer.flush().await.unwrap();
        let mut resp = String::new();
        self.reader.read_line(&mut resp).await.unwrap();
        serde_json::from_str(&resp).expect("server must send valid JSON")
    }

    async fn sql(&mut self, sql: &str) -> Value {
        self.request(json!({ "sql": sql, "token": self.token }))
            .await
    }

    async fn approval(&mut self, cmd: Value) -> Value {
        self.request(json!({ "approval": cmd, "token": self.token }))
            .await
    }
}

fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

fn free_addr() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

async fn connect_tls(
    addr: &str,
    cert: &CertificateDer<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).map_err(|e| e.to_string())?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())
}

fn entry(debit: &str, amount: i64) -> Value {
    json!({
        "description": "Invoice 42",
        "debit_account": debit,
        "credit_account": "REV",
        "amount": amount,
        "currency": "USD",
        "external_ref": null,
        "idempotency_key": null,
        "domain": "main"
    })
}

const INSERT_OPS: &str = "INSERT INTO ledger (description, debit_account, credit_account, \
                          amount, currency, domain) VALUES ('x', 'OPS', 'REV', 100, 'USD', 'main')";

async fn entry_count(client: &mut Client) -> usize {
    let resp = client.sql("SELECT * FROM ledger").await;
    resp["rows"].as_array().map_or(0, Vec::len)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_prepares_and_a_person_approves() {
    let server = TestServer::start().await;
    let mut agent = server.client("alice", true).await;
    let mut alice = server.client("alice", false).await;
    let mut bob = server.client("bob", false).await;

    let resp = agent
        .approval(json!({ "op": "prepare_entry", "entry": entry("OPS", 5_000),
                          "idempotency_key": "inv-42" }))
        .await;
    assert_eq!(resp["ok"], true, "{resp}");
    let id = resp["approval"]["id"].as_str().unwrap().to_string();
    assert_eq!(resp["approval"]["requested_by"], "alice");
    assert_eq!(resp["approval"]["agent"]["session_id"], "sess-e2e");
    assert_eq!(entry_count(&mut bob).await, 0, "preparing must not post");

    let again = agent
        .approval(json!({ "op": "prepare_entry", "entry": entry("OPS", 5_000),
                          "idempotency_key": "inv-42" }))
        .await;
    assert_eq!(
        again["approval"]["id"],
        id.as_str(),
        "same key, same request"
    );

    let refused = agent.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(refused["ok"], false);
    assert!(
        refused["error"].as_str().unwrap().contains("AI agent"),
        "{refused}"
    );

    let refused = alice.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(
        refused["ok"], false,
        "the requester cannot approve: {refused}"
    );

    let listed = bob.approval(json!({ "op": "list" })).await;
    assert_eq!(listed["approval"].as_array().unwrap().len(), 1);

    let done = bob.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(done["ok"], true, "{done}");
    assert_eq!(done["approval"]["status"], "approved");
    assert_eq!(entry_count(&mut bob).await, 1);
    let rows = bob.sql("SELECT approved_by FROM ledger").await;
    assert_eq!(rows["rows"][0][0], "bob");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_connection_cannot_write_with_sql() {
    let server = TestServer::start().await;
    let mut agent = server.client("alice", true).await;
    for sql in [
        INSERT_OPS,
        "INSERT INTO accounts (code, name, account_type, currency) \
         VALUES ('X', 'X', 'asset', 'USD')",
    ] {
        let resp = agent.sql(sql).await;
        assert_eq!(resp["ok"], false, "{sql}");
        assert!(
            resp["error"].as_str().unwrap().contains("read-only"),
            "{resp}"
        );
    }
    let read = agent.sql("SELECT * FROM accounts").await;
    assert_eq!(read["ok"], true, "{read}");

    let mut alice = server.client("alice", false).await;
    let resp = alice.sql(INSERT_OPS).await;
    assert_eq!(resp["ok"], true, "people keep direct SQL posting: {resp}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_four_eyes_sql_insert_is_queued_for_another_person() {
    let server = TestServer::start().await;
    let mut alice = server.client("alice", false).await;
    let mut bob = server.client("bob", false).await;

    let resp = alice
        .sql(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, \
             domain) VALUES ('vault move', 'VAULT', 'REV', 100, 'USD', 'main')",
        )
        .await;
    assert_eq!(resp["ok"], true, "{resp}");
    assert!(
        resp["message"].as_str().unwrap().contains("four-eyes"),
        "{resp}"
    );
    let id = resp["approval"]["id"].as_str().unwrap().to_string();
    assert_eq!(resp["approval"]["required_approvals"], 1);
    assert_eq!(entry_count(&mut bob).await, 0);

    let done = bob.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(done["approval"]["status"], "approved", "{done}");
    assert_eq!(entry_count(&mut bob).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn large_agent_entries_need_two_people() {
    let server = TestServer::start().await;
    let mut agent = server.client("alice", true).await;
    let mut bob = server.client("bob", false).await;
    let mut carol = server.client("carol", false).await;

    let resp = agent
        .approval(
            json!({ "op": "prepare_entry", "entry": entry("OPS", 2_500_000),
                          "idempotency_key": "big" }),
        )
        .await;
    assert_eq!(resp["approval"]["required_approvals"], 2, "{resp}");
    let id = resp["approval"]["id"].as_str().unwrap().to_string();

    let first = bob.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(first["approval"]["status"], "pending", "{first}");
    let dup = bob.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(dup["ok"], false, "{dup}");
    assert_eq!(entry_count(&mut bob).await, 0);

    let done = carol.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(done["approval"]["status"], "approved", "{done}");
    assert_eq!(entry_count(&mut bob).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_users_cannot_prepare_or_approve() {
    let server = TestServer::start().await;
    let mut rita_agent = server.client("rita", true).await;
    let resp = rita_agent
        .approval(json!({ "op": "prepare_entry", "entry": entry("OPS", 100),
                          "idempotency_key": "r1" }))
        .await;
    assert_eq!(resp["ok"], false, "{resp}");

    let mut agent = server.client("alice", true).await;
    let id = agent
        .approval(json!({ "op": "prepare_entry", "entry": entry("OPS", 100),
                          "idempotency_key": "a1" }))
        .await["approval"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut rita = server.client("rita", false).await;
    let resp = rita.approval(json!({ "op": "approve", "id": id })).await;
    assert_eq!(resp["ok"], false, "{resp}");
    let resp = rita
        .approval(json!({ "op": "reject", "id": id, "reason": "no" }))
        .await;
    assert_eq!(resp["ok"], false, "{resp}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_correction_needs_a_reason_and_a_person_to_approve() {
    let server = TestServer::start().await;
    let mut agent = server.client("alice", true).await;
    let mut bob = server.client("bob", false).await;

    let original = agent
        .approval(
            json!({ "op": "prepare_entry", "entry": entry("OPS", 40_000),
                          "idempotency_key": "inv-1" }),
        )
        .await;
    let id = original["approval"]["id"].as_str().unwrap().to_string();
    let posted = bob.approval(json!({ "op": "approve", "id": id })).await;
    let seq = posted["approval"]["posted"][0]["sequence"]
        .as_u64()
        .unwrap();

    let no_reason = agent
        .approval(json!({ "op": "request_correction", "sequence": seq,
                          "correct_amount_minor_units": 40_192, "reason": "" }))
        .await;
    assert_eq!(no_reason["ok"], false, "{no_reason}");

    let resp = agent
        .approval(json!({ "op": "request_correction", "sequence": seq,
                          "correct_amount_minor_units": 40_192,
                          "reason": "Keyed as 400.00; the signed invoice says 401.92" }))
        .await;
    assert_eq!(resp["ok"], true, "{resp}");
    let correction_id = resp["approval"]["id"].as_str().unwrap().to_string();
    assert_eq!(entry_count(&mut bob).await, 1, "requesting posts nothing");

    let refused = agent
        .approval(json!({ "op": "approve", "id": correction_id }))
        .await;
    assert_eq!(refused["ok"], false, "{refused}");

    let done = bob
        .approval(json!({ "op": "approve", "id": correction_id }))
        .await;
    assert_eq!(done["approval"]["status"], "approved", "{done}");
    assert_eq!(entry_count(&mut bob).await, 3);
    let status = bob
        .sql(&format!(
            "SELECT effective_status FROM ledger WHERE sequence = {seq}"
        ))
        .await;
    assert_eq!(status["rows"][0][0], "Reversed", "{status}");
    let chain = bob.sql("SELECT VERIFY_CHAIN()").await;
    assert_eq!(chain["ok"], true, "{chain}");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_connection_can_rewrite_or_delete_an_entry() {
    let server = TestServer::start().await;
    let mut alice = server.client("alice", false).await;
    alice.sql(INSERT_OPS).await;
    let mut agent = server.client("alice", true).await;
    for client in [&mut agent, &mut alice] {
        for sql in [
            "UPDATE ledger SET amount = 1 WHERE sequence = 1",
            "DELETE FROM ledger WHERE sequence = 1",
        ] {
            let resp = client.sql(sql).await;
            assert_eq!(resp["ok"], false, "{sql}: {resp}");
        }
    }
    assert_eq!(entry_count(&mut alice).await, 1);
}

// ── Evidence served by the server (used by MCP in network mode) ─────────────

async fn evidence(client: &mut Client, cmd: Value) -> Value {
    client
        .request(json!({ "evidence": cmd, "token": client.token }))
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_builds_inclusion_proofs_for_agent_connections() {
    let server = TestServer::start().await;
    let mut alice = server.client("alice", false).await;
    for _ in 0..3 {
        alice.sql(INSERT_OPS).await;
    }
    let mut agent = server.client("alice", true).await;
    let resp = evidence(
        &mut agent,
        json!({ "op": "inclusion_proof", "sequence": 2, "from_seq": 1, "to_seq": 3 }),
    )
    .await;
    assert_eq!(resp["ok"], true, "{resp}");
    let proof = &resp["evidence"];
    assert_eq!(proof["verified"], true, "{proof}");
    assert_eq!(proof["leaf_count"], 3);

    let root = alice.sql("SELECT MERKLE_ROOT(1, 3)").await;
    let root_text = root["rows"].to_string();
    assert!(
        root_text.contains(proof["merkle_root"].as_str().unwrap()),
        "proof root {} must match MERKLE_ROOT {root_text}",
        proof["merkle_root"]
    );

    let outside = evidence(
        &mut agent,
        json!({ "op": "inclusion_proof", "sequence": 9, "from_seq": 1, "to_seq": 3 }),
    )
    .await;
    assert_eq!(outside["ok"], false, "{outside}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_serves_the_audit_log_to_auditors_only() {
    let server = TestServer::start().await;
    let mut alice = server.client("alice", false).await;
    let refused = evidence(&mut alice, json!({ "op": "audit_log" })).await;
    assert_eq!(refused["ok"], false);
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("admin or auditor"),
        "{refused}"
    );

    let mut tina = server.client("tina", false).await;
    let scoped = evidence(&mut tina, json!({ "op": "audit_log" })).await;
    assert_eq!(
        scoped["ok"], false,
        "a tenant-scoped auditor is refused: {scoped}"
    );

    // The test server writes approval events (its approval queue has an audit
    // log); create one so there is something to read.
    let mut agent = server.client("alice", true).await;
    agent
        .approval(json!({ "op": "prepare_entry", "entry": entry("OPS", 100),
                          "idempotency_key": "audit-1" }))
        .await;

    let mut audrey_agent = server.client("audrey", true).await;
    let resp = evidence(
        &mut audrey_agent,
        json!({ "op": "audit_log", "event_type": "approval_requested", "limit": 5 }),
    )
    .await;
    assert_eq!(resp["ok"], true, "{resp}");
    let scan = &resp["evidence"];
    assert!(scan["total_events"].as_u64().unwrap() >= 1, "{scan}");
    assert!(scan["chain_error"].is_null(), "{scan}");
    assert!(!scan["recent"].as_array().unwrap().is_empty(), "{scan}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_runs_compliance_checks_under_its_own_license() {
    let server = TestServer::start().await;
    let mut alice = server.client("alice", false).await;
    let refused = evidence(
        &mut alice,
        json!({ "op": "compliance_check", "standard": "soc2" }),
    )
    .await;
    assert!(
        refused["error"]
            .as_str()
            .unwrap()
            .contains("admin or auditor"),
        "{refused}"
    );

    // The test data directory has no license, so the server's Free tier applies.
    let mut audrey = server.client("audrey", true).await;
    let resp = evidence(
        &mut audrey,
        json!({ "op": "compliance_check", "standard": "soc2" }),
    )
    .await;
    assert_eq!(resp["ok"], false, "{resp}");
    assert!(
        resp["error"].as_str().unwrap().contains("not licensed"),
        "{resp}"
    );
}
