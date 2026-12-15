//! End-to-end regression tests for the native TLS listener.
//!
//! These tests run a real `Server` on an ephemeral port, connect with a real
//! rustls client over TLS 1.3, authenticate, and exercise the tenant matrix.
//! Unlike the handler unit tests they cover the entire stack: listener, TLS
//! handshake, protocol framing, authentication, SQL planning and execution.

use std::sync::{Arc, Once};
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use vledger_ledger::LedgerStore;
use vledger_server::auth::{Role, UserStore};
use vledger_server::{Server, ServerConfig};
use vledger_wal::WalSyncMode;

const ADMIN_PASSWORD: &str = "admin-e2e-password";
const ALICE_PASSWORD: &str = "alice-e2e-password";
const BOB_PASSWORD: &str = "bob-e2e-password";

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
        let ledger = LedgerStore::open(&data_dir).unwrap();

        let catalog = dir.path().join("catalog");
        std::fs::create_dir_all(&catalog).unwrap();
        let users = UserStore::open(&catalog).unwrap();
        users.set_password("admin", ADMIN_PASSWORD).unwrap();
        users
            .create_user(
                "alice",
                ALICE_PASSWORD,
                Role::Operator,
                Some("tenant-a".into()),
            )
            .unwrap();
        users
            .create_user("bob", BOB_PASSWORD, Role::Operator, Some("tenant-b".into()))
            .unwrap();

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
                    .run(token)
                    .await
            }
        });

        // Wait for TLS readiness by completing a handshake.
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

    async fn client(&self, username: &str, password: &str) -> Client {
        let stream = connect_tls(&self.addr, &self.cert)
            .await
            .expect("TLS handshake");
        let mut client = Client::new(stream);
        let resp = client
            .request(serde_json::json!({
                "auth": { "username": username, "password": password }
            }))
            .await;
        assert_eq!(resp["ok"], Value::Bool(true), "auth failed: {resp}");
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
        self.request(serde_json::json!({ "sql": sql, "token": self.token }))
            .await
    }

    async fn rows(&mut self, sql: &str) -> Vec<Vec<String>> {
        let resp = self.sql(sql).await;
        assert_eq!(resp["ok"], Value::Bool(true), "query failed: {resp}");
        resp["rows"]
            .as_array()
            .map(|rows| {
                rows.iter()
                    .map(|row| {
                        row.as_array()
                            .unwrap()
                            .iter()
                            .map(|v| v.as_str().unwrap_or_default().to_string())
                            .collect()
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn install_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // The workspace enables rustls' aws-lc-rs backend.  When several
        // provider features are reachable transitively rustls refuses to pick
        // one automatically, so tests install it explicitly.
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

async fn seed_tenant(client: &mut Client, code_prefix: &str, domain: &str) {
    client
        .sql(&format!(
            "INSERT INTO accounts (code, name, account_type, currency, domain) \
             VALUES ('{code_prefix}_DR', 'Debit', 'Asset', 'USD', '{domain}')"
        ))
        .await;
    client
        .sql(&format!(
            "INSERT INTO accounts (code, name, account_type, currency, domain) \
             VALUES ('{code_prefix}_CR', 'Credit', 'Income', 'USD', '{domain}')"
        ))
        .await;
    let resp = client
        .sql(&format!(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, domain) \
             VALUES ('{domain} payment', '{code_prefix}_DR', '{code_prefix}_CR', 100, 'USD', '{domain}')"
        ))
        .await;
    assert_eq!(resp["ok"], Value::Bool(true), "seed failed: {resp}");
}

// ══════════════════════════════════════════════════════════════════════════════
// Tenant matrix over the real TLS listener
// ══════════════════════════════════════════════════════════════════════════════

#[tokio::test(flavor = "multi_thread")]
async fn tls_listener_enforces_the_tenant_matrix_end_to_end() {
    let server = TestServer::start().await;
    let mut alice = server.client("alice", ALICE_PASSWORD).await;
    let mut bob = server.client("bob", BOB_PASSWORD).await;

    seed_tenant(&mut alice, "A", "tenant-a").await;
    seed_tenant(&mut bob, "B", "tenant-b").await;

    // Unfiltered SELECT only returns the caller's own tenant.
    let rows = alice.rows("SELECT domain FROM ledger").await;
    assert_eq!(rows.len(), 1, "alice must see exactly one entry: {rows:?}");
    assert_eq!(rows[0][0], "tenant-a");

    // Explicit cross-tenant predicate cannot escape the scope.
    assert!(
        alice
            .rows("SELECT * FROM ledger WHERE domain = 'tenant-b'")
            .await
            .is_empty(),
        "domain predicate must not expose another tenant"
    );

    // Sequence point lookup cannot escape the scope either.
    assert!(
        alice
            .rows("SELECT * FROM ledger WHERE sequence = 2")
            .await
            .is_empty(),
        "alice must not read tenant-b's sequence 2"
    );

    // Aggregates are scoped.
    let count = alice.rows("SELECT COUNT(*) FROM ledger").await;
    assert_eq!(count[0][0], "1", "COUNT(*) must only count own-tenant rows");

    // Writes to another tenant are rejected outright.
    let denied = alice
        .sql(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, domain) \
             VALUES ('cross tenant', 'A_DR', 'A_CR', 100, 'USD', 'tenant-b')",
        )
        .await;
    assert_eq!(
        denied["ok"],
        Value::Bool(false),
        "cross-tenant write must fail: {denied}"
    );

    // bob remains isolated and unaffected.
    let bob_rows = bob.rows("SELECT domain FROM ledger").await;
    assert_eq!(bob_rows.len(), 1);
    assert_eq!(bob_rows[0][0], "tenant-b");
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_client_with_unknown_ca_is_rejected() {
    let server = TestServer::start().await;
    install_crypto_provider();

    let tcp = TcpStream::connect(&server.addr).await.unwrap();
    let config = ClientConfig::builder()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from("localhost").unwrap();
    let result = connector.connect(name, tcp).await;

    assert!(
        result.is_err(),
        "a client that does not trust the server certificate must not complete the handshake"
    );
}
