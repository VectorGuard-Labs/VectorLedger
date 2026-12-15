//! End-to-end regression tests for the PostgreSQL wire-protocol listener.
//!
//! Starts a real `PgWireServer` with mandatory TLS, performs the full v3
//! startup/password/simple-query handshake, and verifies that tenant scoping
//! holds at the protocol boundary.

use std::sync::{Arc, Once};
use std::time::Duration;

use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use vledger_ledger::LedgerStore;
use vledger_pgwire::server::{PgWireConfig, PgWireServer};
use vledger_server::auth::{Role, UserStore};

const ALICE_PASSWORD: &str = "alice-e2e-password";
const BOB_PASSWORD: &str = "bob-e2e-password";
const PROTOCOL_V3: u32 = 196608;

struct TestServer {
    _dir: TempDir,
    addr: String,
    cert: CertificateDer<'static>,
    shutdown: CancellationToken,
    handle: tokio::task::JoinHandle<anyhow::Result<()>>,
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
        let config = PgWireConfig {
            bind_addr: addr.clone(),
            tls_cert_path: Some(cert_path.to_string_lossy().into_owned()),
            tls_key_path: Some(key_path.to_string_lossy().into_owned()),
            tls_hostname: "localhost".into(),
            ..PgWireConfig::default()
        };

        let shutdown = CancellationToken::new();
        let server =
            PgWireServer::new_shared(config, Arc::new(RwLock::new(ledger)), Arc::new(users));
        let handle = tokio::spawn({
            let token = shutdown.clone();
            async move { server.run(token).await }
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

    async fn client(&self, user: &str, password: &str) -> PgClient {
        let stream = connect_tls(&self.addr, &self.cert)
            .await
            .expect("TLS handshake");
        PgClient::authenticate(stream, user, password).await
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.handle.abort();
    }
}

struct PgClient {
    reader: BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
    writer: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
}

impl PgClient {
    async fn authenticate(
        stream: tokio_rustls::client::TlsStream<TcpStream>,
        user: &str,
        password: &str,
    ) -> Self {
        let (read, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::new(read);

        // StartupMessage: protocol version + NUL-terminated key/value pairs.
        let mut payload = Vec::new();
        payload.extend_from_slice(&PROTOCOL_V3.to_be_bytes());
        for (key, value) in [("user", user), ("database", "vledger")] {
            payload.extend_from_slice(key.as_bytes());
            payload.push(0);
            payload.extend_from_slice(value.as_bytes());
            payload.push(0);
        }
        payload.push(0);
        let mut frame = ((payload.len() + 4) as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        writer.write_all(&frame).await.unwrap();
        writer.flush().await.unwrap();

        let (msg_type, _) = vledger_pgwire::read_message(&mut reader)
            .await
            .expect("authentication request");
        assert_eq!(msg_type, b'R', "server must request a password");

        let mut password_payload = password.as_bytes().to_vec();
        password_payload.push(0);
        let mut frame = vec![b'p'];
        frame.extend_from_slice(&((password_payload.len() + 4) as u32).to_be_bytes());
        frame.extend_from_slice(&password_payload);
        writer.write_all(&frame).await.unwrap();
        writer.flush().await.unwrap();

        let mut client = Self { reader, writer };
        client
            .read_until_ready()
            .await
            .expect("authentication failed");
        client
    }

    async fn send_query(&mut self, sql: &str) {
        let mut payload = sql.as_bytes().to_vec();
        payload.push(0);
        let mut frame = vec![b'Q'];
        frame.extend_from_slice(&((payload.len() + 4) as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        self.writer.write_all(&frame).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    /// Read messages until `ReadyForQuery`.  Returns rows or the first error.
    async fn read_until_ready(&mut self) -> Result<Vec<Vec<Option<String>>>, String> {
        let mut rows = Vec::new();
        let mut error: Option<String> = None;
        loop {
            let (msg_type, payload) = vledger_pgwire::read_message(&mut self.reader)
                .await
                .map_err(|e| e.to_string())?;
            match msg_type {
                b'D' => rows.push(parse_data_row(&payload)),
                b'E' => error = Some(parse_error(&payload)),
                b'Z' => break,
                _ => {}
            }
        }
        match error {
            Some(e) => Err(e),
            None => Ok(rows),
        }
    }

    async fn query(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>, String> {
        self.send_query(sql).await;
        self.read_until_ready().await
    }
}

fn parse_data_row(payload: &[u8]) -> Vec<Option<String>> {
    let mut pos = 0usize;
    let count = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let len = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if len < 0 {
            values.push(None);
        } else {
            let len = len as usize;
            values.push(Some(
                String::from_utf8_lossy(&payload[pos..pos + len]).into_owned(),
            ));
            pos += len;
        }
    }
    values
}

fn parse_error(payload: &[u8]) -> String {
    let mut pos = 0usize;
    let mut message = String::new();
    while pos < payload.len() {
        let code = payload[pos];
        pos += 1;
        if code == 0 {
            break;
        }
        let end = payload[pos..]
            .iter()
            .position(|&b| b == 0)
            .map(|i| pos + i)
            .unwrap_or(payload.len());
        if code == b'M' {
            message = String::from_utf8_lossy(&payload[pos..end]).into_owned();
        }
        pos = end + 1;
    }
    if message.is_empty() {
        "unknown pgwire error".into()
    } else {
        message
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

/// Perform the PostgreSQL STARTTLS negotiation, then the TLS handshake.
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

    let mut tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;

    // SSLRequest: int32 length 8, int32 magic 80877103.
    let mut request = 8u32.to_be_bytes().to_vec();
    request.extend_from_slice(&80877103u32.to_be_bytes());
    tcp.write_all(&request).await.map_err(|e| e.to_string())?;
    tcp.flush().await.map_err(|e| e.to_string())?;

    let mut response = [0u8; 1];
    tcp.read_exact(&mut response)
        .await
        .map_err(|e| e.to_string())?;
    if response[0] != b'S' {
        return Err(format!(
            "server declined STARTTLS with byte {:?}",
            response[0] as char
        ));
    }

    let name = ServerName::try_from("localhost").map_err(|e| e.to_string())?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())
}

async fn seed_tenant(client: &mut PgClient, code_prefix: &str, domain: &str) {
    client
        .query(&format!(
            "INSERT INTO accounts (code, name, account_type, currency, domain) \
             VALUES ('{code_prefix}_DR', 'Debit', 'Asset', 'USD', '{domain}')"
        ))
        .await
        .unwrap();
    client
        .query(&format!(
            "INSERT INTO accounts (code, name, account_type, currency, domain) \
             VALUES ('{code_prefix}_CR', 'Credit', 'Income', 'USD', '{domain}')"
        ))
        .await
        .unwrap();
    client
        .query(&format!(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, domain) \
             VALUES ('{domain} payment', '{code_prefix}_DR', '{code_prefix}_CR', 100, 'USD', '{domain}')"
        ))
        .await
        .unwrap();
}

// ══════════════════════════════════════════════════════════════════════════════
// Tenant matrix over the real pgwire listener
// ══════════════════════════════════════════════════════════════════════════════

#[tokio::test(flavor = "multi_thread")]
async fn pgwire_listener_enforces_the_tenant_matrix_end_to_end() {
    let server = TestServer::start().await;
    let mut alice = server.client("alice", ALICE_PASSWORD).await;
    let mut bob = server.client("bob", BOB_PASSWORD).await;

    seed_tenant(&mut alice, "A", "tenant-a").await;
    seed_tenant(&mut bob, "B", "tenant-b").await;

    let rows = alice.query("SELECT domain FROM ledger").await.unwrap();
    assert_eq!(rows.len(), 1, "alice must see one entry: {rows:?}");
    assert_eq!(rows[0][0].as_deref(), Some("tenant-a"));

    let rows = alice
        .query("SELECT * FROM ledger WHERE domain = 'tenant-b'")
        .await
        .unwrap();
    assert!(rows.is_empty(), "domain predicate escaped the tenant scope");

    let rows = alice
        .query("SELECT * FROM ledger WHERE sequence = 2")
        .await
        .unwrap();
    assert!(rows.is_empty(), "sequence lookup escaped the tenant scope");

    let rows = alice.query("SELECT COUNT(*) FROM ledger").await.unwrap();
    assert_eq!(rows[0][0].as_deref(), Some("1"));

    let denied = alice
        .query(
            "INSERT INTO ledger (description, debit_account, credit_account, amount, currency, domain) \
             VALUES ('cross tenant', 'A_DR', 'A_CR', 100, 'USD', 'tenant-b')",
        )
        .await;
    assert!(
        denied.is_err(),
        "cross-tenant write must be rejected at the pgwire boundary"
    );

    let rows = bob.query("SELECT domain FROM ledger").await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0].as_deref(), Some("tenant-b"));
}

#[tokio::test(flavor = "multi_thread")]
async fn pgwire_requires_tls_and_valid_credentials() {
    let server = TestServer::start().await;

    // Plain TCP: the server expects a TLS ClientHello, so a raw startup packet
    // must not yield a protocol response.
    let mut plain = TcpStream::connect(&server.addr).await.unwrap();
    let payload = {
        let mut p = PROTOCOL_V3.to_be_bytes().to_vec();
        p.extend_from_slice(b"user\0alice\0database\0vledger\0\0");
        p
    };
    let mut frame = ((payload.len() + 4) as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    let _ = plain.write_all(&frame).await;
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buf)).await;
    let rejected = match read {
        // No response at all, or the server closed the connection.
        Err(_) | Ok(Err(_)) => true,
        Ok(Ok(0)) => true,
        // An explicit ErrorResponse is the correct rejection.  Anything that
        // looks like an auth request ('R') or STARTTLS acceptance ('S') means
        // the plaintext path reached the protocol and is a failure.
        Ok(Ok(1)) => buf[0] == b'E',
        Ok(Ok(_)) => false,
    };
    assert!(
        rejected,
        "plaintext connection must be rejected, got byte {:?}",
        buf[0] as char
    );

    // Bad password over real TLS fails authentication.
    let stream = connect_tls(&server.addr, &server.cert).await.unwrap();
    let (read, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let payload = {
        let mut p = PROTOCOL_V3.to_be_bytes().to_vec();
        p.extend_from_slice(b"user\0alice\0database\0vledger\0\0");
        p
    };
    let mut frame = ((payload.len() + 4) as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&payload);
    writer.write_all(&frame).await.unwrap();
    writer.flush().await.unwrap();
    let (msg_type, _) = vledger_pgwire::read_message(&mut reader).await.unwrap();
    assert_eq!(msg_type, b'R');

    let mut password = b"wrong-password".to_vec();
    password.push(0);
    let mut frame = vec![b'p'];
    frame.extend_from_slice(&((password.len() + 4) as u32).to_be_bytes());
    frame.extend_from_slice(&password);
    writer.write_all(&frame).await.unwrap();
    writer.flush().await.unwrap();

    let (msg_type, _) = vledger_pgwire::read_message(&mut reader).await.unwrap();
    assert_eq!(
        msg_type, b'E',
        "bad credentials must produce an ErrorResponse, not a session"
    );
}
