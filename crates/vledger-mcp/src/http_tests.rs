//! HTTP-level tests for MCP sessions, per-user login, Agent Query metering,
//! and the rule that an agent can only prepare entries, never post them.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::sync::{broadcast, Mutex};
use tower::ServiceExt;
use vledger_audit::AuditLog;
use vledger_ledger::{Account, AccountType, LedgerStore};
use vledger_license::{LicenseStore, LicenseTier};
use vledger_server::approvals::{Actor, ApprovalService};
use vledger_server::auth::{Role, UserStore};

use crate::{
    prepare_for_install, router, AgentQueryCounter, AppState, Backend, SessionStore,
    AUTH_ERROR_CODE, LIMIT_GROWTH, SESSION_ERROR_CODE, SESSION_HEADER,
};

const PASSWORD: &str = "mcp-http-test-password";

struct Harness {
    dir: tempfile::TempDir,
    app: axum::Router,
    ledger: Arc<RwLock<LedgerStore>>,
    approvals: Arc<ApprovalService>,
}

fn growth_license() -> LicenseStore {
    let mut license = LicenseStore::free();
    license.tier = LicenseTier::Growth;
    license.licensee = "acme".into();
    license.is_signed = true;
    license
}

fn ledger_with_accounts(dir: &std::path::Path) -> LedgerStore {
    std::fs::create_dir_all(dir.join("wal")).unwrap();
    std::fs::create_dir_all(dir.join("pages")).unwrap();
    let mut ledger = LedgerStore::open(dir).unwrap();
    for (code, kind) in [("CASH", AccountType::Asset), ("REV", AccountType::Income)] {
        ledger
            .create_account(Account::new(code, code, kind, "USD", "main"))
            .unwrap();
    }
    ledger
}

fn users(dir: &std::path::Path) -> UserStore {
    let catalog = dir.join("catalog");
    std::fs::create_dir_all(&catalog).unwrap();
    let users = UserStore::open(&catalog).unwrap();
    users
        .create_user("alice", PASSWORD, Role::Operator, None)
        .unwrap();
    users
        .create_user("bob", PASSWORD, Role::Operator, None)
        .unwrap();
    users
        .create_user("rita", PASSWORD, Role::ReadOnly, None)
        .unwrap();
    users
}

fn harness(limit: u64, idle: Duration) -> Harness {
    let dir = tempfile::TempDir::new().unwrap();
    let license = growth_license();
    prepare_for_install(dir.path(), &license).unwrap();
    let ledger = Arc::new(RwLock::new(ledger_with_accounts(dir.path())));
    let audit = Arc::new(AuditLog::open(dir.path().join("audit").join("audit.log")).unwrap());
    let approvals = Arc::new(ApprovalService::open(dir.path(), audit).unwrap());
    let state = AppState {
        backend: Arc::new(Backend::Direct {
            ledger: ledger.clone(),
            user_store: Arc::new(users(dir.path())),
            approvals: approvals.clone(),
        }),
        sse_tx: broadcast::channel(4).0,
        bind_addr: "127.0.0.1:0".into(),
        run_counter: Arc::new(Mutex::new(AgentQueryCounter::open(
            dir.path(),
            &license,
            limit,
        ))),
        sessions: Arc::new(Mutex::new(SessionStore::new(
            idle,
            Duration::from_secs(7200),
        ))),
        data_dir: dir.path().to_path_buf(),
    };
    Harness {
        app: router(state),
        dir,
        ledger,
        approvals,
    }
}

fn basic(user: &str, password: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {encoded}")
}

async fn post(
    app: &axum::Router,
    body: Value,
    session: Option<&str>,
    auth: Option<&str>,
) -> (Option<String>, Value) {
    let mut request = Request::post("/message").header("content-type", "application/json");
    if let Some(id) = session {
        request = request.header(SESSION_HEADER, id);
    }
    if let Some(value) = auth {
        request = request.header("authorization", value);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let session_id = response
        .headers()
        .get(SESSION_HEADER)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (session_id, serde_json::from_slice(&bytes).unwrap())
}

async fn initialize_as(app: &axum::Router, auth: Option<&str>) -> (Option<String>, Value) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"clientInfo": {"name": "http-test-agent"}}
    });
    post(app, body, None, auth).await
}

async fn initialize(app: &axum::Router) -> (Option<String>, Value) {
    initialize_as(app, Some(&basic("alice", PASSWORD))).await
}

async fn call(app: &axum::Router, session: Option<&str>, tool: &str, args: Value) -> Value {
    let body = json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": tool, "arguments": args}
    });
    post(app, body, session, None).await.1
}

async fn list_accounts(app: &axum::Router, session: Option<&str>) -> Value {
    call(app, session, "list_accounts", json!({})).await
}

async fn health(app: &axum::Router) -> Value {
    let response = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn error_code(response: &Value) -> Option<i64> {
    response["error"]["code"].as_i64()
}

fn tool_text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn prepare_args(key: &str) -> Value {
    json!({
        "description": "Invoice 42", "debit_account": "CASH", "credit_account": "REV",
        "amount": 5_000, "currency": "USD", "idempotency_key": key
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn initialize_requires_a_valid_login_and_failures_are_free() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    let (session, missing) = initialize_as(&h.app, None).await;
    assert!(session.is_none());
    assert_eq!(error_code(&missing), Some(AUTH_ERROR_CODE), "{missing}");

    let (session, wrong) = initialize_as(&h.app, Some(&basic("alice", "nope"))).await;
    assert!(session.is_none());
    assert_eq!(error_code(&wrong), Some(AUTH_ERROR_CODE), "{wrong}");
    assert_eq!(
        health(&h.app).await["agent_queries_used"],
        0,
        "failed logins are not counted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tools_call_without_a_session_is_refused() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    let response = list_accounts(&h.app, None).await;
    assert_eq!(
        error_code(&response),
        Some(SESSION_ERROR_CODE),
        "{response}"
    );
    let forged = list_accounts(&h.app, Some("forged")).await;
    assert_eq!(error_code(&forged), Some(SESSION_ERROR_CODE), "{forged}");
    assert_eq!(health(&h.app).await["agent_queries_used"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn initialize_returns_a_session_that_tools_call_accepts() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    let (session, response) = initialize(&h.app).await;
    assert!(response["result"]["serverInfo"].is_object(), "{response}");
    let session = session.expect("initialize must return Mcp-Session-Id");

    for _ in 0..2 {
        let call = list_accounts(&h.app, Some(&session)).await;
        assert!(call["result"].is_object(), "session must pass: {call}");
        assert!(tool_text(&call).contains("CASH"), "{call}");
    }

    let health = health(&h.app).await;
    assert_eq!(
        health["agent_queries_used"], 1,
        "tool calls are free in a session"
    );
    assert_eq!(health["active_sessions"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_initialize_counts_and_stops_at_the_limit() {
    let h = harness(2, Duration::from_secs(1800));
    let (first, _) = initialize(&h.app).await;
    let (second, _) = initialize(&h.app).await;
    assert_ne!(first, second, "each client gets its own session");

    let (third, refused) = initialize(&h.app).await;
    assert!(third.is_none(), "a refused initialize opens no session");
    let message = refused["error"]["message"].as_str().unwrap();
    assert!(message.contains("2/2"), "{message}");
    assert_eq!(health(&h.app).await["agent_queries_remaining"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_idle_session_is_refused_with_the_session_error_code() {
    let h = harness(LIMIT_GROWTH, Duration::from_millis(50));
    let (session, _) = initialize(&h.app).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    let response = list_accounts(&h.app, session.as_deref()).await;
    assert_eq!(
        error_code(&response),
        Some(SESSION_ERROR_CODE),
        "{response}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_counter_blocks_initialize() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    std::fs::write(h.dir.path().join("mcp_queries.json"), "{}").unwrap();
    let (session, response) = initialize(&h.app).await;
    assert!(session.is_none());
    let message = response["error"]["message"].as_str().unwrap();
    assert!(message.contains("vledger license install"), "{message}");
}

#[tokio::test(flavor = "multi_thread")]
async fn prepare_entry_queues_without_posting_as_the_logged_in_user() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    let (session, _) = initialize(&h.app).await;
    let response = call(
        &h.app,
        session.as_deref(),
        "prepare_entry",
        prepare_args("inv-42"),
    )
    .await;
    let text = tool_text(&response);
    assert!(text.contains("Nothing has been posted"), "{text}");
    assert_eq!(h.ledger.read().unwrap().entry_count(), 0);

    let bob = Actor {
        username: "bob".into(),
        role: Role::Operator,
        scope: vledger_sql::scope::AccessScope::Unrestricted,
        agent: None,
    };
    let pending = h.approvals.list_pending(&bob);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].requested_by, "alice");
    assert_eq!(
        pending[0].agent.as_ref().unwrap().client_name,
        "http-test-agent"
    );
    assert_eq!(
        pending[0].agent.as_ref().unwrap().session_id,
        session.unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_agent_has_no_way_to_post_or_approve() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    let (session, _) = initialize(&h.app).await;
    let session = session.as_deref();

    for tool in ["post_entry", "execute_correction", "approve_entry"] {
        let response = call(&h.app, session, tool, json!({})).await;
        assert!(response["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Unknown tool"));
    }
    let insert = "INSERT INTO ledger (description, debit_account, credit_account, amount, \
                  currency, domain) VALUES ('x', 'CASH', 'REV', 100, 'USD', 'main')";
    let response = call(&h.app, session, "query_ledger", json!({ "sql": insert })).await;
    assert!(tool_text(&response).contains("read-only"), "{response}");
    assert_eq!(h.ledger.read().unwrap().entry_count(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_user_cannot_prepare_entries() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    let (session, _) = initialize_as(&h.app, Some(&basic("rita", PASSWORD))).await;
    let response = call(
        &h.app,
        session.as_deref(),
        "prepare_entry",
        prepare_args("r1"),
    )
    .await;
    assert_eq!(response["result"]["isError"], true, "{response}");
    assert!(tool_text(&response).contains("cannot post"), "{response}");
}

#[tokio::test(flavor = "multi_thread")]
async fn prepare_entry_requires_an_idempotency_key() {
    let h = harness(LIMIT_GROWTH, Duration::from_secs(1800));
    let (session, _) = initialize(&h.app).await;
    let mut args = prepare_args("k");
    args.as_object_mut().unwrap().remove("idempotency_key");
    let response = call(&h.app, session.as_deref(), "prepare_entry", args).await;
    let message = response["error"]["message"].as_str().unwrap();
    assert!(message.contains("idempotency_key"), "{message}");
}
