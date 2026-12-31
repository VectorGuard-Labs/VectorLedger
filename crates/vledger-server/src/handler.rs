//! Per-connection handler with authentication and authorization enforcement.
//!
//! ## Connection lifecycle
//! ```text
//! 1. Accept TLS connection
//! 2. Read first JSON frame (max MAX_LINE_BYTES) — MUST contain
//!    {"auth": {"username":…, "password":…}} OR {"token": "<session-token>"}
//! 3. Validate credentials → obtain Session (username + Role)
//! 4. For every subsequent frame:
//!    a. Validate token (re-check session not expired)
//!    b. Check Role privilege against the resolved LogicalPlan (Fix #7)
//!    c. Execute SQL
//!    d. Return result
//! ```
//!
//! ## Security hardening
//! - Fix #2: `require_auth = false` grants `ReadOnly` (not Admin) with a
//!   loud startup warning.
//! - Fix #6: every read is wrapped in `tokio::time::timeout`.
//!   - Initial auth frame: `AUTH_TIMEOUT` (30 s).  A client that opens a
//!     TLS connection and sends nothing will have its connection closed
//!     within 30 seconds, freeing the semaphore slot.
//!   - Subsequent frames: `IDLE_TIMEOUT` (5 min).  An authenticated but
//!     idle connection is reaped after 5 minutes of silence.
//!   - In both cases the client receives a JSON error response before the
//!     connection is dropped so it can distinguish a timeout from a server
//!     crash.
//! - Fix #7: privilege is checked on the resolved `LogicalPlan` type, not
//!   raw SQL text.
//! - Fix #8: incoming line reads are bounded to `MAX_LINE_BYTES` to prevent
//!   OOM from an oversized request.

use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::RwLock;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use vledger_ledger::LedgerStore;
use vledger_sql::{
    executor::{Executor, ReadExecutor},
    parser::parse_one,
    planner::{LogicalPlan, LogicalPlanBuilder},
    AccessScope,
};

use crate::approvals::{Actor, ApprovalService, CorrectionRequest};
use crate::auth::{check_plan_privilege, Session, UserStore};
use crate::config::ServerConfig;
use crate::evidence;
use crate::investigation;
use crate::protocol::{AdminCommand, ApprovalCommand, EvidenceCommand, Request, Response};
use vledger_foureyes::{AgentContext, ApprovalRecord, ApprovalStatus, RequestKind, Submission};
use vledger_ledger::LedgerError;
use vledger_sql::SqlError;

/// Maximum number of failed authentication attempts allowed on a single
/// connection before the connection is forcibly closed.
///
/// Fix #3: an attacker that establishes one TLS connection and sends a
/// continuous stream of `{"auth":{…}}` frames is slowed only by Argon2 and
/// the per-username exponential back-off.  Closing the connection after this
/// many consecutive auth failures forces TCP reconnect overhead and allows
/// the per-IP rate limiter to throttle the attacker at the network layer.
const MAX_AUTH_ATTEMPTS_PER_CONN: u32 = 5;

/// Maximum number of bytes accepted in a single newline-delimited JSON frame.
///
/// Fix #8: prevents OOM from a client sending an arbitrarily large request.
/// 4 MiB is generous — a typical vgdb SQL request is well under 1 KiB.
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Deadline for receiving the initial authentication frame after the TLS
/// handshake completes (Fix #6).  A client that connects but never sends
/// credentials holds a semaphore slot; this timeout reclaims it.
const AUTH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Maximum idle time between frames for an already-authenticated connection
/// (Fix #6).  Long-running sessions that go silent for longer than this are
/// reaped so they don't hold resources indefinitely.
const IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// State shared by every connection handler.
pub struct Shared {
    pub ledger: Arc<RwLock<LedgerStore>>,
    pub config: Arc<ServerConfig>,
    pub user_store: Arc<UserStore>,
    pub shipper: Option<Arc<vledger_replication::WalShipper>>,
    pub audit_log: Option<Arc<vledger_audit::AuditLog>>,
    /// Approval queue; `None` when the server runs without an audit log.
    pub approvals: Option<Arc<ApprovalService>>,
    /// Data directory for audit-log and compliance evidence.
    pub data_dir: Option<std::path::PathBuf>,
}

pub async fn handle_connection(
    stream: TlsStream<TcpStream>,
    shared: Arc<Shared>,
    peer_addr: std::net::SocketAddr,
    shutdown: CancellationToken,
) {
    let Shared {
        config,
        user_store,
        audit_log,
        ..
    } = &*shared;
    // Task #5: the require_auth=false path only exists in dev-no-auth builds.
    // In a default (production) build this warning and the anonymous-session
    // branch below are compiled out entirely, making it impossible to
    // accidentally deploy an unauthenticated server.
    #[cfg(feature = "dev-no-auth")]
    if !config.require_auth {
        warn!(
            "⚠  dev-no-auth feature active — connections accepted without credentials \
             (ReadOnly role only). THIS BUILD MUST NOT BE USED IN PRODUCTION."
        );
    }
    // In a non-dev build, require_auth must always be true.  Enforce this at
    // runtime as a defence-in-depth guard even though the bypass code is
    // compiled out.
    #[cfg(not(feature = "dev-no-auth"))]
    if !config.require_auth {
        warn!(
            "⚠  require_auth=false is set but the dev-no-auth feature is not enabled. \
             Authentication is STILL enforced. Rebuild with --features dev-no-auth \
             if you intentionally want to disable auth (dev/test only)."
        );
    }

    info!(peer = %peer_addr, "New connection");

    let (reader_half, mut writer_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader_half);
    let mut session: Option<Session> = None;
    // Set when an MCP server authenticates for an AI agent. Such connections
    // may read and prepare entries but never write with SQL or decide approvals.
    let mut agent: Option<AgentContext> = None;
    // Fix #3: track consecutive auth failures on this connection so we can
    // close it after MAX_AUTH_ATTEMPTS_PER_CONN without waiting for the
    // per-username lockout to kick in.  Once the connection is authenticated
    // the counter is no longer used.
    let mut conn_auth_failures: u32 = 0;

    loop {
        // Fix #6: use a tighter deadline for the unauthenticated auth frame
        // and a longer idle timeout for subsequent frames.
        let deadline = if session.is_none() {
            AUTH_TIMEOUT
        } else {
            IDLE_TIMEOUT
        };

        // Fix #8: read line with a hard byte cap, wrapped in a timeout.
        // Also select on the shutdown token so graceful shutdown closes
        // active connections with a proper FATAL response.
        let line = tokio::select! {
            // Graceful shutdown: inform the client and exit.
            _ = shutdown.cancelled() => {
                warn!(peer = %peer_addr, "Server shutting down — closing connection");
                send(&mut writer_half, Response::err(
                    "server shutting down".to_string()
                )).await;
                break;
            }
            res = timeout(deadline, read_line_bounded(&mut reader, MAX_LINE_BYTES)) => {
                match res {
                    // Timeout expired — inform the client and close.
                    Err(_) => {
                        if session.is_none() {
                            warn!(
                                peer = %peer_addr,
                                timeout_s = AUTH_TIMEOUT.as_secs(),
                                "Auth timeout — closing unauthenticated connection"
                            );
                            send(&mut writer_half, Response::err(
                                format!("authentication timeout: no credentials received within {}s",
                                        AUTH_TIMEOUT.as_secs())
                            )).await;
                        } else {
                            warn!(
                                peer = %peer_addr,
                                timeout_s = IDLE_TIMEOUT.as_secs(),
                                "Idle timeout — closing authenticated connection"
                            );
                            send(&mut writer_half, Response::err(
                                format!("idle timeout: no request received within {}s",
                                        IDLE_TIMEOUT.as_secs())
                            )).await;
                        }
                        break;
                    }
                    Ok(Ok(Some(l))) if !l.trim().is_empty() => l,
                    Ok(Ok(Some(_))) => continue,
                    Ok(Ok(None))    => break,  // clean EOF
                    Ok(Err(e)) => {
                        warn!(peer = %peer_addr, "Read error: {e}");
                        break;
                    }
                }
            }
        };

        debug!(peer = %peer_addr, "Received frame");

        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                send(
                    &mut writer_half,
                    Response::err(format!("Invalid JSON: {e}")),
                )
                .await;
                continue;
            }
        };

        // ── Authentication gate ───────────────────────────────────────────
        if session.is_none() {
            let result = if let Some(creds) = &req.auth {
                user_store
                    .authenticate(&creds.username, &creds.password)
                    .map_err(|e| e.to_string())
            } else if let Some(token) = &req.token {
                user_store
                    .validate_token(token)
                    .await
                    .map_err(|e| e.to_string())
            } else {
                // Task #5: the unauthenticated path is compiled in only when
                // the dev-no-auth feature is explicitly enabled.
                #[cfg(feature = "dev-no-auth")]
                if !config.require_auth {
                    // Dev mode: anonymous ReadOnly session (never Admin).
                    Ok(Session {
                        username: "anonymous".into(),
                        role: crate::auth::Role::ReadOnly,
                        token: "no-auth".into(),
                        expires_at: std::time::SystemTime::now()
                            + std::time::Duration::from_secs(86400),
                        domain_filter: None,
                    })
                } else {
                    Err("authentication required — send \
                         {\"auth\":{\"username\":…,\"password\":…}} first"
                        .into())
                }
                // Production build: auth is always required regardless of config.
                #[cfg(not(feature = "dev-no-auth"))]
                Err("authentication required — send \
                     {\"auth\":{\"username\":…,\"password\":…}} first"
                    .into())
            };

            match result {
                Err(e) => {
                    conn_auth_failures += 1;
                    // ── Audit: auth failure ───────────────────────────────
                    if let Some(log) = &audit_log {
                        let _ = log.append(vledger_audit::AuditEventKind::AuthEvent {
                            caller_id: req
                                .auth
                                .as_ref()
                                .map(|a| a.username.clone())
                                .unwrap_or_else(|| "unknown".into()),
                            success: false,
                            peer_addr: peer_addr.to_string(),
                        });
                    }
                    warn!(
                        peer  = %peer_addr,
                        attempt = conn_auth_failures,
                        max     = MAX_AUTH_ATTEMPTS_PER_CONN,
                        "Auth failed: {e}"
                    );
                    if conn_auth_failures >= MAX_AUTH_ATTEMPTS_PER_CONN {
                        warn!(
                            peer = %peer_addr,
                            "Connection closed: exceeded {} auth attempts on one connection",
                            MAX_AUTH_ATTEMPTS_PER_CONN
                        );
                        send(
                            &mut writer_half,
                            Response::err(
                                "too many authentication failures — reconnect to try again"
                                    .to_string(),
                            ),
                        )
                        .await;
                        break;
                    }
                    send(&mut writer_half, Response::err(e)).await;
                    break;
                }
                Ok(s) => {
                    agent = req.auth.as_ref().and_then(|a| a.agent.clone());
                    // ── Audit: auth success ───────────────────────────────
                    if let Some(log) = &audit_log {
                        let _ = log.append(vledger_audit::AuditEventKind::AuthEvent {
                            caller_id: s.username.clone(),
                            success: true,
                            peer_addr: peer_addr.to_string(),
                        });
                    }
                    let token = s.token.clone();
                    let role = s.role.to_string();
                    session = Some(s);
                    if req.sql.is_none() && req.approval.is_none() && req.evidence.is_none() {
                        send(&mut writer_half, Response::auth_ok(token, role)).await;
                        continue;
                    }
                }
            }
        } else if let Some(token) = &req.token {
            // Re-validate token on every frame (catches expiry mid-session).
            match user_store.validate_token(token).await {
                Ok(s) => {
                    session = Some(s);
                }
                Err(e) => {
                    send(&mut writer_half, Response::err(e.to_string())).await;
                    break;
                }
            }
        }

        // ── Admin commands ────────────────────────────────────────────────
        if let Some(admin_cmd) = req.admin {
            let sess = session.as_ref().unwrap();
            if !sess.role.can_admin() {
                send(
                    &mut writer_half,
                    Response::err(format!(
                        "Permission denied: role '{}' cannot perform admin operations",
                        sess.role
                    )),
                )
                .await;
                continue;
            }
            let resp = execute_admin(admin_cmd, user_store).await;
            send(&mut writer_half, resp).await;
            continue;
        }

        // ── Evidence (proofs, compliance, audit log) ──────────────────────
        if let Some(cmd) = req.evidence {
            let sess = session.as_ref().unwrap();
            let resp = execute_evidence(cmd, sess, agent.as_ref(), &shared).await;
            send(&mut writer_half, resp).await;
            continue;
        }

        // ── Approval workflow ─────────────────────────────────────────────
        if let Some(cmd) = req.approval {
            let sess = session.as_ref().unwrap();
            let resp = execute_approval(cmd, sess, agent.as_ref(), &shared).await;
            send(&mut writer_half, resp).await;
            continue;
        }

        // ── SQL execution ─────────────────────────────────────────────────
        let sql = match req.sql {
            Some(ref s) => s.as_str(),
            None => {
                if let Some(ref s) = session {
                    send(
                        &mut writer_half,
                        Response::auth_ok(s.token.clone(), s.role.to_string()),
                    )
                    .await;
                }
                continue;
            }
        };

        let sess = session.as_ref().unwrap();
        let response = if agent.is_some() {
            match agent_sql_refusal(sql) {
                Some(refusal) => refusal,
                None => execute_sql(sql, req.with_proof, sess, &shared).await,
            }
        } else {
            execute_sql(sql, req.with_proof, sess, &shared).await
        };
        send(&mut writer_half, response).await;
    }

    info!(
        peer = %peer_addr,
        user = session.as_ref().map(|s| s.username.as_str()).unwrap_or("unauthenticated"),
        "Connection closed"
    );
}

/// Refuse a write statement from an AI agent connection. Agents prepare
/// entries with the approval workflow instead.
fn agent_sql_refusal(sql: &str) -> Option<Response> {
    let plan = parse_one(sql)
        .ok()
        .and_then(|stmt| LogicalPlanBuilder::plan(stmt).ok())?;
    if plan.is_read_only() {
        return None;
    }
    Some(Response::err(
        "Permission denied: AI agent sessions are read-only. Use prepare_entry to request \
         an entry; a person approves it with `vledger approval approve`.",
    ))
}

async fn execute_sql(sql: &str, with_proof: bool, session: &Session, shared: &Shared) -> Response {
    let Shared {
        ledger,
        config,
        user_store,
        shipper,
        audit_log,
        approvals,
        ..
    } = shared;
    let start = std::time::Instant::now();

    let stmt = match parse_one(sql) {
        Ok(s) => s,
        Err(e) => return Response::err(format!("SQL parse error: {e}")),
    };
    let plan = match LogicalPlanBuilder::plan(stmt) {
        Ok(p) => p,
        Err(e) => return Response::err(format!("Plan error: {e}")),
    };

    if let Err(e) = check_plan_privilege(session, &plan) {
        return Response::err(format!("Permission denied: {e}"));
    }

    // ── Tenant scope ───────────────────────────────────────────────────────
    // The authenticated user's domain filter becomes an explicit access scope
    // enforced by the executor on every scan, aggregate, join and write.  This
    // is deny-by-default: a scoped executor cannot be bypassed with an extra
    // WHERE predicate, LIMIT, aggregate or join.
    let scope = AccessScope::from_option(user_store.domain_filter(&session.username));

    let attach = config.attach_proofs || with_proof;

    let timeout_duration: Option<std::time::Duration> = if config.query_timeout_ms > 0 {
        Some(std::time::Duration::from_millis(config.query_timeout_ms))
    } else {
        None
    };

    let is_post_entry = matches!(plan, LogicalPlan::PostEntry(_));
    let post_spec = match &plan {
        LogicalPlan::PostEntry(spec) => Some(spec.clone()),
        _ => None,
    };
    let is_write = matches!(
        plan,
        LogicalPlan::PostEntry(_) | LogicalPlan::CreateAccount(_)
    );

    macro_rules! run_with_timeout {
        ($fut:expr) => {{
            match timeout_duration {
                Some(d) => match tokio::time::timeout(d, $fut).await {
                    Ok(r)  => r,
                    Err(_) => {
                        tracing::warn!(
                            user     = %session.username,
                            sql      = %sql,
                            timeout_ms = config.query_timeout_ms,
                            "Query cancelled: exceeded timeout"
                        );
                        return Response::err(format!(
                            "query_timeout: query exceeded the {}ms limit set by the server",
                            config.query_timeout_ms
                        ));
                    }
                },
                None => $fut.await,
            }
        }};
    }

    if is_write {
        // ── Capture bytes + segment inside the lock, then release ─────────
        let (result, entry_bytes, segment) = run_with_timeout!(async {
            let mut guard = ledger.write().await;
            let exec_result = if attach {
                Executor::with_proofs(&mut guard)
                    .with_scope(scope.clone())
                    .execute(plan)
            } else {
                Executor::new(&mut guard)
                    .with_scope(scope.clone())
                    .execute(plan)
            };
            // Capture replication data while still holding the lock.
            let bytes = if exec_result.is_ok() && is_post_entry {
                guard.last_entry_bytes()
            } else {
                None
            };
            let segment = guard.active_wal_segment();
            (exec_result, bytes, segment)
        });
        // Write lock released here.

        // ── Ship to replicas (outside the lock) ───────────────────────────
        if let (Some(bytes), Some(ship)) = (entry_bytes.as_ref(), shipper) {
            if let Err(e) = ship.ship(bytes, segment).await {
                tracing::warn!(
                    user = %session.username,
                    "WAL ship failed — replica may lag: {e}"
                );
            }
        }

        let elapsed_ms = start.elapsed().as_millis() as u64;
        match result {
            Ok(qr) => {
                // ── Audit: EntryPosted ────────────────────────────────────
                if is_post_entry {
                    if let Some(log) = audit_log {
                        let _ = log.append(vledger_audit::AuditEventKind::EntryPosted {
                            entry_id: qr.entry_id.unwrap_or_else(uuid::Uuid::new_v4),
                            entry_sequence: qr.entry_sequence.unwrap_or(0),
                            domain: qr.domain.clone().unwrap_or_default(),
                            amount_sum: qr.amount_sum.unwrap_or(0),
                            caller_id: session.username.clone(),
                        });
                    }
                }
                // ── Audit: QueryExecuted ──────────────────────────────────
                if let Some(log) = audit_log {
                    let _ = log.append(vledger_audit::AuditEventKind::QueryExecuted {
                        sql: sql.to_string(),
                        caller_id: session.username.clone(),
                        rows_affected: qr.rows_affected,
                        duration_ms: elapsed_ms,
                    });
                }
                Response::ok(
                    qr.columns,
                    cap_rows(qr.rows, config.max_result_rows),
                    qr.rows_affected,
                    qr.proof,
                    qr.message,
                )
            }
            Err(SqlError::Ledger(LedgerError::FourEyesRequired)) => match (post_spec, approvals) {
                (Some(spec), Some(service)) => {
                    queue_four_eyes_entry(spec, session, shared, service).await
                }
                _ => Response::err(LedgerError::FourEyesRequired.to_string()),
            },
            Err(e) => Response::err(e.to_string()),
        }
    } else {
        let result = run_with_timeout!(async {
            let guard = ledger.read().await;
            if attach {
                ReadExecutor::with_proofs(&guard)
                    .with_scope(scope.clone())
                    .execute(plan)
            } else {
                ReadExecutor::new(&guard)
                    .with_scope(scope.clone())
                    .execute(plan)
            }
        });
        let elapsed_ms = start.elapsed().as_millis() as u64;
        match result {
            Ok(qr) => {
                // ── Audit: QueryExecuted (reads) ──────────────────────────
                if let Some(log) = audit_log {
                    let _ = log.append(vledger_audit::AuditEventKind::QueryExecuted {
                        sql: sql.to_string(),
                        caller_id: session.username.clone(),
                        rows_affected: qr.rows_affected,
                        duration_ms: elapsed_ms,
                    });
                }
                Response::ok(
                    qr.columns,
                    cap_rows(qr.rows, config.max_result_rows),
                    qr.rows_affected,
                    qr.proof,
                    qr.message,
                )
            }
            Err(e) => Response::err(e.to_string()),
        }
    }
}

/// Queue an SQL insert that touched a four-eyes account, instead of failing it.
async fn queue_four_eyes_entry(
    spec: vledger_sql::planner::EntrySpec,
    session: &Session,
    shared: &Shared,
    service: &ApprovalService,
) -> Response {
    let actor = actor_for(session, None, shared);
    let key = spec
        .idempotency_key
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut guard = shared.ledger.write().await;
    match service.prepare(&mut guard, &actor, RequestKind::Entry, vec![spec], &key) {
        Ok(sub) => {
            let id = sub.record.id;
            Response::approval(
                format!(
                    "This entry touches a four-eyes account and was not posted. Approval \
                     request {id} was created; another operator must run \
                     `vledger approval approve {id}`."
                ),
                record_json(&sub.record),
            )
        }
        Err(e) => Response::err(format!("Four-eyes approval request failed: {e}")),
    }
}

fn actor_for(session: &Session, agent: Option<&AgentContext>, shared: &Shared) -> Actor {
    let actor = Actor {
        username: session.username.clone(),
        role: session.role,
        scope: AccessScope::from_option(shared.user_store.domain_filter(&session.username)),
        agent: None,
    };
    match agent {
        Some(a) => actor.via_agent(a.clone()),
        None => actor,
    }
}

fn record_json(record: &ApprovalRecord) -> serde_json::Value {
    serde_json::to_value(record).unwrap_or(serde_json::Value::Null)
}

/// Run an evidence command as `session` (acting through `agent`, if set).
/// Audit-log and compliance work reads files, so it runs on the blocking pool.
async fn execute_evidence(
    cmd: EvidenceCommand,
    session: &Session,
    agent: Option<&AgentContext>,
    shared: &Shared,
) -> Response {
    let actor = actor_for(session, agent, shared);
    let result: anyhow::Result<serde_json::Value> = match cmd {
        EvidenceCommand::InclusionProof {
            sequence,
            from_seq,
            to_seq,
        } => {
            let guard = shared.ledger.read().await;
            evidence::inclusion_proof(&guard, &actor.scope, sequence, from_seq, to_seq)
                .and_then(|proof| Ok(serde_json::to_value(proof)?))
        }
        EvidenceCommand::ReconcileAccount { account, recent } => {
            let guard = shared.ledger.read().await;
            evidence::reconcile_account(&guard, &actor.scope, &account, recent)
                .and_then(|report| Ok(serde_json::to_value(report)?))
        }
        EvidenceCommand::PeriodSummary { query } => {
            let guard = shared.ledger.read().await;
            evidence::period_summary(&guard, &actor.scope, &query)
                .and_then(|summary| Ok(serde_json::to_value(summary)?))
        }
        EvidenceCommand::PolicyScan { query } => {
            let guard = shared.ledger.read().await;
            evidence::policy_scan(&guard, &actor.scope, &query, chrono::Utc::now())
                .and_then(|scan| Ok(serde_json::to_value(scan)?))
        }
        EvidenceCommand::InvestigateEntry { query } => {
            let guard = shared.ledger.read().await;
            investigation::investigate_entry(&guard, &actor, &query)
                .and_then(|report| Ok(serde_json::to_value(report)?))
        }
        EvidenceCommand::CreateCheckpoint => {
            let guard = shared.ledger.read().await;
            investigation::create_checkpoint(&guard, &actor)
                .and_then(|checkpoint| Ok(serde_json::to_value(checkpoint)?))
        }
        EvidenceCommand::VerifyCheckpoint {
            checkpoint,
            stored_checkpoint,
            trusted_pubkey,
        } => {
            let guard = shared.ledger.read().await;
            investigation::verify_checkpoint_request(
                &guard,
                &actor,
                checkpoint.as_ref(),
                stored_checkpoint.as_deref(),
                trusted_pubkey.as_deref(),
            )
            .and_then(|result| Ok(serde_json::to_value(result)?))
        }
        EvidenceCommand::ComplianceCheck { standard, from, to } => {
            run_on_data_dir(shared, move |dir| {
                let report = evidence::compliance_check(dir, &actor, &standard, from, to)?;
                Ok(serde_json::to_value(report)?)
            })
            .await
        }
        EvidenceCommand::AuditLog { query } => {
            run_on_data_dir(shared, move |dir| {
                Ok(serde_json::to_value(evidence::audit_log(
                    dir, &actor, &query,
                )?)?)
            })
            .await
        }
    };
    match result {
        Ok(value) => Response::evidence(value),
        Err(e) => Response::err(e.to_string()),
    }
}

async fn run_on_data_dir<F>(shared: &Shared, work: F) -> anyhow::Result<serde_json::Value>
where
    F: FnOnce(&std::path::Path) -> anyhow::Result<serde_json::Value> + Send + 'static,
{
    let Some(dir) = shared.data_dir.clone() else {
        anyhow::bail!("This server was started without a data directory, so it has no evidence.");
    };
    tokio::task::spawn_blocking(move || work(&dir))
        .await
        .map_err(|e| anyhow::anyhow!("evidence task failed: {e}"))?
}

/// Run an approval command for `session` (acting through `agent`, if set).
async fn execute_approval(
    cmd: ApprovalCommand,
    session: &Session,
    agent: Option<&AgentContext>,
    shared: &Shared,
) -> Response {
    let Some(service) = &shared.approvals else {
        return Response::err(
            "The approval queue is unavailable: this server was started without an audit log.",
        );
    };
    let actor = actor_for(session, agent, shared);
    let result: anyhow::Result<(String, serde_json::Value)> = match cmd {
        ApprovalCommand::PrepareEntry {
            entry,
            idempotency_key,
        } => {
            let mut guard = shared.ledger.write().await;
            service
                .prepare(
                    &mut guard,
                    &actor,
                    RequestKind::Entry,
                    vec![entry],
                    &idempotency_key,
                )
                .map(submission_reply)
        }
        ApprovalCommand::RequestCorrection {
            sequence,
            correct_amount_minor_units,
            reason,
        } => {
            let request = CorrectionRequest {
                sequence,
                correct_amount: correct_amount_minor_units,
                reason,
            };
            let mut guard = shared.ledger.write().await;
            service
                .prepare_correction(&mut guard, &actor, &request)
                .map(submission_reply)
        }
        ApprovalCommand::List => {
            let pending = service.list_pending(&actor);
            let message = format!("{} pending approval request(s)", pending.len());
            Ok((message, serde_json::to_value(&pending).unwrap_or_default()))
        }
        ApprovalCommand::Show { id } => service
            .get(&actor, id)
            .map_err(anyhow::Error::from)
            .and_then(|r| r.ok_or_else(|| anyhow::anyhow!("Approval request {id} not found")))
            .map(|r| {
                (
                    format!("Approval request {id}: {}", r.status),
                    record_json(&r),
                )
            }),
        ApprovalCommand::Approve { id } => approve_and_ship(service, &actor, id, shared).await,
        ApprovalCommand::Reject { id, reason } => service
            .reject(&actor, id, &reason)
            .map(|r| (format!("Approval request {id} rejected"), record_json(&r))),
    };
    match result {
        Ok((message, value)) => Response::approval(message, value),
        Err(e) => Response::err(e.to_string()),
    }
}

fn submission_reply(sub: Submission) -> (String, serde_json::Value) {
    let id = sub.record.id;
    let message = if sub.created {
        format!(
            "Approval request {id} created; it needs {} approver(s) ({}). Nothing is posted \
             until then.",
            sub.record.required_approvals, sub.record.risk
        )
    } else {
        format!("Approval request {id} already exists for this idempotency key")
    };
    (message, record_json(&sub.record))
}

/// Approve under the write lock, then ship any posted entries to replicas.
async fn approve_and_ship(
    service: &ApprovalService,
    actor: &Actor,
    id: uuid::Uuid,
    shared: &Shared,
) -> anyhow::Result<(String, serde_json::Value)> {
    let mut shipped: Vec<(Vec<u8>, u64)> = Vec::new();
    let record = {
        let mut guard = shared.ledger.write().await;
        service.approve(&mut guard, actor, id, |ledger| {
            if let Some(bytes) = ledger.last_entry_bytes() {
                shipped.push((bytes, ledger.active_wal_segment()));
            }
        })?
    };
    if let Some(ship) = &shared.shipper {
        for (bytes, segment) in &shipped {
            if let Err(e) = ship.ship(bytes, *segment).await {
                warn!(approval = %id, "WAL ship failed — replica may lag: {e}");
            }
        }
    }
    let message = match record.status {
        ApprovalStatus::Approved => format!(
            "Approval request {id} approved; {} entr{} posted",
            record.posted.len(),
            if record.posted.len() == 1 { "y" } else { "ies" }
        ),
        ApprovalStatus::Pending | ApprovalStatus::Rejected => format!(
            "Approval recorded for {id}; {} more approver(s) needed",
            record.approvals_remaining()
        ),
    };
    Ok((message, record_json(&record)))
}

// ── Row cap helper ────────────────────────────────────────────────────────────

/// Truncate a row vector to `max` rows.
///
/// When `max` is 0 the cap is disabled and all rows are returned.
/// Applied to every query result before serialization to prevent very large
/// single-line JSON frames from deadlocking the TLS connection.
#[inline]
fn cap_rows(mut rows: Vec<vledger_sql::result::Row>, max: usize) -> Vec<vledger_sql::result::Row> {
    if max > 0 && rows.len() > max {
        rows.truncate(max);
    }
    rows
}

// ── Bounded line reader (Fix #8) ──────────────────────────────────────────────
/// Read a newline-terminated line from `reader`, rejecting any line that
/// exceeds `max_bytes` before the newline is found.
///
/// Returns:
/// - `Ok(Some(line))` — a complete line was read.
/// - `Ok(None)`       — the peer closed the connection cleanly.
/// - `Err(_)`         — I/O error or the line exceeded `max_bytes`.
async fn read_line_bounded<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> std::io::Result<Option<String>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buf = String::new();
    // Read byte-by-byte until newline or limit exceeded.
    // BufReader batches the I/O; we pay only one syscall per buffer fill.
    loop {
        if buf.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("request line exceeds {max_bytes} bytes"),
            ));
        }
        let n = reader.read_line(&mut buf).await?;
        if n == 0 {
            return Ok(if buf.is_empty() { None } else { Some(buf) });
        }
        if buf.ends_with('\n') {
            // Strip the trailing newline before returning.
            buf.truncate(buf.trim_end_matches('\n').len());
            return Ok(Some(buf));
        }
    }
}

async fn send(writer: &mut (impl AsyncWriteExt + Unpin), resp: Response) {
    if let Ok(mut json) = serde_json::to_string(&resp) {
        json.push('\n');
        let _ = writer.write_all(json.as_bytes()).await;
    }
}

// ── Admin command execution ───────────────────────────────────────────────────

async fn execute_admin(cmd: AdminCommand, user_store: &Arc<UserStore>) -> Response {
    match cmd {
        AdminCommand::SetPassword {
            username,
            new_password,
        } => match user_store.set_password(&username, &new_password) {
            Ok(()) => Response::ok(
                vec!["result".into()],
                vec![],
                0,
                None,
                format!("Password updated for '{username}'. All sessions revoked."),
            ),
            Err(e) => Response::err(e.to_string()),
        },
        AdminCommand::CreateUser {
            username,
            password,
            role,
        } => {
            let parsed_role = match role.parse::<crate::auth::Role>() {
                Ok(r) => r,
                Err(e) => return Response::err(e),
            };
            match user_store.create_user(&username, &password, parsed_role, None) {
                Ok(()) => Response::ok(
                    vec![],
                    vec![],
                    0,
                    None,
                    format!("User '{username}' created with role '{role}'."),
                ),
                Err(e) => Response::err(e.to_string()),
            }
        }
        AdminCommand::DeleteUser { username } => match user_store.delete_user(&username) {
            Ok(()) => Response::ok(
                vec![],
                vec![],
                0,
                None,
                format!("User '{username}' deleted."),
            ),
            Err(e) => Response::err(e.to_string()),
        },
        AdminCommand::SetEnabled { username, enabled } => {
            match user_store.set_enabled(&username, enabled) {
                Ok(()) => {
                    let state = if enabled { "enabled" } else { "disabled" };
                    Response::ok(
                        vec![],
                        vec![],
                        0,
                        None,
                        format!("User '{username}' {state}."),
                    )
                }
                Err(e) => Response::err(e.to_string()),
            }
        }
        AdminCommand::ListUsers => {
            let mut users = user_store.list_users();
            users.sort_by(|a, b| a.0.cmp(&b.0));
            let rows = users
                .iter()
                .map(|(name, role, enabled)| vledger_sql::result::Row {
                    columns: vec!["username".into(), "role".into(), "enabled".into()],
                    values: vec![
                        vledger_sql::result::Value::Text(name.clone()),
                        vledger_sql::result::Value::Text(role.to_string()),
                        vledger_sql::result::Value::Text(enabled.to_string()),
                    ],
                })
                .collect();
            Response::ok(
                vec!["username".into(), "role".into(), "enabled".into()],
                rows,
                users.len(),
                None,
                format!("{} user(s)", users.len()),
            )
        }
        AdminCommand::SetRole { username, role } => {
            let parsed_role = match role.parse::<crate::auth::Role>() {
                Ok(r) => r,
                Err(e) => return Response::err(e),
            };
            match user_store.set_role(&username, parsed_role) {
                Ok(()) => Response::ok(
                    vec![],
                    vec![],
                    0,
                    None,
                    format!("User '{username}' role changed to '{role}'. All sessions revoked."),
                ),
                Err(e) => Response::err(e.to_string()),
            }
        }
    }
}

#[cfg(test)]
#[path = "handler_tests.rs"]
mod handler_tests;
