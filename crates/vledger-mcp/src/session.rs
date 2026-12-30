//! Per-client MCP sessions.
//!
//! Each `initialize` logs a person in, opens a session that holds their
//! identity, and consumes one Agent Query. The server returns the session ID
//! in the `Mcp-Session-Id` response header, and every `tools/call` must send
//! it back; the tool then runs as that person. A session ends after
//! `idle_timeout` without a request or `max_age` after it opened, whichever
//! comes first; the client must then `initialize` again, which counts as a
//! new Agent Query.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// HTTP header carrying the session ID (MCP Streamable HTTP convention).
pub const SESSION_HEADER: &str = "mcp-session-id";

/// JSON-RPC error code for a missing or expired session. Clients should send
/// `initialize` again when they receive it.
pub const SESSION_ERROR_CODE: i64 = -32001;

struct SessionEntry<T> {
    opened: Instant,
    last_used: Instant,
    value: T,
}

/// A new random session ID.
pub fn new_session_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Why a request's session was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The request carried no session ID.
    Missing,
    /// The ID was never issued or its session has been pruned.
    Unknown,
    /// No request arrived within the idle timeout.
    Idle { idle_secs: u64 },
    /// The session reached its maximum age.
    MaxAge { max_age_secs: u64 },
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let restart = "Send `initialize` to start a new session (one Agent Query).";
        match self {
            SessionError::Missing => write!(
                f,
                "tools/call requires the `Mcp-Session-Id` header returned by `initialize`. \
                 {restart}"
            ),
            SessionError::Unknown => write!(f, "Unknown or expired MCP session. {restart}"),
            SessionError::Idle { idle_secs } => write!(
                f,
                "MCP session expired after {} minutes without a request. {restart}",
                idle_secs / 60
            ),
            SessionError::MaxAge { max_age_secs } => write!(
                f,
                "MCP session reached its {}-minute maximum length. {restart}",
                max_age_secs / 60
            ),
        }
    }
}

impl std::error::Error for SessionError {}

/// JSON-RPC error code for a missing or rejected login on `initialize`.
pub const AUTH_ERROR_CODE: i64 = -32002;

/// Why `initialize` could not log the person in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    /// No usable `Authorization: Basic` header.
    Missing,
    /// The ledger rejected the credentials.
    Failed(String),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoginError::Missing => write!(
                f,
                "initialize requires an `Authorization: Basic` header with your own \
                 VectorLedger username and password; the agent acts as you"
            ),
            LoginError::Failed(reason) => write!(f, "VectorLedger login failed: {reason}"),
        }
    }
}

impl std::error::Error for LoginError {}

/// Parse an `Authorization: Basic <base64 user:password>` header value.
pub fn parse_basic_auth(header: &str) -> Option<(String, String)> {
    use base64::Engine as _;
    let encoded = header.strip_prefix("Basic ")?.trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, password) = text.split_once(':')?;
    if user.is_empty() {
        return None;
    }
    Some((user.to_string(), password.to_string()))
}

/// In-memory registry of open sessions, each holding a `T` (the logged-in
/// identity).
pub struct SessionStore<T> {
    idle_timeout: Duration,
    max_age: Duration,
    sessions: HashMap<String, SessionEntry<T>>,
}

impl<T: Clone> SessionStore<T> {
    /// Create an empty store with the given limits.
    pub fn new(idle_timeout: Duration, max_age: Duration) -> Self {
        Self {
            idle_timeout,
            max_age,
            sessions: HashMap::new(),
        }
    }

    /// Open session `id` holding `value` at `now`. Expired sessions are
    /// pruned first so the map stays bounded by recent activity.
    pub fn open(&mut self, id: String, now: Instant, value: T) {
        self.prune(now);
        self.sessions.insert(
            id,
            SessionEntry {
                opened: now,
                last_used: now,
                value,
            },
        );
    }

    /// Validate `id` at `now`, refresh its idle timer, and return its value.
    ///
    /// # Errors
    /// Returns a [`SessionError`] when the ID is missing, unknown, idle too
    /// long, or past its maximum age. An expired session is removed.
    pub fn touch(&mut self, id: Option<&str>, now: Instant) -> Result<T, SessionError> {
        let id = id.ok_or(SessionError::Missing)?;
        let (idle, max_age) = (self.idle_timeout, self.max_age);
        let entry = self.sessions.get_mut(id).ok_or(SessionError::Unknown)?;
        if let Some(error) = expiry(idle, max_age, entry, now) {
            self.sessions.remove(id);
            return Err(error);
        }
        entry.last_used = now;
        Ok(entry.value.clone())
    }

    /// Number of sessions that have not yet expired at `now`.
    pub fn active(&self, now: Instant) -> usize {
        self.sessions
            .values()
            .filter(|entry| expiry(self.idle_timeout, self.max_age, entry, now).is_none())
            .count()
    }

    /// Idle timeout in seconds.
    pub fn idle_timeout_secs(&self) -> u64 {
        self.idle_timeout.as_secs()
    }

    /// Maximum session length in seconds.
    pub fn max_age_secs(&self) -> u64 {
        self.max_age.as_secs()
    }

    fn prune(&mut self, now: Instant) {
        let (idle, max_age) = (self.idle_timeout, self.max_age);
        self.sessions
            .retain(|_, entry| expiry(idle, max_age, entry, now).is_none());
    }
}

fn expiry<T>(
    idle_timeout: Duration,
    max_age: Duration,
    entry: &SessionEntry<T>,
    now: Instant,
) -> Option<SessionError> {
    if now.saturating_duration_since(entry.opened) >= max_age {
        return Some(SessionError::MaxAge {
            max_age_secs: max_age.as_secs(),
        });
    }
    if now.saturating_duration_since(entry.last_used) >= idle_timeout {
        return Some(SessionError::Idle {
            idle_secs: idle_timeout.as_secs(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    fn store() -> SessionStore<&'static str> {
        SessionStore::new(30 * MIN, 120 * MIN)
    }

    fn open(sessions: &mut SessionStore<&'static str>, now: Instant) -> String {
        let id = new_session_id();
        sessions.open(id.clone(), now, "alice");
        id
    }

    #[test]
    fn an_open_session_accepts_requests() {
        let mut sessions = store();
        let t0 = Instant::now();
        let id = open(&mut sessions, t0);
        assert_eq!(sessions.touch(Some(&id), t0 + MIN), Ok("alice"));
        assert_eq!(sessions.active(t0 + MIN), 1);
    }

    #[test]
    fn a_missing_or_unknown_id_is_refused() {
        let mut sessions = store();
        let t0 = Instant::now();
        open(&mut sessions, t0);
        assert_eq!(sessions.touch(None, t0), Err(SessionError::Missing));
        assert_eq!(
            sessions.touch(Some("forged"), t0),
            Err(SessionError::Unknown)
        );
    }

    #[test]
    fn each_client_gets_its_own_session() {
        let mut sessions = store();
        let t0 = Instant::now();
        let a = open(&mut sessions, t0);
        let b = open(&mut sessions, t0);
        assert_ne!(a, b);
        assert_eq!(sessions.active(t0), 2);
    }

    #[test]
    fn activity_keeps_a_session_alive_until_the_idle_timeout() {
        let mut sessions = store();
        let t0 = Instant::now();
        let id = open(&mut sessions, t0);
        assert_eq!(sessions.touch(Some(&id), t0 + 29 * MIN), Ok("alice"));
        assert_eq!(sessions.touch(Some(&id), t0 + 58 * MIN), Ok("alice"));
        let err = sessions.touch(Some(&id), t0 + 88 * MIN).unwrap_err();
        assert_eq!(err, SessionError::Idle { idle_secs: 1800 });
        assert_eq!(
            sessions.touch(Some(&id), t0 + 89 * MIN),
            Err(SessionError::Unknown),
            "an expired session is removed"
        );
    }

    #[test]
    fn activity_cannot_extend_a_session_past_its_maximum_age() {
        let mut sessions = store();
        let t0 = Instant::now();
        let id = open(&mut sessions, t0);
        for minute in (20..120).step_by(20) {
            assert_eq!(
                sessions.touch(Some(&id), t0 + minute * MIN),
                Ok("alice"),
                "{minute}"
            );
        }
        let err = sessions.touch(Some(&id), t0 + 120 * MIN).unwrap_err();
        assert_eq!(err, SessionError::MaxAge { max_age_secs: 7200 });
        assert!(err.to_string().contains("120-minute"), "{err}");
    }

    #[test]
    fn basic_auth_headers_are_parsed() {
        // "alice:s3cr:et" — the password may contain colons.
        assert_eq!(
            parse_basic_auth("Basic YWxpY2U6czNjcjpldA=="),
            Some(("alice".into(), "s3cr:et".into()))
        );
        for bad in ["Bearer abc", "Basic !!!", "Basic OnB3", "Basic YWxpY2U="] {
            assert_eq!(parse_basic_auth(bad), None, "{bad}");
        }
    }

    #[test]
    fn opening_a_session_prunes_expired_ones() {
        let mut sessions = store();
        let t0 = Instant::now();
        open(&mut sessions, t0);
        open(&mut sessions, t0 + 31 * MIN);
        assert_eq!(sessions.sessions.len(), 1);
    }
}
