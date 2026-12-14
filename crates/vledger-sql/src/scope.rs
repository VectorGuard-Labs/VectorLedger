//! Tenant access scope.
//!
//! `AccessScope` is the single, explicit representation of a caller's
//! tenant boundary.  It is threaded into every executor instance so that
//! read and write operations cannot silently fall back to unrestricted
//! access.  The default (`Unrestricted`) exists only for trusted in-process
//! callers such as tests and embedded administration tooling; network
//! servers construct a scoped executor for every authenticated user.

/// The tenant boundary applied to a query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AccessScope {
    /// No tenant restriction (trusted in-process caller).
    #[default]
    Unrestricted,
    /// Only rows whose `domain` equals this value are visible or writable.
    Domain(String),
}

impl AccessScope {
    pub fn unrestricted() -> Self {
        Self::Unrestricted
    }

    /// Build a scope from an optional domain filter.
    ///
    /// `None` and an empty string both mean unrestricted; a non-empty value
    /// restricts the caller to exactly that domain.
    pub fn from_option(domain: Option<String>) -> Self {
        match domain {
            Some(d) if !d.is_empty() => Self::Domain(d),
            _ => Self::Unrestricted,
        }
    }

    /// Restrict to a single domain.
    pub fn domain(domain: impl Into<String>) -> Self {
        let domain = domain.into();
        if domain.is_empty() {
            Self::Unrestricted
        } else {
            Self::Domain(domain)
        }
    }

    /// The restricted domain, if any.
    pub fn domain_name(&self) -> Option<&str> {
        match self {
            Self::Unrestricted => None,
            Self::Domain(d) => Some(d),
        }
    }

    /// True when a row in `domain` may be accessed under this scope.
    pub fn allows_domain(&self, domain: &str) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Domain(d) => d == domain,
        }
    }

    /// True when this scope is restricted.
    pub fn is_restricted(&self) -> bool {
        !matches!(self, Self::Unrestricted)
    }
}
