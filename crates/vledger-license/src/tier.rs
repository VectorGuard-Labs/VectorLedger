//! License tiers and feature definitions.

use serde::{Deserialize, Serialize};

/// A licensable feature that can be gated by tier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feature {
    /// PostgreSQL wire protocol listener (port 5432).
    PgWire,
    /// Synchronous WAL replication to hot standbys. The number of standbys
    /// is capped per tier by [`LicenseTier::max_replicas`].
    Replication,
    /// HSM PKCS#11 key management integration.
    Hsm,
    /// Full compliance report generation (SOC 2 + PCI-DSS).
    ComplianceReport,
    /// Unlimited audit log export date range (free tier: 30 days).
    AuditExportUnlimited,
    /// Agentic AI features: `vledger mcp` server and `vledger sql --ask`
    /// natural-language query translation.
    /// Available on Growth, Enterprise, and Enterprise Plus tiers.
    AgenticAi,
}

impl Feature {
    /// Every feature known to the license format.
    pub const ALL: [Self; 6] = [
        Self::PgWire,
        Self::Replication,
        Self::Hsm,
        Self::ComplianceReport,
        Self::AuditExportUnlimited,
        Self::AgenticAi,
    ];
}

impl std::fmt::Display for Feature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Feature::PgWire => "pgwire",
            Feature::Replication => "replication",
            Feature::Hsm => "hsm",
            Feature::ComplianceReport => "compliance_report",
            Feature::AuditExportUnlimited => "audit_export_unlimited",
            Feature::AgenticAi => "agentic_ai",
        };
        write!(f, "{s}")
    }
}

impl std::str::FromStr for Feature {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pgwire" => Ok(Feature::PgWire),
            "replication" => Ok(Feature::Replication),
            "hsm" => Ok(Feature::Hsm),
            "compliance_report" => Ok(Feature::ComplianceReport),
            "audit_export_unlimited" => Ok(Feature::AuditExportUnlimited),
            "agentic_ai" => Ok(Feature::AgenticAi),
            other => Err(format!("unknown feature '{other}'")),
        }
    }
}

/// License tier names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseTier {
    /// Free tier — core ledger only, single node, 30-day audit export.
    Free,
    /// Growth tier — one production node plus one hot standby, pgwire,
    /// AgenticAI (100 queries/month), compliance reports, unlimited audit
    /// export.
    Growth,
    /// Enterprise tier — up to 5 nodes, HSM, unlimited AgenticAI.
    Enterprise,
    /// Enterprise Plus tier — everything in Enterprise, up to 10 nodes.
    EnterprisePlus,
}

impl LicenseTier {
    /// Every tier, in ascending order.
    pub const ALL: [Self; 4] = [
        Self::Free,
        Self::Growth,
        Self::Enterprise,
        Self::EnterprisePlus,
    ];

    /// Human-readable name for error messages and display.
    pub fn display_name(&self) -> &'static str {
        match self {
            LicenseTier::Free => "Free",
            LicenseTier::Growth => "Growth",
            LicenseTier::Enterprise => "Enterprise",
            LicenseTier::EnterprisePlus => "Enterprise Plus",
        }
    }

    /// Identifier used in `license.json` and accepted by `FromStr`.
    pub fn id(&self) -> &'static str {
        match self {
            LicenseTier::Free => "free",
            LicenseTier::Growth => "growth",
            LicenseTier::Enterprise => "enterprise",
            LicenseTier::EnterprisePlus => "enterprise_plus",
        }
    }

    /// Maximum number of replicas a replication primary on this tier accepts.
    ///
    /// A deployment is one primary plus its replicas, so the node limit is
    /// `max_replicas() + 1`: Free 1, Growth 2 (one production node and one hot
    /// standby), Enterprise 5, Enterprise Plus 10.
    pub fn max_replicas(&self) -> usize {
        match self {
            LicenseTier::Free => 0,
            LicenseTier::Growth => 1,
            LicenseTier::Enterprise => 4,
            LicenseTier::EnterprisePlus => 9,
        }
    }

    /// Features included in this tier by default (used for free tier which
    /// has no license file and therefore no explicit features list).
    pub fn default_features(&self) -> Vec<Feature> {
        match self {
            LicenseTier::Free => vec![
                // Core features always available — no gating.
            ],
            LicenseTier::Growth => vec![
                Feature::PgWire,
                Feature::Replication,
                Feature::ComplianceReport,
                Feature::AuditExportUnlimited,
                Feature::AgenticAi,
            ],
            LicenseTier::Enterprise | LicenseTier::EnterprisePlus => Feature::ALL.to_vec(),
        }
    }
}

impl std::fmt::Display for LicenseTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

impl std::str::FromStr for LicenseTier {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_lowercase().replace([' ', '-'], "_");
        LicenseTier::ALL
            .into_iter()
            .find(|tier| tier.id() == normalized)
            .ok_or_else(|| {
                format!("unknown tier '{s}' — use: free, growth, enterprise, enterprise_plus")
            })
    }
}
