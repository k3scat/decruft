use serde::{Deserialize, Serialize};

use crate::Module;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

/// One observation from a scanner. Scanners only report; they never change the system.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub module: Module,
    pub rule: &'static str,
    pub severity: Severity,
    /// The rule's title, without the subject.
    pub title: String,
    /// Human-readable name of the thing the finding is about.
    pub subject: String,
    /// Stable id of that thing, unique within the module; empty when the finding is not about one.
    pub subject_id: String,
    pub detail: String,
    /// Disk space that removing the subject would free.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reclaimable_bytes: Option<u64>,
    /// What removing the subject would do; `None` when Decruft does not offer to remove it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
    pub evidence: serde_json::Value,
}

/// How the subject of a finding can be removed, see [`crate::remediate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Remediation {
    /// Short description of what removal does.
    pub summary: String,
    /// Removal needs administrator rights: only the elevated helper carries it out.
    pub requires_elevation: bool,
    /// Decruft can carry the removal out: directly, or through its elevated helper when
    /// `requires_elevation`. When false, it needs administrator rights for a kind of subject
    /// Decruft cannot remove yet. A plan of the subject reports the same.
    pub available: bool,
    /// Removal can be undone from the history.
    pub reversible: bool,
}

impl Remediation {
    /// A removal that only an elevated process can carry out; whether it is available is
    /// decided once the finding is complete, by [`crate::remediate::set_available`].
    pub(crate) fn elevated(summary: impl Into<String>, reversible: bool) -> Self {
        Remediation {
            summary: summary.into(),
            requires_elevation: true,
            available: false,
            reversible,
        }
    }
}
