use std::fmt;

use serde::Serialize;

/// Ordered from least to most serious, so findings can be sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        };
        write!(f, "{s}")
    }
}

/// Every finding answers three questions:
/// what is wrong (title), why it matters (why), how to fix it (fix).
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub check: String,
    pub severity: Severity,
    pub title: String,
    pub why: String,
    pub fix: String,
}

impl Finding {
    pub fn new(
        check: &str,
        severity: Severity,
        title: impl Into<String>,
        why: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            check: check.to_string(),
            severity,
            title: title.into(),
            why: why.into(),
            fix: fix.into(),
        }
    }
}
