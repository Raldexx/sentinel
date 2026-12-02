use serde::Serialize;

use crate::core::{engine::CheckResult, finding::{Finding, Severity}};

/// How many findings there are of each severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total: usize,
}

impl Summary {
    pub fn from_findings(findings: &[&Finding]) -> Self {
        let count = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
        Self {
            high: count(Severity::High),
            medium: count(Severity::Medium),
            low: count(Severity::Low),
            info: count(Severity::Info),
            total: findings.len(),
        }
    }
}

/// All findings, most serious first (checks keep their own order within a severity).
/// Terminal and JSON reports both use this, so they always list findings the same way.
pub fn sorted_findings(results: &[CheckResult]) -> Vec<&Finding> {
    let mut findings: Vec<&Finding> = results.iter().flat_map(|c| &c.findings).collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: Severity) -> Finding {
        Finding::new("test", severity, "t", "w", "f")
    }

    #[test]
    fn counts_each_severity() {
        let results = vec![
            CheckResult {
                check: "a",
                findings: vec![finding(Severity::Low), finding(Severity::High)],
            },
            CheckResult {
                check: "b",
                findings: vec![finding(Severity::High), finding(Severity::Info)],
            },
        ];
        let all = sorted_findings(&results);
        assert_eq!(
            Summary::from_findings(&all),
            Summary { high: 2, medium: 0, low: 1, info: 1, total: 4 }
        );
        // Most serious first.
        assert_eq!(all[0].severity, Severity::High);
        assert_eq!(all[3].severity, Severity::Info);
    }
}
