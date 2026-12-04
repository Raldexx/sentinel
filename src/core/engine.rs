use tracing::debug;

use crate::core::{
    check::{Check, Needs},
    context::ScanContext,
    finding::Finding,
};

/// What happened to one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// It ran. Its findings (possibly none) are in `CheckResult::findings`.
    Ran,
    /// It was not run, with the reason (for example the page could not be loaded).
    Skipped(String),
    /// It tried to run but could not finish, with the reason.
    Failed(String),
}

/// What one check reported. A check with no findings still shows up here,
/// so the report can say which checks ran and passed.
#[derive(Debug)]
pub struct CheckResult {
    pub check: &'static str,
    pub findings: Vec<Finding>,
    pub status: Status,
}

impl CheckResult {
    pub fn ran(check: &'static str, findings: Vec<Finding>) -> Self {
        Self {
            check,
            findings,
            status: Status::Ran,
        }
    }

    pub fn skipped(check: &'static str, reason: impl Into<String>) -> Self {
        Self {
            check,
            findings: Vec::new(),
            status: Status::Skipped(reason.into()),
        }
    }

    pub fn failed(check: &'static str, reason: impl Into<String>) -> Self {
        Self {
            check,
            findings: Vec::new(),
            status: Status::Failed(reason.into()),
        }
    }
}

/// Runs the checks one by one and collects their results.
pub struct Engine {
    checks: Vec<Box<dyn Check>>,
}

impl Engine {
    pub fn new(checks: Vec<Box<dyn Check>>) -> Self {
        Self { checks }
    }

    /// One result per check, in order. A check that cannot run does not stop the
    /// others: it is recorded as skipped or failed, and the report shows it.
    pub async fn run(&self, ctx: &ScanContext) -> Vec<CheckResult> {
        let mut results = Vec::new();
        for check in &self.checks {
            let name = check.name();
            if check.needs() == Needs::Page && ctx.response.is_none() {
                debug!(check = name, "skipped: page not loaded");
                results.push(CheckResult::skipped(name, "the page could not be loaded"));
                continue;
            }
            debug!(check = name, "running check");
            results.push(match check.run(ctx).await {
                Ok(findings) => CheckResult::ran(name, findings),
                Err(e) => CheckResult::failed(name, e.to_string()),
            });
        }
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{
        context::HttpResponse, error::SentinelError, finding::Severity, target::Target,
    };
    use async_trait::async_trait;
    use std::collections::HashMap;

    struct Always;
    #[async_trait]
    impl Check for Always {
        fn name(&self) -> &'static str {
            "always"
        }
        async fn run(&self, _: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
            Ok(vec![Finding::new("always", Severity::Low, "t", "w", "f")])
        }
    }

    /// Works without the page, like the TLS check.
    struct Standalone;
    #[async_trait]
    impl Check for Standalone {
        fn name(&self) -> &'static str {
            "standalone"
        }
        fn needs(&self) -> Needs {
            Needs::Nothing
        }
        async fn run(&self, _: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
            Ok(vec![Finding::new(
                "standalone",
                Severity::Low,
                "t",
                "w",
                "f",
            )])
        }
    }

    struct Quiet;
    #[async_trait]
    impl Check for Quiet {
        fn name(&self) -> &'static str {
            "quiet"
        }
        async fn run(&self, _: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
            Ok(vec![])
        }
    }

    struct Broken;
    #[async_trait]
    impl Check for Broken {
        fn name(&self) -> &'static str {
            "broken"
        }
        async fn run(&self, _: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
            Err(SentinelError::CheckFailed {
                check: "broken".into(),
                reason: "test".into(),
            })
        }
    }

    fn ctx() -> ScanContext {
        let target = Target::parse("https://example.com").unwrap();
        ScanContext {
            response: Some(HttpResponse {
                final_url: target.url.clone(),
                status: 200,
                headers: HashMap::new(),
                redirects: vec![],
                stopped_redirect: None,
            }),
            target,
        }
    }

    #[tokio::test]
    async fn keeps_a_result_for_every_check_even_without_findings() {
        let e = Engine::new(vec![Box::new(Always), Box::new(Quiet)]);
        let results = e.run(&ctx()).await;
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].findings.len(), 1);
        assert!(results[1].findings.is_empty());
    }

    #[tokio::test]
    async fn failing_check_is_recorded_and_the_others_still_run() {
        let e = Engine::new(vec![Box::new(Broken), Box::new(Always)]);
        let results = e.run(&ctx()).await;
        assert_eq!(results.len(), 2);
        assert!(matches!(&results[0].status, Status::Failed(r) if r.contains("test")));
        assert_eq!(results[1].status, Status::Ran);
        assert_eq!(results[1].findings.len(), 1);
    }

    #[tokio::test]
    async fn without_a_page_only_checks_that_need_it_are_skipped() {
        let mut c = ctx();
        c.response = None;
        let e = Engine::new(vec![Box::new(Always), Box::new(Standalone)]);
        let results = e.run(&c).await;
        assert!(matches!(&results[0].status, Status::Skipped(_)));
        assert!(results[0].findings.is_empty());
        assert_eq!(results[1].status, Status::Ran);
        assert_eq!(results[1].findings.len(), 1);
    }
}
