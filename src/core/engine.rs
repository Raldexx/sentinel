use tracing::debug;

use crate::core::{check::Check, context::ScanContext, error::SentinelError, finding::Finding};

/// What one check reported. A check with no findings still shows up here,
/// so the report can say which checks ran and passed.
#[derive(Debug)]
pub struct CheckResult {
    pub check: &'static str,
    pub findings: Vec<Finding>,
}

/// Runs the checks one by one and collects their results.
pub struct Engine {
    checks: Vec<Box<dyn Check>>,
}

impl Engine {
    pub fn new(checks: Vec<Box<dyn Check>>) -> Self {
        Self { checks }
    }

    pub async fn run(&self, ctx: &ScanContext) -> Result<Vec<CheckResult>, SentinelError> {
        let mut results = Vec::new();
        for check in &self.checks {
            debug!(check = check.name(), "running check");
            // Errors are never swallowed: `?` passes them up.
            let findings = check.run(ctx).await?;
            results.push(CheckResult {
                check: check.name(),
                findings,
            });
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{context::HttpResponse, finding::Severity, target::Target};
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
            response: HttpResponse {
                final_url: target.url.clone(),
                status: 200,
                headers: HashMap::new(),
                redirects: vec![],
                stopped_redirect: None,
            },
            target,
        }
    }

    #[tokio::test]
    async fn keeps_a_result_for_every_check_even_without_findings() {
        let e = Engine::new(vec![Box::new(Always), Box::new(Quiet)]);
        let results = e.run(&ctx()).await.unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].findings.len(), 1);
        assert!(results[1].findings.is_empty());
    }

    #[tokio::test]
    async fn failing_check_is_not_swallowed() {
        let e = Engine::new(vec![Box::new(Always), Box::new(Broken)]);
        assert!(e.run(&ctx()).await.is_err());
    }
}
