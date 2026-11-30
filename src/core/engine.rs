use tracing::debug;

use crate::core::{
    check::Check,
    error::SentinelError,
    finding::{Finding, Target},
};

/// Kontrolleri sırayla çalıştırıp bulguları toplar.
pub struct Engine {
    checks: Vec<Box<dyn Check>>,
}

impl Engine {
    pub fn new(checks: Vec<Box<dyn Check>>) -> Self {
        Self { checks }
    }

    pub fn check_count(&self) -> usize {
        self.checks.len()
    }

    pub fn run(&self, target: &Target) -> Result<Vec<Finding>, SentinelError> {
        let mut all = Vec::new();
        for check in &self.checks {
            debug!(check = check.name(), "kontrol çalışıyor");
            // Hata sessizce yutulmaz: `?` hatayı yukarı taşır.
            all.extend(check.run(target)?);
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::finding::Severity;

    struct Always;
    impl Check for Always {
        fn name(&self) -> &'static str {
            "always"
        }
        fn run(&self, _: &Target) -> Result<Vec<Finding>, SentinelError> {
            Ok(vec![Finding {
                check: "always".into(),
                severity: Severity::Low,
                title: "t".into(),
                why: "w".into(),
                fix: "f".into(),
            }])
        }
    }

    struct Broken;
    impl Check for Broken {
        fn name(&self) -> &'static str {
            "broken"
        }
        fn run(&self, _: &Target) -> Result<Vec<Finding>, SentinelError> {
            Err(SentinelError::CheckFailed {
                check: "broken".into(),
                reason: "test".into(),
            })
        }
    }

    fn target() -> Target {
        Target::parse("https://example.com").unwrap()
    }

    #[test]
    fn collects_findings_from_all_checks() {
        let e = Engine::new(vec![Box::new(Always), Box::new(Always)]);
        assert_eq!(e.run(&target()).unwrap().len(), 2);
    }

    #[test]
    fn failing_check_is_not_swallowed() {
        let e = Engine::new(vec![Box::new(Always), Box::new(Broken)]);
        assert!(e.run(&target()).is_err());
    }

    #[test]
    fn rejects_target_without_scheme() {
        assert!(Target::parse("example.com").is_err());
        assert!(Target::parse("https://example.com").is_ok());
    }
}
