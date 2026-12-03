use async_trait::async_trait;

use crate::core::{context::ScanContext, error::SentinelError, finding::Finding};

/// What a check needs before it can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// It works on its own (for example the TLS check makes its own connection).
    Nothing,
    /// It reads the page response, so it cannot run if the page failed to load.
    Page,
}

/// The common interface every security check follows.
/// The engine never looks inside a check; it only calls `run`.
#[async_trait]
pub trait Check: Send + Sync {
    fn name(&self) -> &'static str;

    /// What this check needs. Most checks read the page, so that is the default.
    /// Override it only if your check can work without the page.
    fn needs(&self) -> Needs {
        Needs::Page
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError>;
}
