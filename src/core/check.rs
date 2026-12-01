use async_trait::async_trait;

use crate::core::{context::ScanContext, error::SentinelError, finding::Finding};

/// The common interface every security check follows.
/// The engine never looks inside a check; it only calls `run`.
#[async_trait]
pub trait Check: Send + Sync {
    fn name(&self) -> &'static str;
    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError>;
}
