use tracing::info;

use crate::checks;
use crate::cli::{Cli, Commands};
use crate::config::settings::ScanSettings;
use crate::core::{context::ScanContext, engine::Engine, error::SentinelError, target::Target};
use crate::http::client::HttpClient;
use crate::reports::terminal;

pub async fn run(cli: Cli) -> Result<(), SentinelError> {
    match cli.command {
        Commands::Scan { url, timeout } => scan(url, timeout).await,
    }
}

async fn scan(url: String, timeout_secs: u64) -> Result<(), SentinelError> {
    let target = Target::parse(&url)?;
    info!(target = %target.url, "scan starting");

    // Printed to stderr so it never ends up inside piped or saved reports.
    eprintln!("Only scan systems you own or have explicit permission to test.");

    let settings = ScanSettings::default().with_timeout_secs(timeout_secs);
    let mut client = HttpClient::new(settings)?;
    let response = client.fetch(&target).await?;

    let ctx = ScanContext { target, response };
    let engine = Engine::new(checks::default_checks());
    let results = engine.run(&ctx).await?;

    terminal::print(&ctx, &results);
    Ok(())
}
