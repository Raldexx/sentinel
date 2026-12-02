use tracing::{debug, info};

use crate::checks;
use crate::cli::{Cli, Commands};
use crate::config::settings::ScanSettings;
use crate::core::{
    context::ScanContext,
    engine::{CheckResult, Engine},
    error::SentinelError,
    target::Target,
};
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
    let mut client = HttpClient::new(settings.clone())?;
    let response = match client.fetch(&target).await {
        Ok(response) => response,
        Err(e) => {
            // A broken certificate stops the page from loading, and that is
            // when the certificate details matter most. So when the
            // connection failed, still run the TLS check on its own.
            if matches!(e, SentinelError::ConnectionFailed { .. }) {
                tls_only(&target, &settings).await;
            }
            return Err(e);
        }
    };

    let ctx = ScanContext { target, response };
    let engine = Engine::new(checks::default_checks(&settings));
    let results = engine.run(&ctx).await?;

    terminal::print(&ctx, &results);
    Ok(())
}

/// Runs just the TLS check and prints what it found (nothing if it found nothing).
async fn tls_only(target: &Target, settings: &ScanSettings) {
    let check = checks::tls::TlsCheck::new(settings);
    match check.inspect(target).await {
        Ok(findings) if !findings.is_empty() => {
            eprintln!("The page could not be loaded. Running the TLS check on its own to look for the cause.");
            terminal::print_results(&[CheckResult {
                check: "tls",
                findings,
            }]);
        }
        Ok(_) => {}
        Err(e) => debug!(error = %e, "TLS check could not run"),
    }
}
