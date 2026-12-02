use std::{path::PathBuf, time::SystemTime};

use tracing::{debug, info};

use crate::checks;
use crate::cli::{Cli, Commands};
use crate::config::settings::ScanSettings;
use crate::core::{
    context::{HttpResponse, ScanContext},
    engine::{CheckResult, Engine},
    error::SentinelError,
    target::Target,
};
use crate::http::client::HttpClient;
use crate::reports::{json, terminal};

pub async fn run(cli: Cli) -> Result<(), SentinelError> {
    match cli.command {
        Commands::Scan {
            url,
            timeout,
            output,
        } => scan(url, timeout, output).await,
    }
}

async fn scan(
    url: String,
    timeout_secs: u64,
    output: Option<PathBuf>,
) -> Result<(), SentinelError> {
    let target = Target::parse(&url)?;
    info!(target = %target.url, "scan starting");
    let started_at = SystemTime::now();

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
            let results = if matches!(e, SentinelError::ConnectionFailed { .. }) {
                tls_only(&target, &settings).await
            } else {
                Vec::new()
            };
            save_report_after_failure(&output, &target, started_at, None, &results, &e);
            return Err(e);
        }
    };

    let ctx = ScanContext { target, response };
    let engine = Engine::new(checks::default_checks(&settings));
    let results = match engine.run(&ctx).await {
        Ok(results) => results,
        Err(e) => {
            save_report_after_failure(
                &output,
                &ctx.target,
                started_at,
                Some(&ctx.response),
                &[],
                &e,
            );
            return Err(e);
        }
    };

    terminal::print(&ctx, &results);

    if let Some(path) = output {
        let report = json::Report::new(&ctx.target, started_at, Some(&ctx.response), &results, None);
        json::write(&path, &report)?;
        eprintln!("Report saved to {}", path.display());
    }
    Ok(())
}

/// Runs just the TLS check, prints what it found, and returns it
/// (empty if it found nothing).
async fn tls_only(target: &Target, settings: &ScanSettings) -> Vec<CheckResult> {
    let check = checks::tls::TlsCheck::new(settings);
    match check.inspect(target).await {
        Ok(findings) if !findings.is_empty() => {
            eprintln!("The page could not be loaded. Running the TLS check on its own to look for the cause.");
            let results = vec![CheckResult {
                check: "tls",
                findings,
            }];
            terminal::print_results(&results);
            results
        }
        Ok(_) => Vec::new(),
        Err(e) => {
            debug!(error = %e, "TLS check could not run");
            Vec::new()
        }
    }
}

/// When the scan failed, the report (if one was asked for) records why.
/// A problem while saving it must not hide the original error, so it is only printed.
fn save_report_after_failure(
    output: &Option<PathBuf>,
    target: &Target,
    started_at: SystemTime,
    response: Option<&HttpResponse>,
    results: &[CheckResult],
    error: &SentinelError,
) {
    let Some(path) = output else { return };
    let report = json::Report::new(target, started_at, response, results, Some(error));
    match json::write(path, &report) {
        Ok(()) => eprintln!("Report saved to {}", path.display()),
        Err(e) => eprintln!("Error: {e}"),
    }
}
