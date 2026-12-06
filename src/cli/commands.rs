use std::{path::PathBuf, time::SystemTime};

use tracing::info;

use crate::checks;
use crate::cli::{Cli, Commands};
use crate::config::settings::ScanSettings;
use crate::core::{
    context::ScanContext,
    engine::{Engine, Status},
    error::SentinelError,
    target::{redact_url, Target},
};
use crate::http::client::HttpClient;
use crate::reports::{json, terminal};

pub async fn run(cli: Cli) -> Result<(), SentinelError> {
    match cli.command {
        Commands::Scan {
            url,
            timeout,
            output,
            only,
            skip,
        } => scan(url, timeout, output, &only, &skip).await,
    }
}

async fn scan(
    url: String,
    timeout_secs: u64,
    output: Option<PathBuf>,
    only: &[String],
    skip: &[String],
) -> Result<(), SentinelError> {
    let target = Target::parse(&url)?;

    // Check the --only / --skip names before touching the target,
    // so a typo is reported at once and no request is sent.
    let settings = ScanSettings::default().with_timeout_secs(timeout_secs);
    let selected = checks::select(checks::registry(&settings), only, skip)?;

    info!(target = %redact_url(&target.url), "scan starting");
    let started_at = SystemTime::now();

    // Printed to stderr so it never ends up inside piped or saved reports.
    eprintln!("Only scan systems you own or have explicit permission to test.");

    let mut client = HttpClient::new(settings)?;
    let (response, load_error) = match client.fetch(&target).await {
        Ok(response) => (Some(response), None),
        Err(e) => (None, Some(e)),
    };

    // A broken certificate stops the page from loading, and that is when the
    // certificate details matter most. So when the connection failed, or an
    // https:// address timed out (the certificate check is part of connecting, and
    // when it is slow the page times out), the scan goes on without the page:
    // checks that need it are skipped, the TLS check still runs. For other load
    // errors nothing more is tried, since the host is not answering.
    let go_on_without_page = match &load_error {
        Some(SentinelError::ConnectionFailed { .. }) => true,
        Some(SentinelError::Timeout { .. }) => target.url.scheme() == "https",
        _ => false,
    };
    let ctx = ScanContext { target, response };
    let results = if load_error.is_none() || go_on_without_page {
        Engine::new(selected).run(&ctx).await
    } else {
        Vec::new()
    };

    if !results.is_empty() {
        terminal::print(&ctx, &results);
    }

    let failed_checks: Vec<&str> = results
        .iter()
        .filter(|r| matches!(r.status, Status::Failed(_)))
        .map(|r| r.check)
        .collect();

    // The report records the scan error (if any); failed checks are added from `results`.
    let report_problem = match &output {
        Some(path) => {
            let report = json::Report::new(
                &ctx.target,
                started_at,
                ctx.response.as_ref(),
                &results,
                load_error.as_ref(),
            );
            let written = json::write(path, &report);
            if written.is_ok() {
                eprintln!("Report saved to {}", path.display());
            }
            written.err()
        }
        None => None,
    };

    if let Some(e) = load_error {
        report_problem_note(report_problem);
        return Err(e);
    }
    if !failed_checks.is_empty() {
        report_problem_note(report_problem);
        return Err(SentinelError::ScanIncomplete {
            checks: failed_checks.join(", "),
        });
    }
    match report_problem {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// A problem while saving the report must not hide a scan error that is
/// already being reported, so it is only printed.
fn report_problem_note(problem: Option<SentinelError>) {
    if let Some(e) = problem {
        eprintln!("Error: {e}");
    }
}
