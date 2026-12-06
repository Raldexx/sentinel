pub mod commands;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Sentinel - Know Your Security.
#[derive(Parser, Debug)]
#[command(
    name = "sentinel",
    version,
    about,
    after_help = "Only scan systems you own or have explicit permission to test."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Shown at the bottom of `sentinel scan --help`.
/// A test makes sure every check name from the registry is listed here.
const SCAN_HELP: &str = "\
Checks (use these names with --only and --skip):
  https-redirect          Does plain HTTP lead to HTTPS?
  http-status             Did the server answer with an error?
  hsts                    Strict-Transport-Security header
  csp                     Content-Security-Policy header
  x-content-type-options  X-Content-Type-Options header
  x-frame-options         Clickjacking protection
  referrer-policy         Referrer-Policy header
  permissions-policy      Permissions-Policy header
  tls                     Server certificate: trusted, right name, dates

Examples:
  sentinel scan https://example.com
  sentinel scan https://example.com --only tls,hsts
  sentinel scan https://example.com --skip csp --output report.json

Exit codes:
  0  The scan finished. Findings are results, not errors.
  1  The scan could not finish (page not reachable, a check failed,
     or the report could not be saved).
  2  The command line was wrong.

Only scan systems you own or have explicit permission to test.";

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Scan a target (only systems you own or have explicit permission to test!)
    #[command(after_help = SCAN_HELP)]
    Scan {
        /// Address to scan, e.g. https://example.com
        url: String,

        /// Total time limit for each request, in seconds
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
        timeout: u64,

        /// Also save the result as a JSON report in this file (an existing file is replaced)
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Run only these checks (comma separated), e.g. --only tls,hsts
        #[arg(
            long,
            value_delimiter = ',',
            value_name = "CHECKS",
            conflicts_with = "skip"
        )]
        only: Vec<String>,

        /// Run every check except these (comma separated), e.g. --skip csp
        #[arg(long, value_delimiter = ',', value_name = "CHECKS")]
        skip: Vec<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{checks, config::settings::ScanSettings};

    #[test]
    fn scan_help_lists_every_check() {
        for check in checks::registry(&ScanSettings::default()) {
            assert!(
                SCAN_HELP.contains(&format!("  {} ", check.name())),
                "check '{}' is missing from SCAN_HELP",
                check.name()
            );
        }
    }
}
