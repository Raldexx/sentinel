pub mod commands;

use clap::{Parser, Subcommand};

/// Sentinel - Know Your Security.
#[derive(Parser, Debug)]
#[command(name = "sentinel", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Scan a target (only systems you own or have explicit permission to test!)
    Scan {
        /// Address to scan, e.g. https://example.com
        url: String,

        /// Total time limit for each request, in seconds
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=120))]
        timeout: u64,
    },
}
