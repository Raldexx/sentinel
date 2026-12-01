mod checks;
mod cli;
mod config;
mod core;
mod http;
mod reports;

use std::process::ExitCode;

use clap::Parser;
use tracing_subscriber::EnvFilter;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Older Windows consoles need this switched on before colors work.
    #[cfg(windows)]
    let _ = enable_ansi_support::enable_ansi_support();

    let args = cli::Cli::parse();

    // Logs: "warn" by default (the TLS verifier repeats errors we already print). For details: RUST_LOG=debug sentinel scan ...
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("warn,rustls_platform_verifier=off"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    match cli::commands::run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
