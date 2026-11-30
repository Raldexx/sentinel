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
    /// Bir hedefi tara (yalnızca sahibi olduğun veya izin aldığın sistemler!)
    Scan {
        /// Taranacak adres, örn. https://example.com
        url: String,
    },
}
