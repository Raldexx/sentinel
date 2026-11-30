use tracing::info;

use crate::checks;
use crate::cli::{Cli, Commands};
use crate::core::{engine::Engine, error::SentinelError, finding::Target};

pub fn run(cli: Cli) -> Result<(), SentinelError> {
    match cli.command {
        Commands::Scan { url } => scan(url),
    }
}

fn scan(url: String) -> Result<(), SentinelError> {
    let target = Target::parse(&url)?;
    info!(target = %target.url, "tarama başlıyor");

    let engine = Engine::new(checks::default_checks());
    let findings = engine.run(&target)?;

    println!(
        "Sentinel v{} - Know Your Security.",
        env!("CARGO_PKG_VERSION")
    );
    println!("Hedef: {}", target.url);
    println!("Çalışan kontrol sayısı: {}", engine.check_count());
    println!();

    if findings.is_empty() {
        println!("Bulgu yok.");
    }
    for f in &findings {
        println!("[{}] {}  ({})", f.severity, f.title, f.check);
        println!("  Neden önemli : {}", f.why);
        println!("  Nasıl düzelir: {}", f.fix);
        println!();
    }
    Ok(())
}
