use owo_colors::{OwoColorize, Stream};

use crate::core::{
    context::ScanContext,
    engine::{CheckResult, Status},
    finding::Severity,
};
use crate::reports::summary::{sorted_findings, Summary};

const WHY_LABEL: &str = "  Why it matters: ";
const FIX_LABEL: &str = "  How to fix:     ";

pub fn print(ctx: &ScanContext, results: &[CheckResult]) {
    println!(
        "{}",
        bold(&format!(
            "Sentinel v{} - Know Your Security.",
            env!("CARGO_PKG_VERSION")
        ))
    );
    println!();
    println!("Target:    {}", ctx.target.url);
    match &ctx.response {
        Some(r) => {
            println!("Response:  HTTP {} from {}", r.status, r.final_url);

            if !r.redirects.is_empty() || r.stopped_redirect.is_some() {
                println!("Redirects:");
                for hop in &r.redirects {
                    println!("  {}  {} -> {}", hop.status, hop.from, hop.to);
                }
                if let Some(next) = &r.stopped_redirect {
                    println!(
                        "  {}  {} -> {} (different host, not followed)",
                        r.status, r.final_url, next
                    );
                }
            }
        }
        None => println!("Response:  the page could not be loaded"),
    }
    println!();

    print_results(results);
}

/// Findings, the list of checks, and the summary.
fn print_results(results: &[CheckResult]) {
    // Most serious first.
    let findings = sorted_findings(results);

    let all_ran = results.iter().all(|c| c.status == Status::Ran);
    if findings.is_empty() {
        if all_ran {
            println!("{}", green("No findings. All checks passed."));
        } else {
            println!("No findings in the checks that ran.");
        }
        println!();
    } else {
        println!("{}", bold(&format!("Findings ({}):", findings.len())));
        println!();
        for f in &findings {
            println!(
                "{} {}  ({})",
                severity_label(f.severity),
                f.title,
                dim(&f.check)
            );
            print_field(WHY_LABEL, &f.why);
            print_field(FIX_LABEL, &f.fix);
            println!();
        }
    }

    println!("{}", bold("Checks:"));
    for c in results {
        match &c.status {
            Status::Ran if c.findings.is_empty() => println!("  {} {}", label("PASS", green), c.check),
            Status::Ran => {
                let n = c.findings.len();
                let word = if n == 1 { "finding" } else { "findings" };
                println!("  {} {} ({n} {word})", label("FAIL", red), c.check);
            }
            Status::Skipped(reason) => {
                println!("  {} {} ({reason})", label("SKIP", dim), c.check)
            }
            Status::Failed(reason) => {
                println!("  {} {} ({reason})", label("ERROR", red), c.check)
            }
        }
    }
    println!();

    let summary = Summary::from_findings(&findings);
    println!(
        "Summary: {} high, {} medium, {} low, {} info",
        summary.high, summary.medium, summary.low, summary.info
    );
}

/// Prints "label text", indenting extra lines so they line up under the text.
fn print_field(label: &str, text: &str) {
    let pad = " ".repeat(label.len());
    let mut lines = text.lines();
    if let Some(first) = lines.next() {
        println!("{label}{first}");
    }
    for line in lines {
        println!("{pad}{line}");
    }
}

fn severity_label(sev: Severity) -> String {
    let label = format!("[{sev}]");
    let out = label.if_supports_color(Stream::Stdout, |t| match sev {
        Severity::High => t.red().bold().to_string(),
        Severity::Medium => t.yellow().bold().to_string(),
        Severity::Low => t.blue().bold().to_string(),
        Severity::Info => t.dimmed().to_string(),
    });
    out.to_string()
}

/// A status word, colored and padded to the same width so the check names line up.
fn label(word: &str, color: fn(&str) -> String) -> String {
    format!("{}{}", color(word), " ".repeat(5 - word.len()))
}

fn bold(s: &str) -> String {
    s.if_supports_color(Stream::Stdout, |t| t.bold())
        .to_string()
}

fn dim(s: &str) -> String {
    s.if_supports_color(Stream::Stdout, |t| t.dimmed())
        .to_string()
}

fn green(s: &str) -> String {
    s.if_supports_color(Stream::Stdout, |t| t.green())
        .to_string()
}

fn red(s: &str) -> String {
    s.if_supports_color(Stream::Stdout, |t| t.red()).to_string()
}
