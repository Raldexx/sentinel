use owo_colors::{OwoColorize, Stream};

use crate::core::{
    context::ScanContext,
    engine::CheckResult,
    finding::{Finding, Severity},
};

const WHY_LABEL: &str = "  Why it matters: ";
const FIX_LABEL: &str = "  How to fix:     ";

pub fn print(ctx: &ScanContext, results: &[CheckResult]) {
    let r = &ctx.response;

    println!(
        "{}",
        bold(&format!(
            "Sentinel v{} - Know Your Security.",
            env!("CARGO_PKG_VERSION")
        ))
    );
    println!();
    println!("Target:    {}", ctx.target.url);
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
    println!();

    print_results(results);
}

/// Findings, the list of checks that ran, and the summary.
/// Split from `print` so the CLI can show it without a page response
/// (when only the TLS check could run).
pub fn print_results(results: &[CheckResult]) {
    // Most serious first.
    let mut findings: Vec<&Finding> = results.iter().flat_map(|c| &c.findings).collect();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));

    if findings.is_empty() {
        println!("{}", green("No findings. All checks passed."));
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

    println!("{}", bold("Checks run:"));
    for c in results {
        if c.findings.is_empty() {
            println!("  {}  {}", green("PASS"), c.check);
        } else {
            let n = c.findings.len();
            let word = if n == 1 { "finding" } else { "findings" };
            println!("  {}  {} ({n} {word})", red("FAIL"), c.check);
        }
    }
    println!();

    let count = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
    println!(
        "Summary: {} high, {} medium, {} low, {} info",
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        count(Severity::Info)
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
