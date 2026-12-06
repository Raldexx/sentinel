use owo_colors::OwoColorize;

use crate::core::{
    context::ScanContext,
    engine::{CheckResult, Status},
    finding::Severity,
    target::redact_url,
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
    println!("Target:    {}", redact_url(&ctx.target.url));
    match &ctx.response {
        Some(r) => {
            println!(
                "Response:  HTTP {} from {}",
                r.status,
                redact_url(&r.final_url)
            );

            if !r.redirects.is_empty() || r.stopped_redirect.is_some() {
                println!("Redirects:");
                for hop in &r.redirects {
                    println!(
                        "  {}  {} -> {}",
                        hop.status,
                        redact_url(&hop.from),
                        redact_url(&hop.to)
                    );
                }
                if let Some(next) = &r.stopped_redirect {
                    println!(
                        "  {}  {} -> {} (different host, not followed)",
                        r.status,
                        redact_url(&r.final_url),
                        redact_url(next)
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
            Status::Ran if c.findings.is_empty() => {
                println!("  {} {}", label("PASS", green), c.check)
            }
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
    paint(&label, |t| match sev {
        Severity::High => t.red().bold().to_string(),
        Severity::Medium => t.yellow().bold().to_string(),
        Severity::Low => t.blue().bold().to_string(),
        Severity::Info => t.dimmed().to_string(),
    })
}

/// A status word, colored and padded to the same width so the check names line up.
fn label(word: &str, color: fn(&str) -> String) -> String {
    format!("{}{}", color(word), " ".repeat(5 - word.len()))
}

fn bold(s: &str) -> String {
    paint(s, |t| t.bold().to_string())
}

fn dim(s: &str) -> String {
    paint(s, |t| t.dimmed().to_string())
}

fn green(s: &str) -> String {
    paint(s, |t| t.green().to_string())
}

fn red(s: &str) -> String {
    paint(s, |t| t.red().to_string())
}

/// Applies `style` only when colors are wanted.
fn paint(s: &str, style: impl Fn(&str) -> String) -> String {
    if color_enabled() {
        style(s)
    } else {
        s.to_string()
    }
}

fn color_enabled() -> bool {
    use std::io::IsTerminal;
    let var = |name: &str| std::env::var(name).ok();
    wants_color(
        var("NO_COLOR").as_deref(),
        var("TERM").as_deref(),
        var("FORCE_COLOR").as_deref(),
        std::io::stdout().is_terminal(),
    )
}

/// The usual rules: NO_COLOR (any non-empty value) always turns colors off;
/// FORCE_COLOR turns them on even when piped; otherwise colors are used only
/// on a real terminal that is not "dumb".
fn wants_color(
    no_color: Option<&str>,
    term: Option<&str>,
    force_color: Option<&str>,
    is_terminal: bool,
) -> bool {
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if force_color.is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }
    is_terminal && term != Some("dumb")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_rules() {
        // A normal terminal gets colors.
        assert!(wants_color(None, Some("xterm-256color"), None, true));
        // Piped to a file or another program: no colors.
        assert!(!wants_color(None, Some("xterm"), None, false));
        // A "dumb" terminal cannot show them.
        assert!(!wants_color(None, Some("dumb"), None, true));
        // NO_COLOR wins over everything; an empty value does not count.
        assert!(!wants_color(Some("1"), Some("xterm"), Some("1"), true));
        assert!(wants_color(Some(""), Some("xterm"), None, true));
        // FORCE_COLOR turns colors on when piped, unless it is "0".
        assert!(wants_color(None, None, Some("1"), false));
        assert!(!wants_color(None, None, Some("0"), false));
    }
}
