use async_trait::async_trait;

use crate::core::{
    check::Check,
    context::{HttpResponse, ScanContext},
    error::SentinelError,
    finding::{Finding, Severity},
};

/// A check that looks at one security header.
/// To add a header: write an `analyze` function and add one line to `all()`.
pub struct HeaderCheck {
    name: &'static str,
    analyze: fn(&HttpResponse) -> Vec<Finding>,
}

#[async_trait]
impl Check for HeaderCheck {
    fn name(&self) -> &'static str {
        self.name
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
        Ok((self.analyze)(ctx.page()?))
    }
}

pub fn all() -> Vec<Box<dyn Check>> {
    let checks = [
        HeaderCheck {
            name: "hsts",
            analyze: hsts,
        },
        HeaderCheck {
            name: "csp",
            analyze: csp,
        },
        HeaderCheck {
            name: "x-content-type-options",
            analyze: x_content_type_options,
        },
        HeaderCheck {
            name: "x-frame-options",
            analyze: x_frame_options,
        },
        HeaderCheck {
            name: "referrer-policy",
            analyze: referrer_policy,
        },
        HeaderCheck {
            name: "permissions-policy",
            analyze: permissions_policy,
        },
    ];
    checks
        .into_iter()
        .map(|c| Box::new(c) as Box<dyn Check>)
        .collect()
}

// ---------------------------------------------------------------- helpers

/// Splits a Content-Security-Policy into (directive name, values).
/// Commas are treated like semicolons because repeated headers are joined with ", ".
fn csp_directives(csp: &str) -> Vec<(String, Vec<String>)> {
    csp.split([';', ','])
        .filter_map(|part| {
            let mut words = part.split_whitespace();
            let name = words.next()?.to_ascii_lowercase();
            Some((name, words.map(str::to_string).collect()))
        })
        .collect()
}

fn find_directive<'a>(dirs: &'a [(String, Vec<String>)], name: &str) -> Option<&'a Vec<String>> {
    dirs.iter().find(|(n, _)| n == name).map(|(_, v)| v)
}

// ---------------------------------------------------------------- checks

const HSTS_MIN_MAX_AGE: u64 = 15_552_000; // 180 days

fn hsts(r: &HttpResponse) -> Vec<Finding> {
    let name = "hsts";
    // Browsers ignore HSTS sent over plain HTTP; the https-redirect check covers that case.
    if r.final_url.scheme() != "https" {
        return vec![];
    }

    let Some(value) = r.header("strict-transport-security") else {
        return vec![Finding::new(
            name,
            Severity::Medium,
            "Strict-Transport-Security header is missing",
            "Without HSTS, a browser may first try plain HTTP, which lets someone on the network \
             downgrade or intercept the connection.",
            "Add this header to your HTTPS responses:\n\
             Strict-Transport-Security: max-age=31536000; includeSubDomains\n\
             If some of your subdomains do not support HTTPS yet, start with a short time and\n\
             without includeSubDomains: Strict-Transport-Security: max-age=300",
        )];
    };

    let max_age = value.split(';').find_map(|d| {
        d.trim()
            .to_ascii_lowercase()
            .strip_prefix("max-age=")
            .map(|v| v.trim_matches('"').parse::<u64>())
    });

    match max_age {
        Some(Ok(secs)) if secs >= HSTS_MIN_MAX_AGE => vec![],
        Some(Ok(secs)) => vec![Finding::new(
            name,
            Severity::Low,
            format!("HSTS max-age is short ({secs} seconds)"),
            "Browsers only remember to use HTTPS for that long, so the protection runs out quickly.",
            "Use at least 6 months, ideally one year:\n\
             Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )],
        _ => vec![Finding::new(
            name,
            Severity::Medium,
            "HSTS header has no valid max-age",
            format!("The header value \"{value}\" is ignored by browsers, so it gives no protection."),
            "Set a valid max-age:\n\
             Strict-Transport-Security: max-age=31536000; includeSubDomains",
        )],
    }
}

fn csp(r: &HttpResponse) -> Vec<Finding> {
    let name = "csp";
    let Some(value) = r.header("content-security-policy") else {
        if r.header("content-security-policy-report-only").is_some() {
            return vec![Finding::new(
                name,
                Severity::Low,
                "Content-Security-Policy is report-only (not enforced)",
                "A report-only policy only sends reports; the browser still allows everything.",
                "When the reports look clean, switch to enforcing it:\n\
                 Content-Security-Policy: <your policy>",
            )];
        }
        return vec![Finding::new(
            name,
            Severity::Medium,
            "Content-Security-Policy header is missing",
            "CSP tells the browser which scripts and resources it may load. Without it, \
             an injected script (XSS) runs without any limit.",
            "Start strict and loosen only where needed:\n\
             Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'",
        )];
    };

    let dirs = csp_directives(value);
    // script-src falls back to default-src when it is not set.
    let Some(scripts) =
        find_directive(&dirs, "script-src").or_else(|| find_directive(&dirs, "default-src"))
    else {
        return vec![Finding::new(
            name,
            Severity::Low,
            "Content-Security-Policy does not restrict scripts",
            "The policy has neither script-src nor default-src, so scripts can load from anywhere.",
            "Add a script rule, for example:\n\
             Content-Security-Policy: default-src 'self'; object-src 'none'",
        )];
    };

    // With a nonce, hash or 'strict-dynamic', browsers ignore 'unsafe-inline' (not a real weakness).
    let neutralized = scripts.iter().any(|t| {
        let t = t.to_ascii_lowercase();
        t == "'strict-dynamic'" || t.starts_with("'nonce-") || t.starts_with("'sha")
    });

    let mut weak: Vec<&str> = Vec::new();
    for token in scripts {
        let lower = token.to_ascii_lowercase();
        if lower == "'unsafe-eval'" || (lower == "'unsafe-inline'" && !neutralized) {
            weak.push(token);
        }
    }

    if weak.is_empty() {
        return vec![];
    }
    vec![Finding::new(
        name,
        Severity::Medium,
        format!("Content-Security-Policy allows risky script sources ({})", weak.join(", ")),
        "These keywords let injected inline or eval'd code run, which cancels most of CSP's protection.",
        "Remove them and use nonces or hashes for the scripts you need:\n\
         Content-Security-Policy: script-src 'self' 'nonce-<random value per response>'",
    )]
}

fn x_content_type_options(r: &HttpResponse) -> Vec<Finding> {
    let name = "x-content-type-options";
    match r.header("x-content-type-options") {
        Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => vec![],
        Some(v) => vec![Finding::new(
            name,
            Severity::Low,
            format!("X-Content-Type-Options has an unexpected value (\"{v}\")"),
            "Only \"nosniff\" is valid; any other value is ignored by browsers.",
            "X-Content-Type-Options: nosniff",
        )],
        None => vec![Finding::new(
            name,
            Severity::Low,
            "X-Content-Type-Options header is missing",
            "Browsers may guess a file's type and treat, for example, an uploaded text file as a script.",
            "X-Content-Type-Options: nosniff",
        )],
    }
}

fn x_frame_options(r: &HttpResponse) -> Vec<Finding> {
    let name = "x-frame-options";

    // CSP's frame-ancestors does the same job and is the modern way.
    let has_frame_ancestors = r
        .header("content-security-policy")
        .map(|v| find_directive(&csp_directives(v), "frame-ancestors").is_some())
        .unwrap_or(false);

    match r.header("x-frame-options") {
        Some(v) if matches!(v.trim().to_ascii_uppercase().as_str(), "DENY" | "SAMEORIGIN") => vec![],
        Some(v) => vec![Finding::new(
            name,
            Severity::Low,
            format!("X-Frame-Options has an unsupported value (\"{v}\")"),
            "Only DENY and SAMEORIGIN work; other values (like ALLOW-FROM) are ignored by browsers.",
            "X-Frame-Options: DENY\n\
             (or use CSP: frame-ancestors 'none')",
        )],
        None if has_frame_ancestors => vec![],
        None => vec![Finding::new(
            name,
            Severity::Low,
            "Clickjacking protection is missing (no X-Frame-Options or frame-ancestors)",
            "Another site can load your page in a hidden frame and trick visitors into clicking things on it.",
            "X-Frame-Options: DENY\n\
             (or use CSP: frame-ancestors 'none')",
        )],
    }
}

fn referrer_policy(r: &HttpResponse) -> Vec<Finding> {
    let name = "referrer-policy";
    let Some(value) = r.header("referrer-policy") else {
        return vec![Finding::new(
            name,
            Severity::Low,
            "Referrer-Policy header is missing",
            "Modern browsers pick a reasonable default, but older ones may send the full page \
             address (including private parts) to other sites.",
            "Referrer-Policy: strict-origin-when-cross-origin",
        )];
    };

    // When several values are listed, the last one the browser understands wins.
    let last = value
        .rsplit(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if last == "unsafe-url" || last == "no-referrer-when-downgrade" {
        return vec![Finding::new(
            name,
            Severity::Low,
            format!("Referrer-Policy \"{last}\" leaks full page addresses"),
            "Other sites receive the full URL, including paths and query strings, which can hold private data.",
            "Referrer-Policy: strict-origin-when-cross-origin",
        )];
    }
    vec![]
}

fn permissions_policy(r: &HttpResponse) -> Vec<Finding> {
    if r.header("permissions-policy").is_some() {
        return vec![];
    }
    vec![Finding::new(
        "permissions-policy",
        Severity::Info,
        "Permissions-Policy header is missing",
        "It lets you switch off powerful browser features (camera, microphone, location) \
         that your site does not use, so injected code cannot use them either.",
        "Permissions-Policy: camera=(), microphone=(), geolocation=()",
    )]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use url::Url;

    fn resp(url: &str, headers: &[(&str, &str)]) -> HttpResponse {
        HttpResponse {
            final_url: Url::parse(url).unwrap(),
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
            redirects: vec![],
            stopped_redirect: None,
        }
    }

    fn https(headers: &[(&str, &str)]) -> HttpResponse {
        resp("https://example.com/", headers)
    }

    #[test]
    fn hsts_cases() {
        assert_eq!(hsts(&https(&[]))[0].severity, Severity::Medium);
        assert!(hsts(&https(&[(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains"
        )]))
        .is_empty());
        assert_eq!(
            hsts(&https(&[("strict-transport-security", "max-age=300")]))[0].severity,
            Severity::Low
        );
        assert_eq!(
            hsts(&https(&[(
                "strict-transport-security",
                "includeSubDomains"
            )]))[0]
                .severity,
            Severity::Medium
        );
        assert_eq!(
            hsts(&https(&[("strict-transport-security", "max-age=abc")]))[0].severity,
            Severity::Medium
        );
        // Over plain HTTP the header means nothing, so this check stays quiet.
        assert!(hsts(&resp("http://example.com/", &[])).is_empty());
    }

    #[test]
    fn csp_cases() {
        assert_eq!(csp(&https(&[]))[0].severity, Severity::Medium);
        assert_eq!(
            csp(&https(&[(
                "content-security-policy-report-only",
                "default-src 'self'"
            )]))[0]
                .severity,
            Severity::Low
        );
        assert!(csp(&https(&[(
            "content-security-policy",
            "default-src 'self'; object-src 'none'"
        )]))
        .is_empty());
        assert_eq!(
            csp(&https(&[(
                "content-security-policy",
                "script-src 'self' 'unsafe-inline'"
            )]))[0]
                .severity,
            Severity::Medium
        );
        assert_eq!(
            csp(&https(&[(
                "content-security-policy",
                "default-src 'self' 'unsafe-eval'"
            )]))[0]
                .severity,
            Severity::Medium
        );
        assert_eq!(
            csp(&https(&[("content-security-policy", "img-src 'self'")]))[0].severity,
            Severity::Low
        );
    }

    #[test]
    fn csp_unsafe_inline_with_nonce_is_not_flagged() {
        let h = [(
            "content-security-policy",
            "script-src 'nonce-abc' 'unsafe-inline'",
        )];
        assert!(csp(&https(&h)).is_empty());
    }

    #[test]
    fn nosniff_cases() {
        assert_eq!(x_content_type_options(&https(&[])).len(), 1);
        assert!(
            x_content_type_options(&https(&[("x-content-type-options", "NoSniff")])).is_empty()
        );
        assert_eq!(
            x_content_type_options(&https(&[("x-content-type-options", "yes")])).len(),
            1
        );
    }

    #[test]
    fn frame_options_cases() {
        assert_eq!(x_frame_options(&https(&[])).len(), 1);
        assert!(x_frame_options(&https(&[("x-frame-options", "sameorigin")])).is_empty());
        assert_eq!(
            x_frame_options(&https(&[("x-frame-options", "ALLOW-FROM https://a.test")])).len(),
            1
        );
        // frame-ancestors in CSP is an accepted replacement.
        assert!(x_frame_options(&https(&[(
            "content-security-policy",
            "frame-ancestors 'none'"
        )]))
        .is_empty());
    }

    #[test]
    fn referrer_cases() {
        assert_eq!(referrer_policy(&https(&[])).len(), 1);
        assert!(referrer_policy(&https(&[(
            "referrer-policy",
            "strict-origin-when-cross-origin"
        )]))
        .is_empty());
        assert_eq!(
            referrer_policy(&https(&[("referrer-policy", "unsafe-url")])).len(),
            1
        );
        // Last value wins, so a safe fallback after a weak value is fine.
        assert!(
            referrer_policy(&https(&[("referrer-policy", "unsafe-url, no-referrer")])).is_empty()
        );
    }

    #[test]
    fn permissions_cases() {
        assert_eq!(permissions_policy(&https(&[]))[0].severity, Severity::Info);
        assert!(permissions_policy(&https(&[("permissions-policy", "camera=()")])).is_empty());
    }
}
