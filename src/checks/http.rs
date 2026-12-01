use async_trait::async_trait;

use crate::core::{
    check::Check,
    context::{HttpResponse, ScanContext},
    error::SentinelError,
    finding::{Finding, Severity},
    target::Target,
};

pub fn all() -> Vec<Box<dyn Check>> {
    vec![Box::new(HttpsRedirect), Box::new(HttpStatus)]
}

/// Does plain HTTP lead to HTTPS, and does HTTPS ever fall back to HTTP?
pub struct HttpsRedirect;

#[async_trait]
impl Check for HttpsRedirect {
    fn name(&self) -> &'static str {
        "https-redirect"
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
        Ok(analyze_redirects(&ctx.target, &ctx.response))
    }
}

/// Did the server answer with an error?
pub struct HttpStatus;

#[async_trait]
impl Check for HttpStatus {
    fn name(&self) -> &'static str {
        "http-status"
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
        Ok(analyze_status(&ctx.response))
    }
}

fn analyze_redirects(target: &Target, r: &HttpResponse) -> Vec<Finding> {
    let name = "https-redirect";
    let mut out = Vec::new();

    let downgrade = r
        .redirects
        .iter()
        .find(|h| h.from.scheme() == "https" && h.to.scheme() == "http");

    if let Some(hop) = downgrade {
        out.push(Finding::new(
            name,
            Severity::High,
            "HTTPS address redirects back to plain HTTP",
            format!(
                "{} sends visitors to {}. Anything they send after that is not encrypted.",
                hop.from, hop.to
            ),
            "Keep https:// in every redirect target, and never redirect from HTTPS to HTTP.",
        ));
    } else if target.url.scheme() == "http" {
        // Where did the plain-HTTP address end up?
        let reached = r.stopped_redirect.as_ref().unwrap_or(&r.final_url);
        if reached.scheme() != "https" {
            out.push(Finding::new(
                name,
                Severity::High,
                "Plain HTTP is not redirected to HTTPS",
                "Visitors who type or follow an http:// address stay on an unencrypted connection, \
                 so anyone on the network can read or change what they see and send.",
                "Redirect all http:// requests to https://, for example in nginx:\n\
                 return 301 https://$host$request_uri;",
            ));
        }
    }

    if let Some(next) = &r.stopped_redirect {
        out.push(Finding::new(
            name,
            Severity::Info,
            format!("Redirect to a different host was not followed ({next})"),
            "Sentinel only scans the host you gave it, because that is the one you are \
             authorized to test. The result above is the redirect response itself.",
            format!("If you are authorized to test it, scan the other host separately: sentinel scan {next}"),
        ));
    }
    out
}

fn analyze_status(r: &HttpResponse) -> Vec<Finding> {
    let name = "http-status";
    match r.status {
        500..=599 => vec![Finding::new(
            name,
            Severity::Low,
            format!("Server answered with an error (HTTP {})", r.status),
            "Sentinel only saw an error response, so the header results may not match \
             what visitors get on a working page.",
            "Check that the server is healthy, then scan again.",
        )],
        400..=499 => vec![Finding::new(
            name,
            Severity::Info,
            format!("Server answered with HTTP {}", r.status),
            "Error pages often carry different security headers than normal pages, \
             so the header results may not match the rest of the site.",
            "Scan an address that returns a normal page (HTTP 200) for the most accurate result.",
        )],
        _ => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::context::RedirectHop;
    use std::collections::HashMap;
    use url::Url;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn response(final_url: &str, status: u16) -> HttpResponse {
        HttpResponse {
            final_url: u(final_url),
            status,
            headers: HashMap::new(),
            redirects: vec![],
            stopped_redirect: None,
        }
    }

    fn hop(from: &str, to: &str) -> RedirectHop {
        RedirectHop {
            from: u(from),
            status: 301,
            to: u(to),
        }
    }

    #[test]
    fn http_without_redirect_is_high() {
        let target = Target::parse("http://example.com").unwrap();
        let f = analyze_redirects(&target, &response("http://example.com/", 200));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn http_redirected_to_https_is_fine() {
        let target = Target::parse("http://example.com").unwrap();
        let mut r = response("https://example.com/", 200);
        r.redirects
            .push(hop("http://example.com/", "https://example.com/"));
        assert!(analyze_redirects(&target, &r).is_empty());
    }

    #[test]
    fn https_downgrade_is_high() {
        let target = Target::parse("https://example.com").unwrap();
        let mut r = response("http://example.com/", 200);
        r.redirects
            .push(hop("https://example.com/", "http://example.com/"));
        let f = analyze_redirects(&target, &r);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn upgrade_to_another_host_is_not_a_plain_http_problem() {
        let target = Target::parse("http://example.com").unwrap();
        let mut r = response("http://example.com/", 301);
        r.stopped_redirect = Some(u("https://other.example/"));
        let f = analyze_redirects(&target, &r);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
    }

    #[test]
    fn status_codes() {
        assert!(analyze_status(&response("https://a.test/", 200)).is_empty());
        assert_eq!(
            analyze_status(&response("https://a.test/", 404))[0].severity,
            Severity::Info
        );
        assert_eq!(
            analyze_status(&response("https://a.test/", 503))[0].severity,
            Severity::Low
        );
    }
}
