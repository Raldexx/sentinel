use async_trait::async_trait;
use tokio::time::sleep;
use tracing::debug;
use url::Url;

use crate::config::settings::ScanSettings;
use crate::core::{
    check::Check,
    context::{HttpResponse, ScanContext},
    error::SentinelError,
    finding::{Finding, Severity},
    target::{redact_url, Target},
};
use crate::http::client::HttpClient;

pub fn all(settings: &ScanSettings) -> Vec<Box<dyn Check>> {
    vec![Box::new(HttpsRedirect::new(settings)), Box::new(HttpStatus)]
}

/// Does plain HTTP lead to HTTPS, and does HTTPS ever fall back to HTTP?
///
/// When the target is an `https://` address, the plain `http://` address of the
/// same host is tried as well, because that is where visitors who type the bare
/// domain end up. (For an `http://` target the scan itself already is that test.)
pub struct HttpsRedirect {
    settings: ScanSettings,
}

impl HttpsRedirect {
    pub fn new(settings: &ScanSettings) -> Self {
        Self {
            settings: settings.clone(),
        }
    }

    /// Requests the plain-HTTP address and judges where it leads.
    /// If nothing answers there (port 80 closed), the host only speaks HTTPS: nothing to report.
    async fn probe_plain_http(&self, url: &Url) -> Vec<Finding> {
        // One more request to the host, so the same polite pause applies.
        sleep(self.settings.min_request_interval).await;
        let Ok(target) = Target::parse(url.as_str()) else {
            return Vec::new();
        };
        let mut client = match HttpClient::new(self.settings.clone()) {
            Ok(client) => client,
            Err(e) => {
                debug!(error = %e, "could not prepare the plain-HTTP probe");
                return Vec::new();
            }
        };
        match client.fetch(&target).await {
            Ok(response) => analyze_redirects(&target, &response),
            Err(e) => {
                debug!(error = %e, "plain HTTP not reachable, treated as HTTPS-only");
                Vec::new()
            }
        }
    }
}

#[async_trait]
impl Check for HttpsRedirect {
    fn name(&self) -> &'static str {
        "https-redirect"
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
        let mut findings = analyze_redirects(&ctx.target, ctx.page()?);
        if let Some(url) = plain_http_url(&ctx.target) {
            findings.extend(self.probe_plain_http(&url).await);
        }
        Ok(findings)
    }
}

/// `https://example.com/any/path?x=1` -> `http://example.com/`.
/// Only for the default HTTPS port: with a custom port (https://host:8443) there
/// is no way to know which plain-HTTP port belongs to it.
fn plain_http_url(target: &Target) -> Option<Url> {
    let mut url = target.url.clone();
    if url.scheme() != "https" || url.port().is_some() {
        return None;
    }
    url.set_scheme("http").ok()?;
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

/// Did the server answer with an error?
pub struct HttpStatus;

#[async_trait]
impl Check for HttpStatus {
    fn name(&self) -> &'static str {
        "http-status"
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
        Ok(analyze_status(ctx.page()?))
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
                redact_url(&hop.from),
                redact_url(&hop.to)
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

    if let Some(next) = r.stopped_redirect.as_ref().map(redact_url) {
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
    fn plain_http_address_is_built_from_the_host_only() {
        let t = |s: &str| Target::parse(s).unwrap();
        assert_eq!(
            plain_http_url(&t("https://example.com/a/b?token=1#x"))
                .unwrap()
                .as_str(),
            "http://example.com/"
        );
        // Not for http targets (the scan already is that request) or custom ports.
        assert!(plain_http_url(&t("http://example.com")).is_none());
        assert!(plain_http_url(&t("https://example.com:8443")).is_none());
    }

    /// A tiny web server that answers every request with `reply`.
    async fn serve(reply: &'static str) -> Url {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket.write_all(reply.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        u(&format!("http://127.0.0.1:{port}/"))
    }

    fn check() -> HttpsRedirect {
        HttpsRedirect::new(&ScanSettings {
            // Generous: Windows needs about 2 seconds to report a refused connection.
            timeout: std::time::Duration::from_secs(10),
            connect_timeout: std::time::Duration::from_secs(10),
            max_redirects: 3,
            min_request_interval: std::time::Duration::ZERO,
        })
    }

    #[tokio::test]
    async fn plain_http_that_serves_the_site_is_high() {
        let url = serve("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        let findings = check().probe_plain_http(&url).await;
        assert_eq!(findings.len(), 1, "got {findings:#?}");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].title.contains("Plain HTTP is not redirected"));
    }

    #[tokio::test]
    async fn plain_http_that_redirects_to_https_is_fine() {
        let url = serve(
            "HTTP/1.1 301 Moved Permanently\r\nLocation: https://other.invalid/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let findings = check().probe_plain_http(&url).await;
        assert!(
            findings.iter().all(|f| f.severity != Severity::High),
            "got {findings:#?}"
        );
    }

    #[tokio::test]
    async fn closed_plain_http_port_means_https_only_and_is_not_a_finding() {
        use tokio::net::TcpListener;
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let findings = check()
            .probe_plain_http(&u(&format!("http://127.0.0.1:{port}/")))
            .await;
        assert!(findings.is_empty(), "got {findings:#?}");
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
