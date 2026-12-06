use std::collections::HashMap;
use std::time::Instant;

use reqwest::header::{HeaderMap, LOCATION};
use reqwest::redirect::Policy;
use tokio::time::sleep;
use tracing::debug;
use url::Url;

use crate::config::settings::ScanSettings;
use crate::core::{
    context::{HttpResponse, RedirectHop},
    error::SentinelError,
    target::{redact_url, Target},
};

/// A polite HTTP client: short timeouts, limited redirects, and a pause
/// between requests (rate limiting).
pub struct HttpClient {
    client: reqwest::Client,
    settings: ScanSettings,
    last_request: Option<Instant>,
}

impl HttpClient {
    pub fn new(settings: ScanSettings) -> Result<Self, SentinelError> {
        let client = reqwest::Client::builder()
            // We follow redirects ourselves, so we can record and judge every step.
            .redirect(Policy::none())
            .timeout(settings.timeout)
            .connect_timeout(settings.connect_timeout)
            .user_agent(concat!("Sentinel/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| SentinelError::RequestFailed {
                url: "(client setup)".to_string(),
                reason: error_chain(&e),
            })?;

        Ok(Self {
            client,
            settings,
            last_request: None,
        })
    }

    /// Sends a GET request and follows redirects that stay on the same site.
    /// Redirects to a different host are NOT followed: the user authorized
    /// the host they typed, not whatever it points to.
    pub async fn fetch(&mut self, target: &Target) -> Result<HttpResponse, SentinelError> {
        let mut current = target.url.clone();
        let mut redirects: Vec<RedirectHop> = Vec::new();

        loop {
            self.throttle().await;
            debug!(url = %redact_url(&current), "sending request");

            let response = self
                .client
                .get(current.clone())
                .send()
                .await
                .map_err(|e| self.map_error(&current, e))?;

            let status = response.status();
            let headers = collect_headers(response.headers());

            let next = if status.is_redirection() {
                redirect_target(&current, response.headers())?
            } else {
                None
            };

            let Some(next) = next else {
                return Ok(HttpResponse {
                    final_url: current,
                    status: status.as_u16(),
                    headers,
                    redirects,
                    stopped_redirect: None,
                });
            };

            if !same_site(&current, &next) {
                debug!(from = %current, to = %next, "not following redirect to another host");
                return Ok(HttpResponse {
                    final_url: current,
                    status: status.as_u16(),
                    headers,
                    redirects,
                    stopped_redirect: Some(next),
                });
            }

            if redirects.len() >= self.settings.max_redirects {
                return Err(SentinelError::TooManyRedirects {
                    max: self.settings.max_redirects,
                });
            }

            redirects.push(RedirectHop {
                from: current.clone(),
                status: status.as_u16(),
                to: next.clone(),
            });
            current = next;
        }
    }

    /// Waits if the previous request was too recent.
    async fn throttle(&mut self) {
        if let Some(last) = self.last_request {
            let elapsed = last.elapsed();
            if elapsed < self.settings.min_request_interval {
                sleep(self.settings.min_request_interval - elapsed).await;
            }
        }
        self.last_request = Some(Instant::now());
    }

    fn map_error(&self, url: &Url, e: reqwest::Error) -> SentinelError {
        // The address is shown in redacted form; reqwest would repeat it in full
        // (query values included) inside its own message, so it is removed there.
        let url = redact_url(url);
        let e = e.without_url();
        if e.is_timeout() {
            let connecting = e.is_connect();
            let limit = if connecting {
                self.settings.connect_timeout
            } else {
                self.settings.timeout
            };
            SentinelError::Timeout {
                url,
                seconds: limit.as_secs(),
                connecting,
            }
        } else if e.is_connect() {
            SentinelError::ConnectionFailed {
                url,
                reason: root_cause(&e),
            }
        } else {
            SentinelError::RequestFailed {
                url,
                reason: error_chain(&e),
            }
        }
    }
}

/// Turns "outer error" + its causes into one readable line.
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Only the deepest cause, for example "invalid peer certificate: UnknownIssuer".
/// The layers above it ("error sending request for url ...: client error (Connect)")
/// only repeat the address and add nothing a reader can act on.
fn root_cause(e: &dyn std::error::Error) -> String {
    let mut deepest = e;
    while let Some(cause) = deepest.source() {
        deepest = cause;
    }
    deepest.to_string()
}

/// Lower-case names; repeated headers are joined with ", ".
fn collect_headers(headers: &HeaderMap) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for (name, value) in headers {
        let value = String::from_utf8_lossy(value.as_bytes()).to_string();
        match map.get_mut(name.as_str()) {
            Some(existing) => {
                existing.push_str(", ");
                existing.push_str(&value);
            }
            None => {
                map.insert(name.as_str().to_string(), value);
            }
        }
    }
    map
}

/// Where a redirect response points, if it says so.
fn redirect_target(current: &Url, headers: &HeaderMap) -> Result<Option<Url>, SentinelError> {
    let Some(value) = headers.get(LOCATION) else {
        return Ok(None);
    };
    let invalid = |location: &str, reason: &str| SentinelError::InvalidRedirect {
        from: current.to_string(),
        location: location.to_string(),
        reason: reason.to_string(),
    };

    let location = value
        .to_str()
        .map_err(|_| invalid("(unreadable)", "Location header is not valid text"))?;
    let next = current
        .join(location)
        .map_err(|e| invalid(location, &e.to_string()))?;

    if next.scheme() != "http" && next.scheme() != "https" {
        return Err(invalid(
            location,
            "only http and https redirects are supported",
        ));
    }
    Ok(Some(next))
}

/// Same host, ignoring a leading "www." (so example.com <-> www.example.com is fine).
fn same_site(a: &Url, b: &Url) -> bool {
    fn bare(u: &Url) -> &str {
        let host = u.host_str().unwrap_or("");
        host.strip_prefix("www.").unwrap_or(host)
    }
    bare(a) == bare(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// An error with a cause, like the layered errors reqwest produces.
    #[derive(Debug)]
    struct Layer(&'static str, Option<Box<dyn std::error::Error>>);
    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.0)
        }
    }
    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref()
        }
    }

    #[test]
    fn connection_errors_show_only_the_deepest_cause() {
        let inner = Layer("invalid peer certificate: UnknownIssuer", None);
        let middle = Layer("client error (Connect)", Some(Box::new(inner)));
        let outer = Layer(
            "error sending request for url (https://a.test/)",
            Some(Box::new(middle)),
        );
        assert_eq!(
            root_cause(&outer),
            "invalid peer certificate: UnknownIssuer"
        );
        // The full chain is still available where it is wanted.
        assert!(error_chain(&outer).contains("client error (Connect)"));
        // An error without a cause is shown as it is.
        assert_eq!(root_cause(&Layer("plain", None)), "plain");
    }

    /// Starts a tiny local server on a free port.
    /// `respond(request_number, port)` returns the raw HTTP answer,
    /// or None to accept the connection and never answer (for timeout tests).
    async fn spawn_server<F>(respond: F) -> (u16, Arc<AtomicUsize>)
    where
        F: Fn(usize, u16) -> Option<String> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let n = seen.fetch_add(1, Ordering::SeqCst);
                let reply = respond(n, port);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = socket.read(&mut buf).await;
                    match reply {
                        Some(text) => {
                            let _ = socket.write_all(text.as_bytes()).await;
                            let _ = socket.shutdown().await;
                        }
                        None => sleep(Duration::from_secs(30)).await,
                    }
                });
            }
        });
        (port, count)
    }

    fn raw(status_line: &str, extra_headers: &str) -> String {
        format!("HTTP/1.1 {status_line}\r\n{extra_headers}Content-Length: 0\r\nConnection: close\r\n\r\n")
    }

    fn fast_settings() -> ScanSettings {
        ScanSettings {
            timeout: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(1),
            max_redirects: 3,
            min_request_interval: Duration::ZERO,
        }
    }

    fn target(port: u16, path: &str) -> Target {
        Target::parse(&format!("http://127.0.0.1:{port}{path}")).unwrap()
    }

    #[tokio::test]
    async fn returns_status_and_lowercase_headers() {
        let (port, _) = spawn_server(|_, _| Some(raw("200 OK", "X-Frame-Options: DENY\r\n"))).await;
        let mut client = HttpClient::new(fast_settings()).unwrap();
        let r = client.fetch(&target(port, "/")).await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header("X-Frame-Options"), Some("DENY"));
        assert!(r.redirects.is_empty());
    }

    #[tokio::test]
    async fn follows_redirects_on_the_same_host() {
        let (port, count) = spawn_server(|n, port| {
            Some(if n == 0 {
                raw(
                    "301 Moved Permanently",
                    &format!("Location: http://127.0.0.1:{port}/b\r\n"),
                )
            } else {
                raw("200 OK", "")
            })
        })
        .await;
        let mut client = HttpClient::new(fast_settings()).unwrap();
        let r = client.fetch(&target(port, "/a")).await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.final_url.path(), "/b");
        assert_eq!(r.redirects.len(), 1);
        assert_eq!(r.redirects[0].status, 301);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn does_not_follow_redirects_to_another_host() {
        let (port, count) =
            spawn_server(|_, _| Some(raw("302 Found", "Location: http://other.example/\r\n")))
                .await;
        let mut client = HttpClient::new(fast_settings()).unwrap();
        let r = client.fetch(&target(port, "/")).await.unwrap();
        assert_eq!(r.status, 302);
        assert_eq!(
            r.stopped_redirect.unwrap().host_str(),
            Some("other.example")
        );
        assert_eq!(
            count.load(Ordering::SeqCst),
            1,
            "must not contact the other host"
        );
    }

    #[tokio::test]
    async fn redirect_loop_hits_the_limit() {
        let (port, _) = spawn_server(|_, port| {
            Some(raw(
                "302 Found",
                &format!("Location: http://127.0.0.1:{port}/loop\r\n"),
            ))
        })
        .await;
        let mut client = HttpClient::new(fast_settings()).unwrap();
        let err = client.fetch(&target(port, "/")).await.unwrap_err();
        assert!(matches!(err, SentinelError::TooManyRedirects { max: 3 }));
    }

    #[tokio::test]
    async fn silent_server_causes_a_timeout_error() {
        let (port, _) = spawn_server(|_, _| None).await;
        let mut client = HttpClient::new(fast_settings()).unwrap();
        let err = client.fetch(&target(port, "/")).await.unwrap_err();
        assert!(matches!(err, SentinelError::Timeout { .. }), "got {err:?}");
    }

    #[tokio::test]
    async fn closed_port_causes_a_connection_error() {
        // Grab a free port, then close it so nothing is listening.
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // Windows takes about 2 seconds to report a refused connection (it retries
        // first), so this test needs a timeout well above that.
        let patient = ScanSettings {
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            ..fast_settings()
        };
        let mut client = HttpClient::new(patient).unwrap();
        let err = client.fetch(&target(port, "/")).await.unwrap_err();
        assert!(
            matches!(err, SentinelError::ConnectionFailed { .. }),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn waits_between_requests() {
        let (port, _) = spawn_server(|n, port| {
            Some(if n == 0 {
                raw(
                    "301 Moved Permanently",
                    &format!("Location: http://127.0.0.1:{port}/b\r\n"),
                )
            } else {
                raw("200 OK", "")
            })
        })
        .await;
        let settings = ScanSettings {
            min_request_interval: Duration::from_millis(300),
            ..fast_settings()
        };
        let mut client = HttpClient::new(settings).unwrap();
        let started = Instant::now();
        client.fetch(&target(port, "/a")).await.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(300));
    }

    #[test]
    fn www_counts_as_the_same_site() {
        let a = Url::parse("http://example.com/").unwrap();
        let b = Url::parse("https://www.example.com/x").unwrap();
        let c = Url::parse("https://evil.example.net/").unwrap();
        assert!(same_site(&a, &b));
        assert!(!same_site(&a, &c));
    }
}
