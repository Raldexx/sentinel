//! Integration tests: run the real `sentinel` program against a small fake web
//! server on this machine. Nothing here needs the internet.
//!
//! The tests use `--only` / `--skip` to keep out the TLS check where it is not
//! the point, because it would try port 443 of localhost.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Command, Output},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

// ------------------------------------------------------------ fake web server

/// What the fake server does with a request.
enum Reply {
    /// Send this answer and close the connection.
    Send(String),
    /// Send this much (for example only the headers) and then go silent.
    SendThenHold(String),
    /// Accept the connection and never answer.
    Hold,
}

struct FakeServer {
    port: u16,
    /// Every request that arrived: its path and when it arrived.
    hits: Arc<Mutex<Vec<(String, Instant)>>>,
}

impl FakeServer {
    /// `handler(path, port)` decides the reply to each request.
    fn start(handler: impl Fn(&str, u16) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);

        let seen = hits.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let seen = seen.clone();
                let handler = handler.clone();
                thread::spawn(move || serve(stream, port, &*handler, &seen));
            }
        });
        FakeServer { port, hits }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn paths(&self) -> Vec<String> {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .map(|h| h.0.clone())
            .collect()
    }

    fn times(&self) -> Vec<Instant> {
        self.hits.lock().unwrap().iter().map(|h| h.1).collect()
    }
}

fn serve(
    mut stream: TcpStream,
    port: u16,
    handler: &(dyn Fn(&str, u16) -> Reply + Send + Sync),
    hits: &Mutex<Vec<(String, Instant)>>,
) {
    // Read the request head ("GET /path HTTP/1.1 ... blank line").
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&head);
    let path = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    hits.lock().unwrap().push((path.clone(), Instant::now()));

    match handler(&path, port) {
        Reply::Send(text) => {
            let _ = stream.write_all(text.as_bytes());
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        Reply::SendThenHold(text) => {
            let _ = stream.write_all(text.as_bytes());
            let _ = stream.flush();
            thread::sleep(Duration::from_secs(30));
        }
        Reply::Hold => thread::sleep(Duration::from_secs(30)),
    }
}

fn http_reply(status: &str, headers: &[(&str, &str)]) -> String {
    let mut text = format!("HTTP/1.1 {status}\r\n");
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    text
}

/// A response with all the security headers the header checks look for.
fn secure_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        ),
        ("Content-Security-Policy", "default-src 'self'"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "geolocation=()"),
    ]
}

const HEADER_CHECKS: &str =
    "hsts,csp,x-content-type-options,x-frame-options,referrer-policy,permissions-policy";

// ------------------------------------------------------------ running sentinel

struct Run {
    output: Output,
    took: Duration,
}

impl Run {
    fn code(&self) -> i32 {
        self.output.status.code().unwrap_or(-1)
    }
    fn stdout(&self) -> String {
        String::from_utf8_lossy(&self.output.stdout).to_string()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.output.stderr).to_string()
    }
}

fn sentinel(args: &[&str]) -> Run {
    let started = Instant::now();
    let output = Command::new(env!("CARGO_BIN_EXE_sentinel"))
        .args(args)
        .env("NO_COLOR", "1")
        .env_remove("RUST_LOG")
        .output()
        .expect("could not start sentinel");
    Run {
        output,
        took: started.elapsed(),
    }
}

fn temp_report(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("sentinel-it-{}-{name}.json", std::process::id()))
}

/// A port nothing listens on.
fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

// ---------------------------------------------------------------------- tests

#[test]
fn site_with_all_headers_passes() {
    let server = FakeServer::start(|_, _| Reply::Send(http_reply("200 OK", &secure_headers())));
    let run = sentinel(&["scan", &server.url("/"), "--only", HEADER_CHECKS]);

    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());
    assert!(run.stdout().contains("No findings. All checks passed."));
    assert!(run.stdout().contains("PASS  hsts"));
    assert!(run.stderr().contains("Only scan systems you own"));
}

#[test]
fn missing_headers_are_reported_without_failing_the_scan() {
    let server = FakeServer::start(|_, _| Reply::Send(http_reply("200 OK", &[])));
    let run = sentinel(&["scan", &server.url("/"), "--only", "csp,x-frame-options"]);

    // Findings are results, not errors: the program still exits normally.
    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());
    let out = run.stdout();
    assert!(out.contains("Findings (2):"), "got:\n{out}");
    assert!(out.contains("FAIL  csp (1 finding)"));
    assert!(out.contains("FAIL  x-frame-options (1 finding)"));
    assert!(out.contains("How to fix:"));
}

#[test]
fn plain_http_without_redirect_is_high() {
    let server = FakeServer::start(|_, _| Reply::Send(http_reply("200 OK", &[])));
    let run = sentinel(&["scan", &server.url("/"), "--only", "https-redirect"]);

    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());
    assert!(run.stdout().contains("[HIGH]"), "got:\n{}", run.stdout());
}

#[test]
fn redirect_to_another_host_is_not_followed() {
    let server = FakeServer::start(|_, _| {
        Reply::Send(http_reply(
            "302 Found",
            &[("Location", "http://other.invalid/")],
        ))
    });
    let run = sentinel(&["scan", &server.url("/"), "--only", "http-status"]);

    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());
    assert!(run.stdout().contains("different host, not followed"));
    assert_eq!(server.paths().len(), 1);
}

#[test]
fn redirect_on_the_same_host_is_followed_with_a_pause() {
    let server = FakeServer::start(|path, port| {
        if path == "/a" {
            Reply::Send(http_reply(
                "301 Moved Permanently",
                &[("Location", &format!("http://127.0.0.1:{port}/b"))],
            ))
        } else {
            Reply::Send(http_reply("200 OK", &[]))
        }
    });
    let run = sentinel(&["scan", &server.url("/a"), "--only", "http-status"]);

    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());
    assert_eq!(server.paths(), ["/a", "/b"]);
    // Rate limiting: half a second between requests (a little slack for timers).
    let times = server.times();
    assert!(
        times[1] - times[0] >= Duration::from_millis(450),
        "requests were only {:?} apart",
        times[1] - times[0]
    );
}

#[test]
fn redirect_loop_is_stopped_after_the_limit() {
    let server = FakeServer::start(|_, port| {
        Reply::Send(http_reply(
            "302 Found",
            &[("Location", &format!("http://127.0.0.1:{port}/again"))],
        ))
    });
    let run = sentinel(&["scan", &server.url("/"), "--only", "http-status"]);

    assert_eq!(run.code(), 1);
    assert!(
        run.stderr().contains("too many redirects"),
        "got:\n{}",
        run.stderr()
    );
    // The limit is 5 redirects, so never more than 6 requests.
    assert_eq!(server.paths().len(), 6);
}

#[test]
fn silent_server_ends_with_a_timeout_error() {
    let server = FakeServer::start(|_, _| Reply::Hold);
    let run = sentinel(&["scan", &server.url("/"), "--timeout", "1", "--only", "hsts"]);

    assert_eq!(run.code(), 1);
    assert!(
        run.stderr()
            .contains("timed out after 1s while waiting for the response"),
        "got:\n{}",
        run.stderr()
    );
    assert!(run.took < Duration::from_secs(8), "took {:?}", run.took);
    // Nothing was printed as a report: there is no page to report on.
    assert!(!run.stdout().contains("Findings"));
}

#[test]
fn stalled_connection_setup_still_gets_the_tls_check() {
    // The server accepts the connection but never answers the TLS handshake. That
    // is how a slow certificate check looks from outside: the page times out while
    // connecting. The TLS check must still run and say what it saw.
    let server = FakeServer::start(|_, _| Reply::Hold);
    let run = sentinel(&[
        "scan",
        &format!("https://127.0.0.1:{}/", server.port),
        "--timeout",
        "1",
    ]);

    assert_eq!(run.code(), 1);
    assert!(
        run.stderr().contains("timed out after 1s"),
        "got:\n{}",
        run.stderr()
    );
    let out = run.stdout();
    assert!(
        out.contains(&format!(
            "TLS handshake with 127.0.0.1:{} timed out",
            server.port
        )),
        "got:\n{out}"
    );
    assert!(out.contains("SKIP  hsts"));
    assert!(run.took < Duration::from_secs(10), "took {:?}", run.took);
}

#[test]
fn response_body_is_never_downloaded() {
    // The server promises a 1 GB body and then sends nothing. If Sentinel
    // waited for the body it would hit the timeout; it only needs the headers.
    let server = FakeServer::start(|_, _| {
        Reply::SendThenHold(
            "HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\nX-Frame-Options: DENY\r\n\r\n"
                .to_string(),
        )
    });
    let run = sentinel(&["scan", &server.url("/"), "--only", "x-frame-options"]);

    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());
    assert!(run.stdout().contains("PASS  x-frame-options"));
    assert!(run.took < Duration::from_secs(5), "took {:?}", run.took);
}

#[test]
fn closed_port_skips_the_checks_that_need_the_page() {
    let port = closed_port();
    let run = sentinel(&[
        "scan",
        &format!("http://127.0.0.1:{port}/"),
        "--only",
        "hsts,csp",
    ]);

    assert_eq!(run.code(), 1);
    assert!(
        run.stderr().contains("could not connect"),
        "got:\n{}",
        run.stderr()
    );
    let out = run.stdout();
    assert!(out.contains("the page could not be loaded"), "got:\n{out}");
    assert!(out.contains("SKIP  hsts"));
    assert!(out.contains("SKIP  csp"));
}

#[test]
fn unresolvable_host_is_a_clear_error() {
    // ".invalid" is reserved and never resolves.
    let run = sentinel(&[
        "scan",
        "http://sentinel-test.invalid/",
        "--timeout",
        "5",
        "--only",
        "hsts",
    ]);
    assert_eq!(run.code(), 1);
    assert!(
        run.stderr().contains("could not connect"),
        "got:\n{}",
        run.stderr()
    );
}

#[test]
fn unknown_check_name_fails_before_any_request() {
    let server = FakeServer::start(|_, _| Reply::Send(http_reply("200 OK", &[])));
    let run = sentinel(&["scan", &server.url("/"), "--only", "hsst"]);

    assert_eq!(run.code(), 1);
    let err = run.stderr();
    assert!(err.contains("unknown check 'hsst'"), "got:\n{err}");
    assert!(err.contains("Available checks:") && err.contains("hsts") && err.contains("tls"));
    // The notice about permission is not shown either: the scan never started.
    assert!(!err.contains("Only scan systems"));
    assert!(server.paths().is_empty(), "no request may be sent");
}

#[test]
fn only_and_skip_cannot_be_combined() {
    let run = sentinel(&[
        "scan",
        "http://127.0.0.1:1/",
        "--only",
        "hsts",
        "--skip",
        "csp",
    ]);
    assert_eq!(run.code(), 2);
    assert!(run.stderr().contains("cannot be used with"));
}

#[test]
fn skipping_every_check_is_an_error() {
    let server = FakeServer::start(|_, _| Reply::Send(http_reply("200 OK", &[])));
    let all = "https-redirect,http-status,hsts,csp,x-content-type-options,x-frame-options,\
               referrer-policy,permissions-policy,tls";
    let run = sentinel(&["scan", &server.url("/"), "--skip", all]);
    assert_eq!(run.code(), 1);
    assert!(run.stderr().contains("no checks left to run"));
    assert!(server.paths().is_empty());
}

#[test]
fn bad_targets_are_rejected_with_a_reason() {
    let run = sentinel(&["scan", "example.com"]);
    assert_eq!(run.code(), 1);
    assert!(
        run.stderr().contains("missing scheme"),
        "got:\n{}",
        run.stderr()
    );

    let run = sentinel(&["scan", "ftp://example.com"]);
    assert_eq!(run.code(), 1);
    assert!(run.stderr().contains("only http:// and https://"));
}

#[test]
fn timeout_outside_the_allowed_range_is_rejected() {
    let run = sentinel(&["scan", "http://127.0.0.1:1/", "--timeout", "0"]);
    assert_eq!(run.code(), 2);
}

#[test]
fn json_report_matches_the_scan() {
    let server = FakeServer::start(|_, _| Reply::Send(http_reply("200 OK", &[])));
    let path = temp_report("ok");
    let run = sentinel(&[
        "scan",
        &server.url("/"),
        "--only",
        "csp,x-frame-options,x-content-type-options",
        "--output",
        path.to_str().unwrap(),
    ]);
    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let _ = std::fs::remove_file(&path);

    assert_eq!(report["target"], server.url("/"));
    assert_eq!(report["response"]["status"], 200);
    assert_eq!(report["summary"]["total"], 3);
    assert_eq!(report["findings"].as_array().unwrap().len(), 3);
    assert_eq!(report["checks"].as_array().unwrap().len(), 3);
    assert_eq!(report["errors"].as_array().unwrap().len(), 0);
    assert!(run.stdout().contains("Findings (3):"));
    assert!(run.stderr().contains("Report saved to"));
}

#[test]
fn json_report_is_written_when_the_scan_fails() {
    let port = closed_port();
    let path = temp_report("failed");
    let run = sentinel(&[
        "scan",
        &format!("http://127.0.0.1:{port}/"),
        "--only",
        "hsts",
        "--output",
        path.to_str().unwrap(),
    ]);
    assert_eq!(run.code(), 1);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let _ = std::fs::remove_file(&path);

    assert!(report["response"].is_null());
    assert_eq!(report["checks"][0]["status"], "skipped");
    assert!(report["errors"][0]["message"]
        .as_str()
        .unwrap()
        .contains("could not connect"));
}

#[test]
fn unwritable_report_path_is_an_error_but_the_scan_output_is_kept() {
    let server = FakeServer::start(|_, _| Reply::Send(http_reply("200 OK", &secure_headers())));
    let bad = std::env::temp_dir()
        .join("sentinel-no-such-dir")
        .join("r.json");
    let run = sentinel(&[
        "scan",
        &server.url("/"),
        "--only",
        "hsts",
        "--output",
        bad.to_str().unwrap(),
    ]);

    assert_eq!(run.code(), 1);
    assert!(run.stderr().contains("could not write the report"));
    assert!(run.stdout().contains("PASS  hsts"));
}

#[test]
fn secrets_in_the_address_never_reach_the_output() {
    // The server redirects to another host, with a secret in that address too.
    let server = FakeServer::start(|_, _| {
        Reply::Send(http_reply(
            "302 Found",
            &[(
                "Location",
                "http://other.invalid/next?session=SECRET456&x=1#frag",
            )],
        ))
    });
    let path = temp_report("redacted");
    let run = sentinel(&[
        "scan",
        &server.url("/start?token=SECRET123&page=2"),
        "--only",
        "http-status,https-redirect",
        "--output",
        path.to_str().unwrap(),
    ]);
    assert_eq!(run.code(), 0, "stderr: {}", run.stderr());

    let report = std::fs::read_to_string(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    for (name, text) in [
        ("stdout", run.stdout()),
        ("stderr", run.stderr()),
        ("report", report.clone()),
    ] {
        assert!(
            !text.contains("SECRET123"),
            "{name} leaked the token:\n{text}"
        );
        assert!(
            !text.contains("SECRET456"),
            "{name} leaked the session:\n{text}"
        );
        assert!(!text.contains("frag"), "{name} kept the fragment:\n{text}");
    }
    // The parameter names are still visible, with hidden values.
    assert!(run.stdout().contains("token=***"), "got:\n{}", run.stdout());
    assert!(report.contains("session=***"));
}

#[test]
fn secrets_do_not_leak_through_error_messages() {
    let port = closed_port();
    let run = sentinel(&[
        "scan",
        &format!("http://127.0.0.1:{port}/?token=SECRET123"),
        "--only",
        "hsts",
    ]);
    assert_eq!(run.code(), 1);
    assert!(
        !run.stderr().contains("SECRET123"),
        "got:\n{}",
        run.stderr()
    );
    assert!(!run.stdout().contains("SECRET123"));
    assert!(run.stderr().contains("could not connect"));
}

#[test]
fn secrets_do_not_leak_when_the_server_sends_garbage() {
    // A server that answers with something that is not HTTP. The library's own
    // error message would repeat the full address (query included).
    let server = FakeServer::start(|_, _| Reply::Send("this is not http\r\n\r\n".to_string()));
    let run = sentinel(&["scan", &server.url("/?token=SECRET123"), "--only", "hsts"]);
    assert_eq!(run.code(), 1, "stdout: {}", run.stdout());
    let err = run.stderr();
    assert!(err.contains("failed"), "got:\n{err}");
    assert!(!err.contains("SECRET123"), "got:\n{err}");
}

#[test]
fn help_lists_the_options() {
    let run = sentinel(&["scan", "--help"]);
    assert_eq!(run.code(), 0);
    let help = run.stdout();
    for flag in ["--timeout", "--output", "--only", "--skip"] {
        assert!(help.contains(flag), "{flag} missing from:\n{help}");
    }
}
