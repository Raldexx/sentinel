use thiserror::Error;

fn phase(connecting: &bool) -> &'static str {
    if *connecting {
        "while connecting"
    } else {
        "while waiting for the response"
    }
}

#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("invalid target '{input}': {reason}")]
    InvalidTarget { input: String, reason: String },

    #[error("request to {url} timed out after {seconds}s {}", phase(.connecting))]
    Timeout {
        url: String,
        seconds: u64,
        /// `true` if it happened while connecting (TCP and TLS handshake, which
        /// includes the certificate check), `false` while waiting for the answer.
        connecting: bool,
    },

    #[error("could not connect to {url}: {reason}")]
    ConnectionFailed { url: String, reason: String },

    #[error("request to {url} failed: {reason}")]
    RequestFailed { url: String, reason: String },

    #[error("too many redirects (limit is {max})")]
    TooManyRedirects { max: usize },

    #[error("invalid redirect from {from} to '{location}': {reason}")]
    InvalidRedirect {
        from: String,
        location: String,
        reason: String,
    },

    #[error("check '{check}' failed: {reason}")]
    CheckFailed { check: String, reason: String },

    #[error("could not write the report to {path}: {reason}")]
    ReportFailed { path: String, reason: String },

    #[error("unknown check '{name}'. Available checks: {available}")]
    UnknownCheck { name: String, available: String },

    #[error("no checks left to run (--only / --skip removed all of them)")]
    NoChecksSelected,

    #[error("this check needs the page, but it could not be loaded")]
    PageNotLoaded,

    #[error("the scan is incomplete, these checks could not run: {checks}")]
    ScanIncomplete { checks: String },
}
