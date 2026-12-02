use thiserror::Error;

#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("invalid target '{input}': {reason}")]
    InvalidTarget { input: String, reason: String },

    #[error("request to {url} timed out after {seconds}s")]
    Timeout { url: String, seconds: u64 },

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
}
