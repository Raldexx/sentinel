use std::collections::HashMap;

use url::Url;

use crate::core::target::Target;

/// One step in a redirect chain.
#[derive(Debug, Clone)]
pub struct RedirectHop {
    pub from: Url,
    pub status: u16,
    pub to: Url,
}

/// What the server answered. Checks only read this; they never make requests
/// for it themselves.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// The URL that produced this response (after following redirects).
    pub final_url: Url,
    pub status: u16,
    /// Header names are lower-case; repeated headers are joined with ", ".
    pub headers: HashMap<String, String>,
    /// Redirects that were followed to get here.
    pub redirects: Vec<RedirectHop>,
    /// A redirect to a different host that was deliberately NOT followed,
    /// because the user only authorized the host they typed.
    pub stopped_redirect: Option<Url>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Everything a check needs to do its job.
#[derive(Debug, Clone)]
pub struct ScanContext {
    pub target: Target,
    pub response: HttpResponse,
}
