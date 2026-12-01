use std::time::Duration;

/// Safe defaults: few redirects, short timeouts, a pause between requests.
#[derive(Debug, Clone)]
pub struct ScanSettings {
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub max_redirects: usize,
    pub min_request_interval: Duration,
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(5),
            max_redirects: 5,
            min_request_interval: Duration::from_millis(500),
        }
    }
}

impl ScanSettings {
    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout = Duration::from_secs(secs);
        self.connect_timeout = self.connect_timeout.min(self.timeout);
        self
    }
}
