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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_polite() {
        let s = ScanSettings::default();
        assert_eq!(s.timeout, Duration::from_secs(10));
        assert_eq!(s.max_redirects, 5);
        assert_eq!(s.min_request_interval, Duration::from_millis(500));
    }

    #[test]
    fn connect_timeout_never_exceeds_the_total_timeout() {
        let short = ScanSettings::default().with_timeout_secs(2);
        assert_eq!(short.timeout, Duration::from_secs(2));
        assert_eq!(short.connect_timeout, Duration::from_secs(2));

        let long = ScanSettings::default().with_timeout_secs(60);
        assert_eq!(long.timeout, Duration::from_secs(60));
        assert_eq!(long.connect_timeout, Duration::from_secs(5));
    }
}
