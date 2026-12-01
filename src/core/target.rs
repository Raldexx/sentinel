use url::Url;

use crate::core::error::SentinelError;

/// A validated scan target.
#[derive(Debug, Clone)]
pub struct Target {
    pub url: Url,
}

impl Target {
    pub fn parse(input: &str) -> Result<Self, SentinelError> {
        let input = input.trim();
        let invalid = |reason: &str| SentinelError::InvalidTarget {
            input: input.to_string(),
            reason: reason.to_string(),
        };

        // "example.com" has no scheme; say so clearly instead of a vague parser error.
        if !input.contains("://") {
            return Err(invalid("missing scheme, try https://example.com"));
        }

        let url = Url::parse(input).map_err(|e| invalid(&e.to_string()))?;

        if url.scheme() != "http" && url.scheme() != "https" {
            return Err(invalid("only http:// and https:// are supported"));
        }
        if url.host_str().is_none() {
            return Err(invalid("missing host name"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(invalid("URLs with embedded credentials are not allowed"));
        }
        Ok(Self { url })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_http_and_https() {
        assert!(Target::parse("https://example.com").is_ok());
        assert!(Target::parse("http://example.com:8080/path?q=1").is_ok());
        assert!(Target::parse("  https://example.com  ").is_ok());
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            "example.com",
            "localhost:8080",
            "ftp://example.com",
            "https://",
            "https://user:pass@example.com",
            "",
        ] {
            assert!(Target::parse(bad).is_err(), "should reject {bad:?}");
        }
    }
}
