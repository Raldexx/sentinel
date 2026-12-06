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
        // The address is shown back in the error. Like everywhere else, secrets are
        // hidden: a parsable address is redacted, anything else is cut at "?" or "#".
        let invalid = |reason: &str| SentinelError::InvalidTarget {
            input: match Url::parse(input) {
                Ok(url) => redact_url(&url),
                Err(_) => input.split(['?', '#']).next().unwrap_or("").to_string(),
            },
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

/// How a URL is written in anything the user may share: terminal output, JSON
/// reports, error messages and logs.
///
/// Query values and the fragment are hidden, because addresses often carry secrets
/// there (tokens, session ids, API keys), and a user name and password are removed.
/// Parameter names stay, so a reader still sees what the address contained:
/// `https://a.com/p?token=abc&page=2#top` becomes `https://a.com/p?token=***&page=***`.
/// (A secret placed in the path itself cannot be recognized and is left as it is.)
/// The real address is still what gets requested; only the text shown is changed.
pub fn redact_url(url: &Url) -> String {
    let mut shown = url.clone();
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    shown.set_fragment(None);

    let names: Vec<String> = url
        .query_pairs()
        .map(|(name, _)| name.into_owned())
        .collect();
    if names.is_empty() {
        shown.set_query(None);
    } else {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for name in &names {
            query.append_pair(name, "***");
        }
        shown.set_query(Some(&query.finish()));
    }
    shown.to_string()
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

    #[test]
    fn redaction_hides_query_values_fragment_and_credentials() {
        let url = Url::parse("https://user:pw@a.com/p?token=abc&page=2#top").unwrap();
        assert_eq!(redact_url(&url), "https://a.com/p?token=***&page=***");
    }

    #[test]
    fn redaction_leaves_plain_addresses_alone() {
        let url = Url::parse("https://a.com/path/page").unwrap();
        assert_eq!(redact_url(&url), "https://a.com/path/page");
        let url = Url::parse("http://127.0.0.1:8080/").unwrap();
        assert_eq!(redact_url(&url), "http://127.0.0.1:8080/");
    }

    #[test]
    fn redaction_keeps_parameter_names_in_order_and_handles_odd_queries() {
        let url = Url::parse("https://a.com/?b=1&a=2&b=3").unwrap();
        assert_eq!(redact_url(&url), "https://a.com/?b=***&a=***&b=***");
        // A name without a value, and an empty query, never leak or crash.
        let url = Url::parse("https://a.com/?debug").unwrap();
        assert_eq!(redact_url(&url), "https://a.com/?debug=***");
        let url = Url::parse("https://a.com/?").unwrap();
        assert_eq!(redact_url(&url), "https://a.com/");
    }

    #[test]
    fn error_messages_do_not_echo_secrets_from_the_address() {
        let err = Target::parse("https://user:hunter2@a.com/?token=SECRET123").unwrap_err();
        let text = err.to_string();
        assert!(
            !text.contains("hunter2") && !text.contains("SECRET123"),
            "got {text}"
        );
        assert!(text.contains("embedded credentials"), "got {text}");

        let err = Target::parse("a.com/path?token=SECRET123").unwrap_err();
        let text = err.to_string();
        assert!(!text.contains("SECRET123"), "got {text}");
        assert!(text.contains("missing scheme"), "got {text}");

        let err = Target::parse("ftp://a.com/?token=SECRET123").unwrap_err();
        assert!(!err.to_string().contains("SECRET123"));
    }
}
