pub mod headers;
pub mod http;
pub mod tls;

use crate::config::settings::ScanSettings;
use crate::core::{check::Check, error::SentinelError};

/// Every available check, in the order they run.
/// To add a new check: write it, then add one line here. See `docs/adding-a-check.md`.
pub fn registry(settings: &ScanSettings) -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = Vec::new();
    checks.extend(http::all(settings));
    checks.extend(headers::all());
    checks.extend(tls::all(settings));
    checks
}

/// Picks the checks to run from `all`.
///
/// - `only` not empty: run just those checks.
/// - `skip` not empty: run everything except those checks.
///
/// Names are not case sensitive. The run order is always the registry order.
/// An unknown name is an error that lists the valid names, so a typo never
/// silently turns a check off.
pub fn select(
    all: Vec<Box<dyn Check>>,
    only: &[String],
    skip: &[String],
) -> Result<Vec<Box<dyn Check>>, SentinelError> {
    let available = all.iter().map(|c| c.name()).collect::<Vec<_>>().join(", ");
    let clean = |names: &[String]| -> Result<Vec<String>, SentinelError> {
        names
            .iter()
            .map(|n| n.trim().to_ascii_lowercase())
            .map(|n| {
                if all.iter().any(|c| c.name() == n) {
                    Ok(n)
                } else {
                    Err(SentinelError::UnknownCheck {
                        name: n,
                        available: available.clone(),
                    })
                }
            })
            .collect()
    };
    let only = clean(only)?;
    let skip = clean(skip)?;

    let selected: Vec<Box<dyn Check>> = all
        .into_iter()
        .filter(|c| {
            (only.is_empty() || only.iter().any(|n| n == c.name()))
                && !skip.iter().any(|n| n == c.name())
        })
        .collect();

    if selected.is_empty() {
        return Err(SentinelError::NoChecksSelected);
    }
    Ok(selected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{context::ScanContext, finding::Finding};
    use async_trait::async_trait;

    struct Fake(&'static str);
    #[async_trait]
    impl Check for Fake {
        fn name(&self) -> &'static str {
            self.0
        }
        async fn run(&self, _: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
            Ok(vec![])
        }
    }

    fn fakes() -> Vec<Box<dyn Check>> {
        vec![
            Box::new(Fake("a")),
            Box::new(Fake("b")),
            Box::new(Fake("c")),
        ]
    }

    fn names(checks: &[Box<dyn Check>]) -> Vec<&'static str> {
        checks.iter().map(|c| c.name()).collect()
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn no_flags_runs_everything() {
        let picked = select(fakes(), &[], &[]).unwrap();
        assert_eq!(names(&picked), ["a", "b", "c"]);
    }

    #[test]
    fn only_keeps_the_named_checks_in_registry_order() {
        let picked = select(fakes(), &strings(&["c", "a"]), &[]).unwrap();
        assert_eq!(names(&picked), ["a", "c"]);
    }

    #[test]
    fn skip_removes_the_named_checks() {
        let picked = select(fakes(), &[], &strings(&["b"])).unwrap();
        assert_eq!(names(&picked), ["a", "c"]);
    }

    #[test]
    fn names_ignore_case_and_spaces() {
        let picked = select(fakes(), &strings(&[" B "]), &[]).unwrap();
        assert_eq!(names(&picked), ["b"]);
    }

    #[test]
    fn unknown_name_is_an_error_that_lists_the_valid_ones() {
        let err = select(fakes(), &strings(&["nope"]), &[]).err().unwrap();
        let text = err.to_string();
        assert!(text.contains("'nope'"), "got {text}");
        assert!(text.contains("a, b, c"), "got {text}");
        // Also for --skip: a typo must not silently keep a check on.
        assert!(select(fakes(), &[], &strings(&["nope"])).is_err());
    }

    #[test]
    fn removing_every_check_is_an_error() {
        let err = select(fakes(), &[], &strings(&["a", "b", "c"]))
            .err()
            .unwrap();
        assert!(matches!(err, SentinelError::NoChecksSelected));
    }

    #[test]
    fn registered_names_are_unique_and_include_the_known_checks() {
        let all = registry(&ScanSettings::default());
        let names = names(&all);
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            names.len(),
            "duplicate check name in {names:?}"
        );
        for expected in ["https-redirect", "http-status", "hsts", "csp", "tls"] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }
    }
}
