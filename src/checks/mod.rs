pub mod headers;
pub mod http;

use crate::core::check::Check;

/// The checks that run by default.
/// To add a new check: write it, then add one line here.
pub fn default_checks() -> Vec<Box<dyn Check>> {
    let mut checks: Vec<Box<dyn Check>> = Vec::new();
    checks.extend(http::all());
    checks.extend(headers::all());
    checks
}
