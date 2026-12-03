# How to add a check

A check looks at one thing about the target and reports what is wrong with it.
You write the check in its own file and register it in one line. The engine does
not change, and `--only` / `--skip` pick up the new name by themselves.

This guide builds a small check, `server-version`: it warns when the `Server`
header shows a version number (like `nginx/1.18.0`), because attackers search for
known bugs of that exact version.

## 1. Write the check

Create `src/checks/server_version.rs`. The example below is complete: the check
and its tests.

```rust
use async_trait::async_trait;

use crate::core::{
    check::Check,
    context::ScanContext,
    error::SentinelError,
    finding::{Finding, Severity},
};

pub struct ServerVersion;

#[async_trait]
impl Check for ServerVersion {
    fn name(&self) -> &'static str {
        "server-version"
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
        let response = ctx.page()?;
        let Some(server) = response.header("server") else {
            return Ok(vec![]);
        };
        if !server.chars().any(|c| c.is_ascii_digit()) {
            return Ok(vec![]);
        }
        Ok(vec![Finding::new(
            "server-version",
            Severity::Low,
            format!("The Server header shows a version ({server})"),
            "Attackers look up the known bugs of that exact version.",
            "Hide the version. In nginx, for example: server_tokens off;",
        )])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{context::HttpResponse, target::Target};
    use std::collections::HashMap;

    fn ctx_with_server(value: Option<&str>) -> ScanContext {
        let target = Target::parse("https://example.com").unwrap();
        let mut headers = HashMap::new();
        if let Some(v) = value {
            headers.insert("server".to_string(), v.to_string());
        }
        ScanContext {
            response: Some(HttpResponse {
                final_url: target.url.clone(),
                status: 200,
                headers,
                redirects: vec![],
                stopped_redirect: None,
            }),
            target,
        }
    }

    #[tokio::test]
    async fn flags_a_version_number() {
        let findings = ServerVersion.run(&ctx_with_server(Some("nginx/1.18.0"))).await.unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[tokio::test]
    async fn stays_quiet_without_a_version() {
        assert!(ServerVersion.run(&ctx_with_server(Some("nginx"))).await.unwrap().is_empty());
        assert!(ServerVersion.run(&ctx_with_server(None)).await.unwrap().is_empty());
    }
}
```

## 2. Register it

In `src/checks/mod.rs` add the module and one line in `registry`:

```rust
pub mod server_version;
```

```rust
checks.push(Box::new(server_version::ServerVersion));
```

That is all. `sentinel scan <url> --only server-version` now runs it, and
`--skip server-version` turns it off.

## Rules of thumb

- **Findings are not errors.** A problem on the target is a `Finding`. Return
  `Err` only when the check itself could not do its job. The engine records the
  check as failed, still runs the others, and the scan is reported as incomplete.
- **Every finding says what, why and how to fix.** Write the "why" and the "fix"
  so someone who is not a security expert can act on them.
- **Checks read, they do not fetch.** The page was loaded once, before the checks.
  Read it with `ctx.page()?`. Only open your own connection when a check truly
  needs it, like the TLS check does.
- **Does it work without the page?** By default a check is skipped when the page
  could not be loaded (for example because of a broken certificate). If yours can
  still do its job, override `needs`:

  ```rust
  fn needs(&self) -> Needs {
      Needs::Nothing
  }
  ```

  (`Needs` is in `crate::core::check`.)
- **Names are lower case with dashes** and must be unique. A test in
  `checks/mod.rs` fails if two checks share a name.
- **Test the logic without the network.** Build a `ScanContext` by hand, as in the
  example, or keep the logic in a plain function and test that.
