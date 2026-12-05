# Sentinel

> **Know Your Security.**

A modular Rust CLI that checks a website's basic security setup and tells you
**what is wrong, why it matters, and how to fix it**.

**Status:** v0.6.2 - HTTP scanner, security header checks, TLS certificate check, JSON reports, a modular check engine and a full test suite.

## Usage

```bash
cargo run -- scan https://example.com
cargo run -- scan https://example.com --timeout 20
cargo run -- scan https://example.com --output report.json
cargo run -- scan https://example.com --only tls,hsts
cargo run -- scan https://example.com --skip csp
cargo run -- --help
```

What v0.6.2 checks:

| Check | What it looks at |
|---|---|
| `https-redirect` | Does plain HTTP lead to HTTPS? Does HTTPS ever fall back to HTTP? For an `https://` address, the plain `http://` address of the same host is tried too. |
| `http-status` | Did the server answer with an error? |
| `hsts` | Strict-Transport-Security |
| `csp` | Content-Security-Policy |
| `x-content-type-options` | X-Content-Type-Options |
| `x-frame-options` | X-Frame-Options (or CSP `frame-ancestors`) |
| `referrer-policy` | Referrer-Policy |
| `permissions-policy` | Permissions-Policy |
| `tls` | The server certificate: trusted? right host name? expired or expiring soon? |

Every finding comes with a severity (HIGH, MEDIUM, LOW, INFO), the reason it
matters, and a ready-to-copy fix.

Useful to know:

- Redirects are followed only within the same site (`example.com` and
  `www.example.com` count as the same). A redirect to another host is reported
  but **not** followed, because you are only authorized to test the host you typed.
- The `tls` check opens its own connection to the host you typed (port 443 for
  `http://` addresses, the address's own port for `https://`). It reads the
  certificate even when it is not trusted (expired, self-signed, wrong name), so
  the report can show who issued it and until when. Nothing is ever sent over
  that connection.
- A healthy certificate stays quiet (the check shows as passed). When there is a
  problem with the certificate, the first finding also says who the certificate was
  issued to and by, and its dates. Expiry warnings: MEDIUM at 30 days or fewer,
  HIGH at 7 days or fewer.
- For an `https://` address, `https-redirect` also requests `http://` + the same
  host (path and query dropped, default port only). If nothing answers on plain
  HTTP, the host is HTTPS-only and that is not a finding.
- The TLS check reads the certificate first, without asking the operating system
  anything, and then asks the system whether it is trusted, with its own time
  limit. If the system's check is too slow, you get a LOW finding saying so, and
  the dates and expiry are still reported.
- If the page itself cannot be loaded because of the connection (a broken
  certificate does this), Sentinel still runs the TLS check on its own to show why.
- Sentinel waits 500 ms between requests (and before the TLS connection).
- `--output report.json` saves the result as JSON as well (the terminal report is
  still printed; an existing file is replaced). The file has the target, the scan
  time (UTC), the response, a summary (count per severity), the checks that ran,
  all findings (most serious first) and `errors`.
- `findings` are security problems on the target. `errors` are problems with the
  scan itself (for example the page could not be loaded). If `errors` is empty,
  the scan is complete. A report is also written when the scan fails, so the
  reason is recorded.
- Colors turn off automatically when output is piped or `NO_COLOR` is set.
- `--only a,b` runs just those checks, `--skip a,b` runs everything except them
  (not both together). Use the check names from the table above. An unknown name
  is an error that lists the valid names, and nothing is sent to the target.
- A check can end in one of three ways: it ran (PASS or FAIL), it was skipped
  (SKIP, with the reason; for example the page could not be loaded, so checks that
  read the page are skipped while the TLS check still runs), or it could not finish
  (ERROR). One check failing never stops the others. If a check could not finish,
  the scan is reported as incomplete and Sentinel exits with an error.
- In the JSON report every entry in `checks` has a `status` (`ran`, `skipped` or
  `failed`) and a `reason`. Skipped checks are not errors; failed checks are
  listed in `errors`.
- Want to write your own check? See [docs/adding-a-check.md](docs/adding-a-check.md).
- For debug logs: `RUST_LOG=debug cargo run -- scan https://example.com`

## Ethics

Use Sentinel **only on systems you own or have explicit permission to test.**
Do not scan systems without authorization.

## Development

```bash
cargo test                                   # unit tests and integration tests
cargo clippy --all-targets -- -D warnings    # lints, warnings count as errors
cargo fmt                                    # formatting (CI checks it with --check)
cargo build --release                        # the small, optimized program
```

Two kinds of tests:

- **Unit tests** sit next to the code they test (`#[cfg(test)]` at the bottom of each
  file). Every check is tested on its own, without a network.
- **Integration tests** (`tests/cli.rs`) run the real `sentinel` program against a
  small fake web server on your own machine, so they never touch the internet. They
  cover redirects, timeouts, closed ports, bad input, `--only` / `--skip` and the
  JSON report.

GitHub Actions (`.github/workflows/ci.yml`) runs formatting, lints and tests on
every push and pull request.

The roadmap is in `docs/Sentinel.md`.

To add a new check, implement the `Check` trait (`src/core/check.rs`) and add
one line to `src/checks/mod.rs`.

## License

MIT
