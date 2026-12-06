# Changelog

All notable changes to Sentinel, newest first. Sentinel follows [Semantic Versioning](https://semver.org):
from 1.0.0 on, the command-line options, exit codes, check names and the JSON report layout
(`schema_version`) stay compatible within 1.x.

## 1.0.0 - first stable release

- **Secrets are hidden** in everything Sentinel prints or saves: query values and fragments are
  replaced with `***`, user names and passwords are removed. This covers the terminal report, the JSON
  report, error messages (including the message for an invalid address) and logs. The real address
  is still what gets requested.
- JSON report: new `schema_version` field (`1`).
- Help screen: `sentinel scan --help` now lists every check name, examples and the exit codes.
  A test makes sure no check is missing from that list.
- HSTS advice now warns that `includeSubDomains` also affects subdomains that do not support HTTPS yet.
- New documentation: installation, usage, report format and stability promise in the README;
  `THIRD_PARTY_LICENSES.md`; this changelog.
- Release builds for Windows, Linux and macOS are produced by a GitHub Actions workflow when a version tag is pushed.
- Minimum supported Rust version: 1.88.
- All dependency licenses were checked; every one is permissive.

## 0.6.2

- The TLS check works in two separate steps: it reads the certificate without asking the operating
  system anything, then asks the system whether it is trusted, with its own time limit. A slow
  system check (seen on Windows) no longer hides an expired certificate; you get a LOW finding
  "Could not tell in time whether the certificate is trusted" instead.
- An `https://` address that times out still gets its TLS check.
- Timeout messages say whether it happened while connecting or while waiting for the response.
- Certificate names stored in the old TeletexString form (for example wildcard names from older
  certificates) are shown correctly.

## 0.6.1

- `https-redirect` also tries the plain `http://` address of an `https://` target.
- Certificate details (issued to, issued by, dates) are part of the first certificate finding
  instead of a separate INFO finding.
- Connection error messages show only the deepest cause.

## 0.6.0

- Integration tests that run the real program against a local fake web server.
- Settings and color rules are tested; coloring no longer needs an extra library.
- Release profile (smaller program), `rustfmt` and `clippy` clean, CI workflow.
- Checked: a scan uses about 6 MB of memory, even when the page has a huge body, because only
  headers are read.

## 0.5.0

- Check registry, `--only` and `--skip`.
- Each check ends as ran, skipped or failed; one failing check no longer stops the scan.
- Checks can say whether they need the page; without it they are skipped and the TLS check still runs.
- Guide: `docs/adding-a-check.md`.

## 0.4.0

- JSON reports with `--output`, including scan time, summary, checks, findings and errors.

## 0.3.0

- TLS check: trusted or not, host name, expiry, and certificate details, also for invalid certificates.

## 0.2.0

- HTTP scanner: same-site redirects only, timeouts, a 500 ms pause between requests.
- Checks: `https-redirect`, `http-status`, and the header checks `hsts`, `csp`, `x-content-type-options`,
  `x-frame-options`, `referrer-policy`, `permissions-policy`.

## 0.1.0

- Project skeleton: the `Check` trait, the `Finding` model, the engine and the `scan` command,
  with a permission notice at the start of every scan.
