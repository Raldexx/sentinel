<div align="center">

<img src="docs/assets/logo.svg" width="112" alt="Sentinel logo">

# Sentinel

**Know Your Security.**

A small command-line tool that checks the basic security setup of a website<br>
and tells you **what is wrong, why it matters, and how to fix it.**

[![Release](https://img.shields.io/github/v/release/YOUR-USERNAME/sentinel?include_prereleases&label=release&color=2dd4bf)](https://github.com/YOUR-USERNAME/sentinel/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/YOUR-USERNAME/sentinel/ci.yml?branch=main&label=build)](https://github.com/YOUR-USERNAME/sentinel/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/platform-windows%20%7C%20macos%20%7C%20linux-0ea5e9)
![Rust](https://img.shields.io/badge/rust-1.88%2B-f97316?logo=rust&logoColor=white)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)

[Install](#install) &nbsp;·&nbsp; [Quick start](#quick-start) &nbsp;·&nbsp; [Checks](#what-it-checks) &nbsp;·&nbsp; [Reading the result](#reading-the-result) &nbsp;·&nbsp; [JSON report](#the-json-report) &nbsp;·&nbsp; [Safety](#what-sentinel-sends-and-what-it-hides) &nbsp;·&nbsp; [Development](#development)

</div>

---

```text
$ sentinel scan https://your-site.example

Target:    https://your-site.example/
Response:  HTTP 200 from https://your-site.example/

Findings (2):

[MEDIUM] Strict-Transport-Security header is missing  (hsts)
  Why it matters: Without HSTS, a browser may first try plain HTTP, which lets someone on the network downgrade or intercept the connection.
  How to fix:     Add this header to your HTTPS responses:
                  Strict-Transport-Security: max-age=31536000; includeSubDomains

[LOW] X-Content-Type-Options header is missing  (x-content-type-options)
  Why it matters: Browsers may guess a file's type and treat, for example, an uploaded text file as a script.
  How to fix:     X-Content-Type-Options: nosniff

Checks:
  PASS  https-redirect
  PASS  http-status
  FAIL  hsts (1 finding)
  PASS  csp
  FAIL  x-content-type-options (1 finding)
  ...
  PASS  tls

Summary: 0 high, 1 medium, 1 low, 0 info
```

> [!WARNING]
> **Only scan systems you own or have explicit permission to test.**
> Sentinel sends real requests to the address you give it. Scanning someone else's system
> without permission can be illegal. Sentinel reminds you of this every time it starts.

## Why Sentinel

| | |
|---|---|
| **Findings you can act on** | Every finding says what is wrong, why it matters, and gives a fix you can copy. |
| **Polite by design** | 500 ms between requests, same-site redirects only, and the page content is never downloaded. |
| **Reads broken certificates** | An expired or self-signed certificate still shows who issued it and when it ran out. |
| **Safe to share** | Secrets in addresses (tokens, passwords) are hidden in everything it prints or saves. |
| **Built for scripts too** | A JSON report with a stable layout, clear exit codes, and `--only` / `--skip` to pick checks. |
| **Easy to extend** | A new check is one file and one line. See [the guide](docs/adding-a-check.md). |
| **One small program** | A single small file (about 7 MB on Linux). Windows, Linux and macOS. Nothing else to install. |

## Install

### Option 1: download the program

Go to the [**Releases**](https://github.com/YOUR-USERNAME/sentinel/releases) page and download the `.zip`
for your system (Windows, Linux or macOS). Unzip it and run `sentinel` (`sentinel.exe` on Windows).
Each release also has a `SHA256SUMS.txt` file so you can check your download.

### Option 2: build it yourself

You need [Rust](https://rustup.rs) **1.88 or newer** (tested with 1.89 and 1.91) and a C compiler,
because the TLS library compiles some C code:

| System | What to install |
|---|---|
| Linux | `build-essential` (or your system's equivalent) |
| Windows | Visual Studio Build Tools ("Desktop development with C++") |
| macOS | The Xcode command line tools |

If the build asks for CMake or NASM, install them too.

```bash
git clone https://github.com/YOUR-USERNAME/sentinel.git
cd sentinel
cargo build --release          # the program is target/release/sentinel
# or install it, so you can run `sentinel` from anywhere:
cargo install --path .
```

The first build takes a few minutes. Later builds are fast.

## Quick start

```bash
sentinel scan https://your-site.example                       # all checks
sentinel scan https://your-site.example --only tls,hsts       # just these checks
sentinel scan https://your-site.example --skip csp            # everything except these
sentinel scan https://your-site.example --output report.json  # also save a JSON report
sentinel scan https://your-site.example --timeout 20          # wait longer for slow sites
sentinel --help
sentinel scan --help
```

If you built it but did not install it, use `cargo run --release -- scan ...` or
`target/release/sentinel scan ...` instead.

A note on the HSTS advice: `includeSubDomains` also forces HTTPS on every subdomain. If some of
your subdomains do not support HTTPS yet, start without it, or with a short `max-age`
(for example `max-age=300`), and raise it once everything works.

### Options

| Option | What it does |
|---|---|
| `<URL>` | The address to scan, with `http://` or `https://`. |
| `--timeout <SECONDS>` | Time limit for each request. Default 10, allowed 1 to 120. Connecting has its own limit of at most 5 seconds. |
| `--output <FILE>` | Also save the result as a JSON report. An existing file is replaced. |
| `--only <CHECKS>` | Run only these checks (comma separated). Cannot be used together with `--skip`. |
| `--skip <CHECKS>` | Run every check except these (comma separated). |
| `--help`, `--version` | Help and version. |

Check names are not case sensitive. A name that does not exist is an error that lists the valid
names, and nothing is sent to the target.

## What it checks

| Check | What it looks at |
|---|---|
| `https-redirect` | Does plain HTTP lead to HTTPS? Does HTTPS ever fall back to HTTP? |
| `http-status` | Did the server answer with an error? |
| `hsts` | Strict-Transport-Security |
| `csp` | Content-Security-Policy |
| `x-content-type-options` | X-Content-Type-Options |
| `x-frame-options` | X-Frame-Options (or CSP `frame-ancestors`) |
| `referrer-policy` | Referrer-Policy |
| `permissions-policy` | Permissions-Policy |
| `tls` | The server certificate: trusted? right host name? expired or expiring soon? |

Every finding has a severity: **HIGH**, **MEDIUM**, **LOW** or **INFO**.

<details>
<summary><b>More about <code>https-redirect</code> and <code>tls</code></b></summary>

<br>

- **`https-redirect`**: for an `https://` address, the plain `http://` address of the same host is
  tried too, because that is where visitors who type the bare domain end up. If nothing answers on
  plain HTTP (port 80 closed), the host only speaks HTTPS and that is not a finding. The plain-HTTP
  address is built from the host only (path and query are dropped), and only for the default HTTPS port.
- **`tls`**: it opens its own connection (port 443 for `http://` addresses, the address's own port for
  `https://`). It reads the certificate first, even when it is not trusted (expired, self-signed, wrong
  name), and then asks the operating system whether it is trusted, with its own time limit. If that
  system check is too slow you get a LOW finding saying so, and the dates are still checked. A healthy
  certificate stays quiet (the check shows as passed). Expiry warnings: MEDIUM at 30 days or fewer,
  HIGH at 7 days or fewer. When there is a problem with the certificate, the first finding also says who
  the certificate was issued to and by, and its dates.
- If the page itself cannot be loaded (a broken certificate does this), checks that read the page are
  skipped, and the TLS check still runs to show you why.

</details>

## Reading the result

Each check ends in one of four ways:

| Shown as | Meaning |
|---|---|
| `PASS` | The check ran and found nothing. |
| `FAIL` | The check ran and found something. The findings are listed above. |
| `SKIP` | The check was not run, with the reason (for example the page could not be loaded). |
| `ERROR` | The check tried but could not finish. Other checks still ran. |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | The scan finished. Findings are results, not errors, so a scan with findings still exits with 0. |
| `1` | The scan could not finish: the page could not be reached, a check could not run, or the report could not be saved. |
| `2` | The command line was wrong. |

The permission notice and "Report saved" go to standard error, so redirecting the report
(`> result.txt`) keeps it clean. Colors are used only on a real terminal; set `NO_COLOR=1` to turn them
off. For details while debugging, run with `RUST_LOG=debug`.

## The JSON report

`--output report.json` writes a file like this (shortened):

```json
{
  "schema_version": 1,
  "sentinel_version": "1.0.0",
  "target": "https://your-site.example/",
  "scanned_at": "2026-12-06T12:00:00Z",
  "response": { "final_url": "https://your-site.example/", "status": 200, "redirects": [], "stopped_redirect": null },
  "summary": { "high": 0, "medium": 1, "low": 1, "info": 0, "total": 2 },
  "checks": [ { "name": "hsts", "status": "ran", "findings": 1, "reason": null } ],
  "findings": [ { "check": "hsts", "severity": "medium", "title": "...", "why": "...", "fix": "..." } ],
  "errors": []
}
```

- `findings` are security problems on the target, most serious first.
- `errors` are problems with the scan itself. If `errors` is empty, the scan is complete.
- Each entry in `checks` has a `status`: `ran`, `skipped` or `failed`, and a `reason` for the last two.
- `response` is `null` when the page could not be loaded. A report is written even then.

## What Sentinel sends and what it hides

Sentinel is built to be polite and to show you exactly what it does.

**What it sends**

- One `GET` to the address you give it, `GET` requests for same-site redirects (at most 5), one `GET` to
  the plain `http://` address for `https://` targets, and one TLS connection for the certificate.
  The `User-Agent` is `Sentinel/<version>`.
- A pause of 500 ms between requests to the same host.
- Redirects are followed only within the same site (`example.com` and `www.example.com` count as the
  same). A redirect to another host is reported but **not** followed, because you are only authorized to
  test the host you typed.
- Only the response headers are read, never the page content.

**What it hides**

Secrets are hidden in everything it prints or saves (terminal report, JSON report, error messages,
logs). The *values* in the query string and the fragment are replaced, and any user name and password
are removed: `https://a.com/p?token=abc#top` is shown as `https://a.com/p?token=***`. A secret placed in
the path itself (for example `/reset/abc123`) cannot be recognized, so avoid putting such addresses into
reports you share.

## Stability

From 1.0.0 on, these stay compatible within the 1.x versions: the command-line options and their
meaning, the exit codes, the check names, and the JSON report (`schema_version` 1: fields are not
removed or renamed, new ones may be added).

New checks may be added in 1.x versions. A new check can produce findings on a site that had none
before, so do not treat "no findings" as a promise for future versions.
See the [changelog](CHANGELOG.md) for what changed in each version.

## Development

```bash
cargo test --no-fail-fast                    # unit tests and integration tests
cargo clippy --all-targets -- -D warnings    # lints, warnings count as errors
cargo fmt                                    # formatting (CI checks it with --check)
cargo build --release                        # the small, optimized program
```

- **Unit tests** sit next to the code they test. Every check is tested on its own, without a network.
- **Integration tests** (`tests/cli.rs`) run the real `sentinel` program against a small fake web server
  on your own machine, so they never touch the internet. They cover redirects, timeouts, closed ports,
  bad input, `--only` / `--skip`, hidden secrets and the JSON report.
- **Adding a check:** see [docs/adding-a-check.md](docs/adding-a-check.md). You write one file and add one
  line to the registry.
- **CI:** GitHub Actions (`.github/workflows/ci.yml`) runs formatting, lints and tests on every push
  and pull request.
- **Releases:** pushing a tag like `v1.0.0` builds the program for Windows, Linux and macOS and publishes
  it (`.github/workflows/release.yml`). A tag with a dash, like `v1.0.0-rc.1`, is published as a
  pre-release, which is a good way to try the process first. The tag must match the version in `Cargo.toml`.
- **Design notes and the project plan:** [docs/Sentinel.md](docs/Sentinel.md).

## License

Sentinel is released under the [MIT License](LICENSE). The libraries it is built from are listed in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md); all of them have permissive licenses.

<div align="center">
<sub>Built with Rust. Know Your Security.</sub>
</div>
