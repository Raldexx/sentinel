# Sentinel

> **Know Your Security.**

A modular Rust CLI that checks a website's basic security setup and tells you
**what is wrong, why it matters, and how to fix it**.

**Status:** v0.2.0 - HTTP scanner and security header checks.

## Usage

```bash
cargo run -- scan https://example.com
cargo run -- scan https://example.com --timeout 20
cargo run -- --help
```

What v0.2 checks:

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

Every finding comes with a severity (HIGH, MEDIUM, LOW, INFO), the reason it
matters, and a ready-to-copy fix.

Useful to know:

- Redirects are followed only within the same site (`example.com` and
  `www.example.com` count as the same). A redirect to another host is reported
  but **not** followed, because you are only authorized to test the host you typed.
- Sentinel waits 500 ms between requests.
- Colors turn off automatically when output is piped or `NO_COLOR` is set.
- For debug logs: `RUST_LOG=debug cargo run -- scan https://example.com`

## Ethics

Use Sentinel **only on systems you own or have explicit permission to test.**
Do not scan systems without authorization.

## Development

```bash
cargo test
cargo clippy --all-targets
cargo fmt
```

The roadmap is in `docs/Sentinel.md`.

To add a new check, implement the `Check` trait (`src/core/check.rs`) and add
one line to `src/checks/mod.rs`.

## License

MIT
