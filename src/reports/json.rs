use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use crate::core::{
    context::HttpResponse,
    engine::{CheckResult, Status},
    error::SentinelError,
    finding::Finding,
    target::{redact_url, Target},
};
use crate::reports::summary::{sorted_findings, Summary};

/// The scan result as it is saved to a file.
///
/// - `findings`: security problems found on the target.
/// - `errors`: things that went wrong with the scan itself (page could not be
///   loaded, a check could not run). If `errors` is empty the scan is complete.
///   Checks that were only skipped (by `--skip` rules or because the page was
///   missing) are not errors; they show up in `checks` with their reason.
#[derive(Debug, Serialize)]
pub struct Report {
    /// Version of the layout of this file. It changes only if a field is removed or
    /// renamed; adding fields does not change it.
    schema_version: u32,
    sentinel_version: &'static str,
    target: String,
    /// When the scan started, UTC (RFC 3339).
    scanned_at: String,
    /// `null` when the page could not be loaded.
    response: Option<ResponseInfo>,
    summary: Summary,
    checks: Vec<CheckInfo>,
    findings: Vec<Finding>,
    errors: Vec<ErrorInfo>,
}

#[derive(Debug, Serialize)]
struct ResponseInfo {
    final_url: String,
    status: u16,
    redirects: Vec<RedirectInfo>,
    /// A redirect to another host that was deliberately not followed.
    stopped_redirect: Option<String>,
}

#[derive(Debug, Serialize)]
struct RedirectInfo {
    from: String,
    status: u16,
    to: String,
}

#[derive(Debug, Serialize)]
struct CheckInfo {
    name: &'static str,
    /// "ran", "skipped" or "failed".
    status: &'static str,
    findings: usize,
    /// Why it was skipped or failed; `null` if it ran.
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct ErrorInfo {
    /// The check that failed, or `null` for an error of the scan itself.
    check: Option<&'static str>,
    message: String,
}

impl Report {
    pub fn new(
        target: &Target,
        scanned_at: SystemTime,
        response: Option<&HttpResponse>,
        results: &[CheckResult],
        error: Option<&SentinelError>,
    ) -> Self {
        let findings = sorted_findings(results);
        Self {
            sentinel_version: env!("CARGO_PKG_VERSION"),
            schema_version: 1,
            target: redact_url(&target.url),
            scanned_at: rfc3339_utc(unix_seconds(scanned_at)),
            response: response.map(|r| ResponseInfo {
                final_url: redact_url(&r.final_url),
                status: r.status,
                redirects: r
                    .redirects
                    .iter()
                    .map(|h| RedirectInfo {
                        from: redact_url(&h.from),
                        status: h.status,
                        to: redact_url(&h.to),
                    })
                    .collect(),
                stopped_redirect: r.stopped_redirect.as_ref().map(redact_url),
            }),
            summary: Summary::from_findings(&findings),
            checks: results
                .iter()
                .map(|c| {
                    let (status, reason) = match &c.status {
                        Status::Ran => ("ran", None),
                        Status::Skipped(r) => ("skipped", Some(r.clone())),
                        Status::Failed(r) => ("failed", Some(r.clone())),
                    };
                    CheckInfo {
                        name: c.check,
                        status,
                        findings: c.findings.len(),
                        reason,
                    }
                })
                .collect(),
            findings: findings.into_iter().cloned().collect(),
            errors: error
                .map(|e| ErrorInfo {
                    check: None,
                    message: e.to_string(),
                })
                .into_iter()
                .chain(results.iter().filter_map(|c| match &c.status {
                    Status::Failed(reason) => Some(ErrorInfo {
                        check: Some(c.check),
                        message: reason.clone(),
                    }),
                    _ => None,
                }))
                .collect(),
        }
    }

    /// Pretty-printed JSON with a trailing newline.
    pub fn to_json(&self) -> String {
        // Plain strings and numbers only, so serializing cannot fail.
        let mut text = serde_json::to_string_pretty(self).unwrap_or_default();
        text.push('\n');
        text
    }
}

/// Saves the report. An existing file at `path` is replaced.
pub fn write(path: &Path, report: &Report) -> Result<(), SentinelError> {
    fs::write(path, report.to_json()).map_err(|e| SentinelError::ReportFailed {
        path: path.display().to_string(),
        reason: e.to_string(),
    })
}

fn unix_seconds(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// "2027-01-15T08:00:00Z". Written by hand to avoid a whole date library for one line.
/// (Day-count arithmetic from Howard Hinnant's "civil_from_days".)
fn rfc3339_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153; // 0 = March
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::finding::Severity;
    use std::{collections::HashMap, time::Duration};
    use url::Url;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn response() -> HttpResponse {
        HttpResponse {
            final_url: Url::parse("https://example.com/").unwrap(),
            status: 200,
            headers: HashMap::new(),
            redirects: vec![],
            stopped_redirect: None,
        }
    }

    fn results() -> Vec<CheckResult> {
        vec![
            CheckResult::ran(
                "hsts",
                vec![Finding::new("hsts", Severity::Low, "low one", "why", "fix")],
            ),
            CheckResult::ran(
                "tls",
                vec![Finding::new(
                    "tls",
                    Severity::High,
                    "high one",
                    "why",
                    "fix",
                )],
            ),
            CheckResult::ran("csp", vec![]),
        ]
    }

    fn json_of(report: &Report) -> serde_json::Value {
        serde_json::from_str(&report.to_json()).expect("report must be valid JSON")
    }

    #[test]
    fn dates_are_formatted_correctly() {
        assert_eq!(rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339_utc(1_800_000_000), "2027-01-15T08:00:00Z");
        assert_eq!(rfc3339_utc(1_800_000_000 + 3_661), "2027-01-15T09:01:01Z");
    }

    #[test]
    fn complete_scan_has_everything_and_no_errors() {
        let target = Target::parse("https://example.com").unwrap();
        let report = Report::new(
            &target,
            at(1_800_000_000),
            Some(&response()),
            &results(),
            None,
        );
        let v = json_of(&report);

        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["sentinel_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["target"], "https://example.com/");
        assert_eq!(v["scanned_at"], "2027-01-15T08:00:00Z");
        assert_eq!(v["response"]["status"], 200);
        assert!(v["response"]["stopped_redirect"].is_null());
        assert_eq!(v["summary"]["high"], 1);
        assert_eq!(v["summary"]["low"], 1);
        assert_eq!(v["summary"]["total"], 2);
        assert_eq!(v["errors"].as_array().unwrap().len(), 0);

        // Most serious first, severity in lower case.
        assert_eq!(v["findings"][0]["severity"], "high");
        assert_eq!(v["findings"][0]["title"], "high one");
        assert_eq!(v["findings"][1]["severity"], "low");

        // Every check that ran is listed, also the ones that passed.
        let checks = v["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 3);
        assert_eq!(checks[2]["name"], "csp");
        assert_eq!(checks[2]["status"], "ran");
        assert_eq!(checks[2]["findings"], 0);
        assert!(checks[2]["reason"].is_null());
    }

    #[test]
    fn skipped_and_failed_checks_are_listed_with_their_reason() {
        let target = Target::parse("https://example.com").unwrap();
        let results = vec![
            CheckResult::skipped("hsts", "the page could not be loaded"),
            CheckResult::failed("tls", "could not start"),
            CheckResult::ran("csp", vec![]),
        ];
        let v = json_of(&Report::new(&target, at(0), None, &results, None));

        assert_eq!(v["checks"][0]["status"], "skipped");
        assert_eq!(v["checks"][0]["reason"], "the page could not be loaded");
        assert_eq!(v["checks"][1]["status"], "failed");

        // Only the failed check is an error; the skipped one is not.
        let errors = v["errors"].as_array().unwrap();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0]["check"], "tls");
        assert_eq!(errors[0]["message"], "could not start");
    }

    #[test]
    fn failed_scan_records_the_error_and_has_no_response() {
        let target = Target::parse("https://example.com").unwrap();
        let error = SentinelError::Timeout {
            url: "https://example.com/".to_string(),
            seconds: 10,
            connecting: false,
        };
        let report = Report::new(&target, at(0), None, &[], Some(&error));
        let v = json_of(&report);

        assert!(v["response"].is_null());
        assert_eq!(v["summary"]["total"], 0);
        assert!(v["errors"][0]["check"].is_null());
        assert_eq!(v["errors"][0]["message"], error.to_string());
    }

    #[test]
    fn write_saves_valid_json_and_reports_bad_paths() {
        let target = Target::parse("https://example.com").unwrap();
        let report = Report::new(&target, at(0), Some(&response()), &results(), None);

        let path = std::env::temp_dir().join(format!("sentinel-test-{}.json", std::process::id()));
        write(&path, &report).unwrap();
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved["target"], "https://example.com/");
        let _ = fs::remove_file(&path);

        let bad = std::env::temp_dir()
            .join("sentinel-no-such-dir")
            .join("r.json");
        let err = write(&bad, &report).unwrap_err();
        assert!(
            matches!(err, SentinelError::ReportFailed { .. }),
            "got {err:?}"
        );
    }
}
