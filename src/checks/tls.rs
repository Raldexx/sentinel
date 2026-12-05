//! TLS check.
//!
//! `reqwest` hides the certificate, so this check makes its own connection to
//! the host the user typed. It works in two separate steps, so that a slow step
//! can never hide what the other one found:
//!
//! 1. **Reading.** We connect with a verifier that accepts any certificate and
//!    never asks the operating system anything. The handshake always finishes
//!    quickly, and we get the certificate chain even when it is expired,
//!    self-signed or issued for another name. That is exactly when the details
//!    are most useful.
//! 2. **Judging.** The chain is then given to the operating system's trust store
//!    (the same check `reqwest` uses) on a helper thread with its own time limit.
//!    On some systems this check can be slow (for example while it looks up
//!    revocation information online). If it is too slow, we say so, and the
//!    findings that need no system help (dates, expiry) are still reported.
//!
//! The certificate is read with `x509-parser`; the dates inside it and the
//! system's answer become findings.

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use rustls_platform_verifier::Verifier;
use tokio::{
    net::TcpStream,
    sync::oneshot,
    time::{sleep, timeout},
};
use tokio_rustls::{
    rustls::{
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{
            aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider,
            WebPkiSupportedAlgorithms,
        },
        pki_types::{CertificateDer, ServerName, UnixTime},
        CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError,
        SignatureScheme,
    },
    TlsConnector,
};
use tracing::debug;
use url::Host;
use x509_parser::prelude::*;

use crate::{
    config::settings::ScanSettings,
    core::{
        check::{Check, Needs},
        context::ScanContext,
        error::SentinelError,
        finding::{Finding, Severity},
        target::Target,
    },
};

const NAME: &str = "tls";
const SECONDS_PER_DAY: i64 = 86_400;
/// Warn when the certificate has this many days (or fewer) left.
const WARN_DAYS: i64 = 30;
/// Warn loudly when it has this many days (or fewer) left.
const URGENT_DAYS: i64 = 7;

pub fn all(settings: &ScanSettings) -> Vec<Box<dyn Check>> {
    vec![Box::new(TlsCheck::new(settings))]
}

/// Connects over TLS, reads the server certificate and judges it.
pub struct TlsCheck {
    timeout: Duration,
    /// How long the operating system may take to judge the certificate.
    trust_timeout: Duration,
    pause_before_connect: Duration,
}

impl TlsCheck {
    pub fn new(settings: &ScanSettings) -> Self {
        Self {
            timeout: settings.timeout,
            trust_timeout: settings.connect_timeout,
            pause_before_connect: settings.min_request_interval,
        }
    }

    /// Runs the whole check against a target.
    async fn inspect(&self, target: &Target) -> Result<Vec<Finding>, SentinelError> {
        let endpoint = Endpoint::from_target(target)?;
        // This is one more connection to the host, so the same polite pause applies.
        sleep(self.pause_before_connect).await;
        let probe = self.probe(&endpoint).await?;
        Ok(analyze(&probe, &endpoint.label, now_unix()))
    }

    async fn probe(&self, endpoint: &Endpoint) -> Result<Probe, SentinelError> {
        let chain = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| check_failed(e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CaptureChain {
                algorithms: provider.signature_verification_algorithms,
                chain: chain.clone(),
            }))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));

        debug!(endpoint = %endpoint.label, "starting TLS handshake");
        let attempt = timeout(self.timeout, async {
            let tcp = TcpStream::connect((endpoint.connect_host.as_str(), endpoint.port))
                .await
                .map_err(|e| Failure::Connect(e.to_string()))?;
            connector
                .connect(endpoint.server_name.clone(), tcp)
                .await
                .map_err(|e| Failure::Handshake(e.to_string()))?;
            Ok::<(), Failure>(())
        })
        .await;

        let failure = match attempt {
            Ok(Ok(())) => None,
            Ok(Err(f)) => Some(f),
            Err(_) => Some(Failure::Timeout),
        };
        let chain = std::mem::take(&mut *chain.lock().unwrap_or_else(|e| e.into_inner()));
        let trust = if chain.is_empty() {
            None
        } else {
            Some(self.judge(&chain, endpoint, provider).await)
        };
        Ok(Probe {
            chain,
            failure,
            trust,
        })
    }

    /// Step 2: asks the operating system whether the chain is trusted, with a time limit.
    async fn judge(
        &self,
        chain: &[Vec<u8>],
        endpoint: &Endpoint,
        provider: Arc<CryptoProvider>,
    ) -> Trust {
        let chain = chain.to_vec();
        let name = endpoint.server_name.clone();
        let answer = run_with_deadline(self.trust_timeout, move || {
            let verifier = Verifier::new(provider)?;
            let end_entity = CertificateDer::from(chain[0].clone());
            let intermediates: Vec<CertificateDer<'static>> = chain[1..]
                .iter()
                .map(|der| CertificateDer::from(der.clone()))
                .collect();
            verifier
                .verify_server_cert(&end_entity, &intermediates, &name, &[], UnixTime::now())
                .map(|_| ())
        })
        .await;
        match answer {
            Some(verdict) => Trust::Verdict(verdict),
            None => Trust::TimedOut(self.trust_timeout),
        }
    }
}

/// Runs `work` on its own thread and waits at most `limit` for the result.
/// `None` means it was not finished in time.
///
/// A plain thread is used on purpose (not `spawn_blocking`): a blocking call cannot
/// be cancelled, and the runtime would wait for it when the program ends. A plain
/// thread simply stops when the program exits.
async fn run_with_deadline<T: Send + 'static>(
    limit: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = oneshot::channel();
    std::thread::spawn(move || {
        let _ = sender.send(work());
    });
    timeout(limit, receiver).await.ok()?.ok()
}

#[async_trait]
impl Check for TlsCheck {
    fn name(&self) -> &'static str {
        NAME
    }

    // It makes its own connection, so it still works when the page could not be
    // loaded. That is exactly when a broken certificate is the likely reason.
    fn needs(&self) -> Needs {
        Needs::Nothing
    }

    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError> {
        self.inspect(&ctx.target).await
    }
}

fn check_failed(reason: String) -> SentinelError {
    SentinelError::CheckFailed {
        check: NAME.to_string(),
        reason,
    }
}

// ---------------------------------------------------------------- connection

/// Where to connect. Always the host the user typed (that is the host they
/// are authorized to test). An `http://` target is checked on port 443.
struct Endpoint {
    connect_host: String,
    port: u16,
    server_name: ServerName<'static>,
    /// "host:port", for messages.
    label: String,
}

impl Endpoint {
    fn from_target(target: &Target) -> Result<Self, SentinelError> {
        let url = &target.url;
        let port = if url.scheme() == "https" {
            url.port_or_known_default().unwrap_or(443)
        } else {
            443
        };
        let (connect_host, server_name) = match url.host() {
            Some(Host::Domain(d)) => {
                let name = ServerName::try_from(d.to_string())
                    .map_err(|e| check_failed(format!("'{d}' is not a valid host name: {e}")))?;
                (d.to_string(), name)
            }
            Some(Host::Ipv4(ip)) => (ip.to_string(), ServerName::IpAddress(IpAddr::V4(ip).into())),
            Some(Host::Ipv6(ip)) => (ip.to_string(), ServerName::IpAddress(IpAddr::V6(ip).into())),
            None => return Err(check_failed("target has no host".to_string())),
        };
        let label = format!("{connect_host}:{port}");
        Ok(Self {
            connect_host,
            port,
            server_name,
            label,
        })
    }
}

#[derive(Debug)]
enum Failure {
    Connect(String),
    Timeout,
    Handshake(String),
}

/// The operating system's answer about the certificate chain.
#[derive(Debug)]
enum Trust {
    Verdict(Result<(), RustlsError>),
    /// No answer within this time.
    TimedOut(Duration),
}

#[derive(Debug)]
struct Probe {
    /// The certificates the server sent, DER encoded, server certificate first.
    chain: Vec<Vec<u8>>,
    failure: Option<Failure>,
    /// `None` if no certificate was received.
    trust: Option<Trust>,
}

/// Accepts any certificate (and writes the chain down), so the handshake never
/// waits for the operating system. Only used to look at the certificate; no data
/// is ever sent over this connection. Whether the certificate is trustworthy is
/// decided separately, in `TlsCheck::judge`.
#[derive(Debug)]
struct CaptureChain {
    algorithms: WebPkiSupportedAlgorithms,
    chain: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ServerCertVerifier for CaptureChain {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut chain = self.chain.lock().unwrap_or_else(|e| e.into_inner());
        *chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| c.as_ref().to_vec())
            .collect();
        Ok(ServerCertVerified::assertion())
    }

    // The handshake still checks that the server really owns the key of the
    // certificate it sent. That is plain math, no system calls.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

// --------------------------------------------------------------- certificate

/// The parts of a certificate the report talks about.
#[derive(Debug, Clone)]
struct CertInfo {
    subject: String,
    issuer: String,
    self_signed: bool,
    /// Unix timestamps (seconds).
    not_before: i64,
    not_after: i64,
    /// "YYYY-MM-DD", for messages.
    not_before_date: String,
    not_after_date: String,
}

fn parse_cert(der: &[u8]) -> Result<CertInfo, String> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| e.to_string())?;
    let validity = cert.validity();
    Ok(CertInfo {
        subject: name_text(cert.subject()),
        issuer: name_text(cert.issuer()),
        self_signed: cert.subject().as_raw() == cert.issuer().as_raw(),
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
        not_before_date: date_text(&validity.not_before),
        not_after_date: date_text(&validity.not_after),
    })
}

/// "Common name (Organization)", falling back to the full distinguished name.
fn name_text(name: &X509Name) -> String {
    let cn = name.iter_common_name().next().map(attribute_text);
    let org = name.iter_organization().next().map(attribute_text);
    match (cn, org) {
        (Some(c), Some(o)) if c != o => format!("{c} ({o})"),
        (Some(c), _) => c,
        (None, Some(o)) => o,
        (None, None) => name.to_string(),
    }
}

/// The text of one name part. Old certificates store some names (for example
/// wildcard names like `*.example.com`) as TeletexString, which `as_str` refuses;
/// those are read as plain Latin-1 text, which is right for ASCII.
fn attribute_text(attribute: &AttributeTypeAndValue) -> String {
    match attribute.as_str() {
        Ok(text) => text.to_string(),
        Err(_) => attribute.as_slice().iter().map(|&b| b as char).collect(),
    }
}

fn date_text(t: &ASN1Time) -> String {
    let d = t.to_datetime();
    format!("{:04}-{:02}-{:02}", d.year(), d.month() as u8, d.day())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ------------------------------------------------------------------ findings

fn analyze(probe: &Probe, label: &str, now: i64) -> Vec<Finding> {
    let mut out = Vec::new();

    if let Some(failure) = &probe.failure {
        out.extend(failure_findings(failure, label));
    }

    let info = match probe.chain.first() {
        Some(der) => match parse_cert(der) {
            Ok(info) => Some(info),
            Err(reason) => {
                out.push(Finding::new(
                    NAME,
                    Severity::Low,
                    "The server certificate could not be read",
                    format!("Sentinel received a certificate from {label} but could not read it ({reason}), so its dates and issuer were not checked."),
                    format!("Look at it yourself with:\nopenssl s_client -connect {label} -showcerts"),
                ));
                None
            }
        },
        None => None,
    };

    // Findings about the certificate itself. The certificate's details (who it was
    // issued to and by, and its dates) are added once, to the first of them.
    let mut cert_findings = Vec::new();
    match &probe.trust {
        Some(Trust::Verdict(Err(error))) => {
            cert_findings.extend(verdict_findings(error, info.as_ref(), label));
        }
        Some(Trust::TimedOut(limit)) => cert_findings.push(trust_timeout_finding(label, *limit)),
        Some(Trust::Verdict(Ok(()))) | None => {}
    }
    if let Some(info) = &info {
        cert_findings.extend(date_findings(info, now));
    }
    if let (Some(info), Some(first)) = (&info, cert_findings.first_mut()) {
        first.why.push('\n');
        first.why.push_str(&certificate_line(info));
    }
    out.extend(cert_findings);
    out
}

/// The system's certificate check did not answer in time. The dates were still checked.
fn trust_timeout_finding(label: &str, limit: Duration) -> Finding {
    Finding::new(
        NAME,
        Severity::Low,
        "Could not tell in time whether the certificate is trusted",
        format!(
            "The system's certificate check for {label} gave no answer within {} seconds, so \
             trust was not verified. It can be slow when it looks up revocation information \
             online and that is slow or blocked on your network. The certificate's dates were still checked.",
            limit.as_secs()
        ),
        format!(
            "Run the scan again. If it keeps happening, check that your network or proxy does not \
             block the certificate authority's servers. You can also look at the certificate yourself:\n\
             openssl s_client -connect {label} -showcerts"
        ),
    )
}

fn failure_findings(failure: &Failure, label: &str) -> Vec<Finding> {
    let finding = match failure {
        Failure::Connect(reason) => Finding::new(
            NAME,
            Severity::Medium,
            format!("Could not open a connection to {label}"),
            format!(
                "Sentinel could not reach the HTTPS port, so the certificate was not checked. \
                 If this site should work over HTTPS, visitors cannot use it securely. ({reason})"
            ),
            format!(
                "Make sure the server accepts HTTPS connections on that port and no firewall blocks it. \
                 Test it with:\nopenssl s_client -connect {label}"
            ),
        ),
        Failure::Timeout => Finding::new(
            NAME,
            Severity::Medium,
            format!("TLS handshake with {label} timed out"),
            "The server did not finish setting up the secure connection in time, \
             so the certificate was not checked.",
            "Check that the server answers on that port. If it is only slow, scan again with a longer limit:\n\
             sentinel scan <url> --timeout 30",
        ),
        Failure::Handshake(reason) => Finding::new(
            NAME,
            Severity::High,
            format!("TLS handshake with {label} failed"),
            format!(
                "Sentinel and the server could not agree on a secure connection ({reason}). \
                 Common causes: the port speaks plain HTTP, or the server only supports old \
                 TLS versions (1.0 or 1.1) that modern browsers refuse."
            ),
            "Enable TLS 1.2 and 1.3 on the server, for example in nginx:\nssl_protocols TLSv1.2 TLSv1.3;",
        ),
    };
    vec![finding]
}

/// Turns the operating system's "not trusted" answer into a finding.
fn verdict_findings(error: &RustlsError, info: Option<&CertInfo>, label: &str) -> Vec<Finding> {
    use CertificateError as C;
    let finding = match error {
        // Dates are explained (with the exact date) by `date_findings`.
        RustlsError::InvalidCertificate(
            C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. },
        ) if info.is_some() => return vec![],

        // A self-signed certificate is never trusted on its own. Depending on how it
        // was made, the system says "unknown issuer" or something less readable
        // (for example "CA used as end entity"), so any such answer ends up here.
        RustlsError::InvalidCertificate(C::UnknownIssuer | C::Other(_))
            if info.is_some_and(|i| i.self_signed) =>
        {
            Finding::new(
                NAME,
                Severity::High,
                "Certificate is self-signed",
                "The server signed its own certificate, so no trusted authority vouches for it. \
                 Browsers show a full-page warning, and anyone on the network could swap in a fake certificate without being noticed.",
                "Get a certificate from a trusted authority. A free option is Let's Encrypt:\n\
                 certbot --nginx -d your-domain.com",
            )
        }

        RustlsError::InvalidCertificate(C::UnknownIssuer) => Finding::new(
            NAME,
            Severity::High,
            "Certificate was issued by an authority that is not trusted",
            "Either the issuer is not in the trust store of common systems, or the server \
             forgot to send the intermediate certificate, so the chain cannot be followed up to a trusted root. \
             Browsers and apps may refuse the connection.",
            "Serve the full chain (your certificate plus the intermediate ones). With Let's Encrypt, \
             use fullchain.pem, not cert.pem:\nssl_certificate /etc/letsencrypt/live/your-domain.com/fullchain.pem;",
        ),

        RustlsError::InvalidCertificate(C::NotValidForName | C::NotValidForNameContext { .. }) => {
            Finding::new(
                NAME,
                Severity::High,
                format!("Certificate is not valid for the host name in {label}"),
                "The certificate was issued for other names, so browsers show a warning \
                 and cannot be sure they are talking to the right server.",
                "Get a certificate that lists this exact host name (including www. if you use it), for example:\n\
                 certbot --nginx -d your-domain.com -d www.your-domain.com",
            )
        }

        RustlsError::InvalidCertificate(C::Revoked) => Finding::new(
            NAME,
            Severity::High,
            "Certificate has been revoked",
            "The authority that issued it has withdrawn it, usually because the private key may have leaked.",
            "Replace it with a new certificate, and create a new private key for it.",
        ),

        other => Finding::new(
            NAME,
            Severity::High,
            "Certificate is not trusted",
            format!("The system's certificate check rejected it: {other}"),
            format!("Look at the certificate chain with:\nopenssl s_client -connect {label} -showcerts"),
        ),
    };
    vec![finding]
}

/// Expired, not valid yet, or running out soon.
fn date_findings(c: &CertInfo, now: i64) -> Vec<Finding> {
    if now > c.not_after {
        return vec![Finding::new(
            NAME,
            Severity::High,
            format!("Certificate has expired (on {})", c.not_after_date),
            "Browsers show a full-page security warning, and many apps and API clients refuse to connect at all.",
            "Renew the certificate now. With Let's Encrypt:\ncertbot renew\nthen reload the web server (nginx: nginx -s reload).",
        )];
    }
    if now < c.not_before {
        return vec![Finding::new(
            NAME,
            Severity::High,
            format!("Certificate is not valid yet (starts on {})", c.not_before_date),
            "Browsers reject a certificate until its start date. This also happens when the server's clock is wrong.",
            "Check the server's clock (date -u) and that the right certificate is installed.",
        )];
    }

    let days_left = (c.not_after - now).div_euclid(SECONDS_PER_DAY);
    let severity = if days_left <= URGENT_DAYS {
        Severity::High
    } else if days_left <= WARN_DAYS {
        Severity::Medium
    } else {
        return vec![];
    };
    let unit = if days_left == 1 { "day" } else { "days" };
    vec![Finding::new(
        NAME,
        severity,
        format!(
            "Certificate expires in {days_left} {unit} (on {})",
            c.not_after_date
        ),
        "If it is not renewed in time, visitors get a security warning and some apps stop working.",
        "Renew it now, and check that automatic renewal really works. With Let's Encrypt:\ncertbot renew --dry-run",
    )]
}

/// Who the certificate belongs to, who issued it, and for how long.
fn certificate_line(c: &CertInfo) -> String {
    let who = if c.self_signed {
        format!("{} (self-signed)", c.subject)
    } else {
        format!("{}, issued by {}", c.subject, c.issuer)
    };
    format!(
        "Certificate: {who}, valid {} to {}.",
        c.not_before_date, c.not_after_date
    )
}

// --------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{date_time_ymd, CertificateParams, DnType, DnValue, KeyPair};
    use tokio::{io::AsyncWriteExt, net::TcpListener};
    use tokio_rustls::{
        rustls::{
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
            ServerConfig,
        },
        TlsAcceptor,
    };

    // ---- pure logic (no network) ----

    const DAY: i64 = SECONDS_PER_DAY;
    const NOW: i64 = 1_800_000_000;

    fn cert_with(not_before: i64, not_after: i64) -> CertInfo {
        CertInfo {
            subject: "example.com".into(),
            issuer: "Some CA".into(),
            self_signed: false,
            not_before,
            not_after,
            not_before_date: "2026-01-01".into(),
            not_after_date: "2026-12-31".into(),
        }
    }

    #[test]
    fn healthy_certificate_has_no_date_findings() {
        let c = cert_with(NOW - 10 * DAY, NOW + 90 * DAY);
        assert!(date_findings(&c, NOW).is_empty());
    }

    #[test]
    fn expiry_warnings_follow_the_thresholds() {
        // A bit more than N whole days left counts as N days.
        let finding = |days: i64| date_findings(&cert_with(NOW - DAY, NOW + days * DAY + 60), NOW);
        assert!(finding(31).is_empty());
        assert_eq!(finding(30)[0].severity, Severity::Medium);
        assert_eq!(finding(8)[0].severity, Severity::Medium);
        assert_eq!(finding(7)[0].severity, Severity::High);
        assert_eq!(finding(0)[0].severity, Severity::High);
        assert!(finding(1)[0].title.contains("1 day "));
    }

    #[test]
    fn expired_certificate_is_high() {
        let c = cert_with(NOW - 100 * DAY, NOW - DAY);
        let f = date_findings(&c, NOW);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].title.contains("expired"));
    }

    #[test]
    fn certificate_from_the_future_is_high() {
        let c = cert_with(NOW + DAY, NOW + 90 * DAY);
        let f = date_findings(&c, NOW);
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].title.contains("not valid yet"));
    }

    #[test]
    fn untrusted_verdict_on_a_self_signed_certificate_says_so() {
        let mut c = cert_with(NOW - DAY, NOW + 90 * DAY);
        c.self_signed = true;
        let err = RustlsError::InvalidCertificate(CertificateError::UnknownIssuer);
        let f = verdict_findings(&err, Some(&c), "a.test:443");
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("self-signed"));
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn unreadable_verdict_on_a_self_signed_certificate_still_says_self_signed() {
        let mut c = cert_with(NOW - DAY, NOW + 90 * DAY);
        c.self_signed = true;
        let other =
            CertificateError::Other(tokio_rustls::rustls::OtherError(Arc::new(std::fmt::Error)));
        let f = verdict_findings(
            &RustlsError::InvalidCertificate(other),
            Some(&c),
            "a.test:443",
        );
        assert!(f[0].title.contains("self-signed"));
    }

    #[test]
    fn certificate_line_names_subject_issuer_and_dates() {
        let mut c = cert_with(NOW - DAY, NOW + 90 * DAY);
        assert_eq!(
            certificate_line(&c),
            "Certificate: example.com, issued by Some CA, valid 2026-01-01 to 2026-12-31."
        );
        c.self_signed = true;
        assert_eq!(
            certificate_line(&c),
            "Certificate: example.com (self-signed), valid 2026-01-01 to 2026-12-31."
        );
    }

    #[test]
    fn expired_verdict_is_left_to_the_date_finding() {
        let c = cert_with(NOW - 100 * DAY, NOW - DAY);
        let err = RustlsError::InvalidCertificate(CertificateError::Expired);
        assert!(verdict_findings(&err, Some(&c), "a.test:443").is_empty());
        // Without a readable certificate there is no date finding, so the verdict must speak.
        assert_eq!(verdict_findings(&err, None, "a.test:443").len(), 1);
    }

    #[test]
    fn wrong_name_is_high() {
        let err = RustlsError::InvalidCertificate(CertificateError::NotValidForName);
        let f = verdict_findings(&err, None, "a.test:443");
        assert_eq!(f[0].severity, Severity::High);
        assert!(f[0].title.contains("host name"));
    }

    // ---- the two steps are independent: a slow system check hides nothing ----

    /// DER bytes of a self-signed certificate.
    fn make_cert_der(valid_from: i32, valid_to: i32, common_name: DnValue) -> Vec<u8> {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.not_before = date_time_ymd(valid_from, 1, 1);
        params.not_after = date_time_ymd(valid_to, 1, 1);
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn timed_out_probe(der: Vec<u8>) -> Probe {
        Probe {
            chain: vec![der],
            failure: None,
            trust: Some(Trust::TimedOut(Duration::from_secs(5))),
        }
    }

    #[test]
    fn slow_system_check_is_reported_as_low_and_the_dates_still_count() {
        let der = make_cert_der(2020, 2099, DnValue::Utf8String("sentinel-test".into()));
        let findings = analyze(&timed_out_probe(der), "a.test:443", now_unix());
        assert_eq!(findings.len(), 1, "got {findings:#?}");
        assert_eq!(findings[0].severity, Severity::Low);
        assert!(findings[0].title.contains("Could not tell in time"));
        // The certificate was read without the system's help.
        assert!(
            findings[0].why.contains("sentinel-test"),
            "got {}",
            findings[0].why
        );
    }

    #[test]
    fn expired_certificate_is_found_even_when_the_system_check_is_too_slow() {
        let der = make_cert_der(2019, 2020, DnValue::Utf8String("old".into()));
        let findings = analyze(&timed_out_probe(der), "a.test:443", now_unix());
        let expired = findings
            .iter()
            .find(|f| f.title.contains("expired"))
            .unwrap_or_else(|| panic!("got {findings:#?}"));
        assert_eq!(expired.severity, Severity::High);
        assert!(findings
            .iter()
            .any(|f| f.title.contains("Could not tell in time")));
    }

    #[tokio::test]
    async fn deadline_returns_the_result_when_work_is_quick() {
        let answer = run_with_deadline(Duration::from_secs(5), || 42).await;
        assert_eq!(answer, Some(42));
    }

    #[tokio::test]
    async fn deadline_gives_up_on_work_that_takes_too_long() {
        let started = std::time::Instant::now();
        let answer = run_with_deadline(Duration::from_millis(150), || {
            std::thread::sleep(Duration::from_secs(3));
            42
        })
        .await;
        assert_eq!(answer, None);
        // We did not wait for the slow work.
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn old_style_teletex_names_are_read_correctly() {
        // Old certificates store wildcard names as TeletexString; this used to
        // fall back to printing the whole distinguished name.
        let teletex = DnValue::TeletexString("*.badssl.test".try_into().unwrap());
        let info = parse_cert(&make_cert_der(2020, 2099, teletex)).unwrap();
        assert_eq!(info.subject, "*.badssl.test");
    }

    // ---- against a local TLS server (no internet needed) ----

    // A generous timeout on purpose: Windows needs about 2 seconds to report a
    // refused connection, and "localhost" can mean two addresses (::1 and 127.0.0.1).
    fn settings() -> ScanSettings {
        ScanSettings {
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            max_redirects: 1,
            min_request_interval: Duration::ZERO,
        }
    }

    /// A TLS server on a free port with a self-signed certificate that is
    /// valid for `valid_from..valid_to` (years).
    async fn spawn_tls_server(valid_from: i32, valid_to: i32) -> u16 {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "sentinel-test");
        params.not_before = date_time_ymd(valid_from, 1, 1);
        params.not_after = date_time_ymd(valid_to, 1, 1);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(socket).await;
                });
            }
        });
        port
    }

    async fn inspect_port(port: u16) -> Vec<Finding> {
        inspect_url(&format!("https://localhost:{port}")).await
    }

    async fn inspect_url(url: &str) -> Vec<Finding> {
        let target = Target::parse(url).unwrap();
        TlsCheck::new(&settings()).inspect(&target).await.unwrap()
    }

    #[tokio::test]
    async fn self_signed_certificate_is_reported_and_still_read() {
        let port = spawn_tls_server(2020, 2099).await;
        let findings = inspect_port(port).await;

        let selfsigned = findings
            .iter()
            .find(|f| f.title.contains("self-signed"))
            .unwrap_or_else(|| panic!("got {findings:#?}"));
        assert_eq!(selfsigned.severity, Severity::High);

        // The certificate was read even though it is not trusted, and its details
        // are part of the finding (not a separate "nothing to fix" finding).
        assert!(
            selfsigned.why.contains("sentinel-test"),
            "got {}",
            selfsigned.why
        );
        assert!(
            selfsigned.why.contains("2099-01-01"),
            "got {}",
            selfsigned.why
        );
        assert!(findings.iter().all(|f| f.severity != Severity::Info));
    }

    #[tokio::test]
    async fn expired_certificate_is_reported_with_its_date() {
        let port = spawn_tls_server(2019, 2020).await;
        let findings = inspect_port(port).await;
        let expired = findings
            .iter()
            .find(|f| f.title.contains("expired"))
            .unwrap_or_else(|| panic!("got {findings:#?}"));
        assert_eq!(expired.severity, Severity::High);
        assert!(expired.title.contains("2020-01-01"));
        // The certificate details appear once, not on every finding.
        let with_details = findings
            .iter()
            .filter(|f| f.why.contains("Certificate: "))
            .count();
        assert_eq!(with_details, 1, "got {findings:#?}");
    }

    #[tokio::test]
    async fn closed_port_is_a_finding_not_an_error() {
        // Grab a free port, then close it so nothing is listening.
        let port = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        // The explicit IP address (not "localhost") means exactly one connection attempt.
        let findings = inspect_url(&format!("https://127.0.0.1:{port}")).await;
        assert_eq!(findings.len(), 1, "got {findings:#?}");
        assert_eq!(findings[0].severity, Severity::Medium);
        assert!(findings[0].title.contains("Could not open"));
    }

    #[tokio::test]
    async fn server_that_does_not_speak_tls_fails_the_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let _ = socket
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        let findings = inspect_port(port).await;
        assert_eq!(findings.len(), 1, "got {findings:#?}");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].title.contains("handshake"));
    }

    #[tokio::test]
    async fn silent_server_causes_a_timeout_finding() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            // Accept and then say nothing.
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        let target = Target::parse(&format!("https://localhost:{port}")).unwrap();
        let quick = ScanSettings {
            timeout: Duration::from_millis(300),
            ..settings()
        };
        let findings = TlsCheck::new(&quick).inspect(&target).await.unwrap();
        assert_eq!(findings.len(), 1, "got {findings:#?}");
        assert!(findings[0].title.contains("timed out"));
    }

    #[test]
    fn http_targets_are_checked_on_port_443() {
        let e = Endpoint::from_target(&Target::parse("http://example.com:8080").unwrap()).unwrap();
        assert_eq!(e.port, 443);
        let e = Endpoint::from_target(&Target::parse("https://example.com:8443").unwrap()).unwrap();
        assert_eq!(e.port, 8443);
        let e = Endpoint::from_target(&Target::parse("https://example.com").unwrap()).unwrap();
        assert_eq!(e.label, "example.com:443");
    }
}
