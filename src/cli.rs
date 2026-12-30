use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::cert::Certificate;
use crate::chain_check::Chain;
use crate::load;
use crate::reporting::{Finding, InspectError, Report, Severity};

fn finding_json(finding: &Finding) -> Value {
    json!({
        "code": finding.code,
        "severity": finding.severity.to_string(),
        "message": finding.message,
    })
}

fn extensions_json(cert: &Certificate) -> Value {
    let ext = &cert.extensions;
    json!({
        "san_dns": ext.san_dns,
        "san_ip": ext.san_ip,
        "san_email": ext.san_email,
        "san_uri": ext.san_uri,
        "ca": ext.basic_constraints_ca,
        "path_len": ext.basic_constraints_path_len,
        "key_usage": ext.key_usage,
        "extended_key_usage": ext.extended_key_usage,
        "authority_key_id": ext.authority_key_id,
        "subject_key_id": ext.subject_key_id,
        "critical_unknown": cert.critical_unknown_extensions,
    })
}

fn report_json(report: &Report) -> Value {
    json!({
        "subject": report.subject,
        "issuer": report.issuer,
        "serial_hex": report.serial_hex,
        "not_before": report.not_before,
        "not_after": report.not_after,
        "days_left": report.days_left,
        "key": report.key,
        "signature_algorithm": report.signature_algorithm,
        "sha256_fingerprint": report.sha256_fingerprint,
    })
}

/// Runs the command-line interface.
///
/// Takes command-line arguments (without program name) and I/O streams.
/// Returns the process exit code: 0 = ok, 1 = findings, 2 = error.
#[must_use]
pub fn run(
    args: Vec<String>,
    mut stdin: impl Read,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> i32 {
    let parsed = match parse_args(&args) {
        Ok(p) => p,
        Err(e) => {
            writeln!(stderr, "Error: {e}").ok();
            return 2;
        }
    };
    drop(args);

    let input_bytes = match read_input(parsed.file.as_ref(), &mut stdin) {
        Ok(b) => b,
        Err(e) => {
            writeln!(stderr, "Error reading input: {e}").ok();
            return 2;
        }
    };

    let certs = match load(&input_bytes) {
        Ok(c) => c,
        Err(e) => {
            writeln!(stderr, "Error parsing certificates: {e}").ok();
            return 2;
        }
    };

    let chain = Chain::check(&certs, parsed.now);
    // A host name identifies the leaf only; CA certificates do not carry it.
    let leaf = chain.ordered.first().copied();
    let mut has_findings = !chain.findings.is_empty();
    let mut certificate_entries = Vec::new();

    for (i, cert) in certs.iter().enumerate() {
        let report = match Report::of(cert, parsed.now) {
            Ok(r) => r,
            Err(e) => {
                writeln!(stderr, "Error building report: {e}").ok();
                return 2;
            }
        };
        let findings = certificate_findings(cert, &parsed, leaf == Some(i));
        has_findings |= !findings.is_empty();
        certificate_entries.push((cert, report, findings));
    }

    let exit_code = i32::from(has_findings);

    match parsed.format {
        OutputFormat::Text => {
            write_text(&mut stdout, &certificate_entries, &chain);
        }
        OutputFormat::Json => {
            write_json(&mut stdout, &certificate_entries, &chain, exit_code);
        }
    }

    exit_code
}

fn certificate_findings(cert: &Certificate, parsed: &Args, is_leaf: bool) -> Vec<Finding> {
    let mut findings = cert.check_validity(parsed.now, parsed.warn_days);
    if is_leaf
        && let Some(host) = &parsed.host
        && !cert.matches_host(host)
    {
        findings.push(Finding::new(
            "X509006",
            Severity::Error,
            format!("certificate does not match host {host}"),
        ));
    }
    findings
}

fn write_extensions(stdout: &mut impl Write, cert: &Certificate) {
    let ext = &cert.extensions;
    let names: Vec<&str> = [&ext.san_dns, &ext.san_ip, &ext.san_email, &ext.san_uri]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
    let lists = [
        ("Subject Alternative Names", names.join(", ")),
        ("Key Usage", ext.key_usage.join(", ")),
        ("Extended Key Usage", ext.extended_key_usage.join(", ")),
        (
            "Authority Key ID",
            ext.authority_key_id.clone().unwrap_or_default(),
        ),
        (
            "Subject Key ID",
            ext.subject_key_id.clone().unwrap_or_default(),
        ),
    ];
    for (name, value) in lists {
        if !value.is_empty() {
            writeln!(stdout, "  {name}: {value}").ok();
        }
    }
    let ca = match (ext.basic_constraints_ca, ext.basic_constraints_path_len) {
        (false, _) => "no".to_string(),
        (true, None) => "yes".to_string(),
        (true, Some(len)) => format!("yes (path length {len})"),
    };
    writeln!(stdout, "  CA: {ca}").ok();
}

fn write_text(
    stdout: &mut impl Write,
    entries: &[(&Certificate, Report, Vec<Finding>)],
    chain: &crate::ChainResult,
) {
    for (i, (cert, report, findings)) in entries.iter().enumerate() {
        writeln!(stdout, "Certificate {}:", i + 1).ok();
        writeln!(stdout, "  Subject: {}", report.subject).ok();
        writeln!(stdout, "  Issuer: {}", report.issuer).ok();
        write_extensions(stdout, cert);
        writeln!(stdout, "  Serial: {}", report.serial_hex).ok();
        writeln!(stdout, "  Not Before: {}", report.not_before).ok();
        writeln!(stdout, "  Not After: {}", report.not_after).ok();
        writeln!(stdout, "  Days Left: {}", report.days_left).ok();
        writeln!(stdout, "  Key: {}", report.key).ok();
        writeln!(
            stdout,
            "  Signature Algorithm: {}",
            report.signature_algorithm
        )
        .ok();
        writeln!(
            stdout,
            "  SHA-256 Fingerprint: {}",
            report.sha256_fingerprint
        )
        .ok();
        for f in findings {
            writeln!(stdout, "  [{}] {}: {}", f.severity, f.code, f.message).ok();
        }
    }
    writeln!(stdout, "Chain:").ok();
    writeln!(stdout, "  Order: {:?}", chain.ordered).ok();
    writeln!(stdout, "  Anchored: {}", chain.anchored).ok();
    writeln!(stdout, "  Signature Checked: {}", chain.signature_checked).ok();
    for f in &chain.findings {
        writeln!(stdout, "  [{}] {}: {}", f.severity, f.code, f.message).ok();
    }
}

fn write_json(
    stdout: &mut impl Write,
    entries: &[(&Certificate, Report, Vec<Finding>)],
    chain: &crate::ChainResult,
    exit_code: i32,
) {
    let certificates: Vec<Value> = entries
        .iter()
        .map(|(cert, report, findings)| {
            json!({
                "report": report_json(report),
                "extensions": extensions_json(cert),
                "findings": findings.iter().map(finding_json).collect::<Vec<_>>(),
            })
        })
        .collect();
    let output = json!({
        "certificates": certificates,
        "chain": {
            "ordered": chain.ordered,
            "findings": chain.findings.iter().map(finding_json).collect::<Vec<_>>(),
            "anchored": chain.anchored,
            "signature_checked": chain.signature_checked,
        },
        "exit_code": exit_code,
    });
    serde_json::to_writer_pretty(&mut *stdout, &output).ok();
    writeln!(stdout).ok();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

struct Args {
    file: Option<String>,
    host: Option<String>,
    now: i64,
    format: OutputFormat,
    warn_days: u32,
}

fn parse_args(args: &[String]) -> Result<Args, InspectError> {
    let mut file = None;
    let mut host = None;
    let mut now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| InspectError::InvalidTimestamp(e.to_string()))?
        .as_secs()
        .cast_signed();
    let mut format = OutputFormat::Text;
    let mut warn_days = 30;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                if i >= args.len() {
                    return Err(InspectError::InvalidArgument(
                        "missing value for --host".into(),
                    ));
                }
                host = Some(args[i].clone());
            }
            "--now" => {
                i += 1;
                if i >= args.len() {
                    return Err(InspectError::InvalidArgument(
                        "missing value for --now".into(),
                    ));
                }
                now = parse_iso8601(&args[i])?;
            }
            "--format" => {
                i += 1;
                if i >= args.len() {
                    return Err(InspectError::InvalidArgument(
                        "missing value for --format".into(),
                    ));
                }
                format = match args[i].as_str() {
                    "text" => OutputFormat::Text,
                    "json" => OutputFormat::Json,
                    other => {
                        return Err(InspectError::InvalidArgument(format!(
                            "unknown format: {other}"
                        )));
                    }
                };
            }
            "--warn-days" => {
                i += 1;
                if i >= args.len() {
                    return Err(InspectError::InvalidArgument(
                        "missing value for --warn-days".into(),
                    ));
                }
                warn_days = args[i]
                    .parse()
                    .map_err(|_| InspectError::InvalidArgument("invalid warn-days".into()))?;
            }
            s if s.starts_with('-') => {
                return Err(InspectError::InvalidArgument(format!(
                    "unknown option: {s}"
                )));
            }
            _ => {
                if file.is_some() {
                    return Err(InspectError::InvalidArgument(
                        "multiple input files specified".into(),
                    ));
                }
                file = Some(args[i].clone());
            }
        }
        i += 1;
    }

    Ok(Args {
        file,
        host,
        now,
        format,
        warn_days,
    })
}

fn parse_iso8601(s: &str) -> Result<i64, InspectError> {
    // Accept "YYYY-MM-DDTHH:MM:SSZ" only.
    let bytes = s.as_bytes();
    if !s.is_ascii()
        || bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return Err(InspectError::InvalidTimestamp(format!(
            "expected ISO8601 UTC like 2030-01-01T00:00:00Z, got {s}"
        )));
    }
    let year: i32 = parse_field(s, 0, 4, "year")?;
    let month: u32 = parse_field(s, 5, 7, "month")?;
    let day: u32 = parse_field(s, 8, 10, "day")?;
    let hour: u32 = parse_field(s, 11, 13, "hour")?;
    let minute: u32 = parse_field(s, 14, 16, "minute")?;
    let second: u32 = parse_field(s, 17, 19, "second")?;
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(InspectError::InvalidTimestamp(format!(
            "invalid date or time: {s}"
        )));
    }
    let days = days_from_civil(year, month, day);
    Ok(days * 86400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn parse_field<T: std::str::FromStr>(
    s: &str,
    start: usize,
    end: usize,
    name: &str,
) -> Result<T, InspectError> {
    let field = &s[start..end];
    // `parse` alone would accept a leading plus sign.
    if !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InspectError::InvalidTimestamp(format!("invalid {name}")));
    }
    field
        .parse()
        .map_err(|_| InspectError::InvalidTimestamp(format!("invalid {name}")))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y);
    let m = i64::from(m);
    let d = i64::from(d);
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn read_input(file: Option<&String>, stdin: &mut impl Read) -> Result<Vec<u8>, InspectError> {
    match file {
        Some(path) if path != "-" => std::fs::read(path).map_err(InspectError::from),
        _ => {
            let mut buf = Vec::new();
            stdin.read_to_end(&mut buf)?;
            Ok(buf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{OutputFormat, parse_args, parse_iso8601, run};
    use rcgen::{CertificateParams, KeyPair, date_time_ymd};

    fn pem_for(host: &str) -> String {
        let mut params = CertificateParams::new(vec![host.to_string()]).unwrap();
        params.not_before = date_time_ymd(2029, 1, 1);
        params.not_after = date_time_ymd(2031, 1, 1);
        let key = KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    /// Returns the PEM strings `(leaf, ca)`.
    fn chain_pems() -> (String, String) {
        use rcgen::{BasicConstraints, DnType, IsCa, Issuer};

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.not_before = date_time_ymd(2029, 1, 1);
        ca_params.not_after = date_time_ymd(2031, 1, 1);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec!["api.example.test".to_string()]).unwrap();
        leaf_params.not_before = date_time_ymd(2029, 1, 1);
        leaf_params.not_after = date_time_ymd(2031, 1, 1);
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "leaf");
        let issuer = Issuer::new(ca_params, &ca_key);
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        (leaf_cert.pem(), ca_cert.pem())
    }

    fn chain_pem() -> String {
        let (leaf, ca) = chain_pems();
        format!("{leaf}{ca}")
    }

    fn run_with(args: &[&str], stdin: &[u8]) -> (i32, String, String) {
        let args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(args, stdin, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn parses_iso8601_utc() {
        // 2030-01-01T00:00:00Z
        assert_eq!(
            parse_iso8601("2030-01-01T00:00:00Z").unwrap(),
            1_893_456_000
        );
        assert_eq!(parse_iso8601("1970-01-01T00:00:00Z").unwrap(), 0);
        assert!(parse_iso8601("2030-01-01").is_err());
        assert!(parse_iso8601("2030-01-01T00:00:00+00:00").is_err());
        assert!(parse_iso8601("2030-13-01T00:00:00Z").is_err());
        assert!(parse_iso8601("2030-01-32T00:00:00Z").is_err());
        assert!(parse_iso8601("2030-01-01T24:00:00Z").is_err());
        assert!(parse_iso8601("2030-01-01T00:60:00Z").is_err());
        assert!(parse_iso8601("2030-01-01T00:00:61Z").is_err());
        assert!(parse_iso8601("20xx-01-01T00:00:00Z").is_err());
    }

    #[test]
    fn parse_args_options_and_defaults() {
        let args: Vec<String> = vec![
            "file.pem".into(),
            "--host".into(),
            "h.test".into(),
            "--now".into(),
            "2030-01-01T00:00:00Z".into(),
            "--format".into(),
            "json".into(),
            "--warn-days".into(),
            "7".into(),
        ];
        let parsed = parse_args(&args).unwrap();
        assert_eq!(parsed.file.as_deref(), Some("file.pem"));
        assert_eq!(parsed.host.as_deref(), Some("h.test"));
        assert_eq!(parsed.now, 1_893_456_000);
        assert!(parsed.format == OutputFormat::Json);
        assert_eq!(parsed.warn_days, 7);

        let defaults = parse_args(&[]).unwrap();
        assert!(defaults.file.is_none());
        assert!(defaults.host.is_none());
        assert!(defaults.format == OutputFormat::Text);
        assert_eq!(defaults.warn_days, 30);
        assert!(defaults.now > 0);
    }

    #[test]
    fn parse_args_rejects_bad_arguments() {
        let cases: Vec<Vec<&str>> = vec![
            vec!["--host"],
            vec!["--now"],
            vec!["--format"],
            vec!["--warn-days"],
            vec!["--format", "xml"],
            vec!["--warn-days", "abc"],
            vec!["--now", "yesterday"],
            vec!["a.pem", "b.pem"],
            vec!["--unknown"],
        ];
        for case in cases {
            let args: Vec<String> = case.iter().map(|s| (*s).to_string()).collect();
            assert!(parse_args(&args).is_err(), "expected error for {case:?}");
        }
    }

    #[test]
    fn run_reads_stdin_in_text_and_json() {
        let pem = pem_for("api.example.test");

        let (code, out, _) = run_with(
            &[
                "--host",
                "api.example.test",
                "--now",
                "2030-01-01T00:00:00Z",
            ],
            pem.as_bytes(),
        );
        assert_eq!(code, 0);
        assert!(out.contains("Certificate 1:"));
        assert!(out.contains("api.example.test"));
        assert!(out.contains("Subject Alternative Names:"));

        let (code, out, _) = run_with(
            &["--now", "2030-01-01T00:00:00Z", "--format", "json"],
            pem.as_bytes(),
        );
        assert_eq!(code, 0);
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["certificates"].as_array().unwrap().len(), 1);
        assert!(value["chain"]["anchored"].as_bool().unwrap());
        assert!(value["chain"]["signature_checked"].as_bool().unwrap());
        assert!(
            value["chain"]["findings"].as_array().unwrap().is_empty(),
            "expected no chain findings, got {}",
            value["chain"]["findings"]
        );
    }

    #[test]
    fn run_reports_findings_with_exit_code_one() {
        let pem = pem_for("api.example.test");

        let (code, out, _) = run_with(
            &[
                "--host",
                "other.example.test",
                "--now",
                "2030-01-01T00:00:00Z",
                "--format",
                "json",
            ],
            pem.as_bytes(),
        );
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        let findings = value["certificates"][0]["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["code"], "X509006");
        assert_eq!(findings[0]["severity"], "error");

        let (code, out, _) = run_with(
            &[
                "--host",
                "other.example.test",
                "--now",
                "2030-01-01T00:00:00Z",
            ],
            pem.as_bytes(),
        );
        assert_eq!(code, 1);
        assert!(out.contains("X509006"));

        // Expiry warning within the default 30-day window.
        let (code, out, _) = run_with(
            &["--now", "2030-12-15T00:00:00Z", "--format", "json"],
            pem.as_bytes(),
        );
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        let findings = value["certificates"][0]["findings"].as_array().unwrap();
        assert!(findings.iter().any(|f| f["code"] == "X509002"));
    }

    #[test]
    fn run_checks_chain_in_text_and_json() {
        let pem = chain_pem();

        let (code, out, _) = run_with(&["--now", "2030-01-01T00:00:00Z"], pem.as_bytes());
        assert_eq!(code, 0);
        assert!(out.contains("Chain:"));
        assert!(out.contains("Anchored: true"));
        assert!(out.contains("Signature Checked: true"));

        let (code, out, _) = run_with(
            &["--now", "2030-01-01T00:00:00Z", "--format", "json"],
            pem.as_bytes(),
        );
        assert_eq!(code, 0);
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["chain"]["ordered"], serde_json::json!([0, 1]));
        assert!(value["chain"]["anchored"].as_bool().unwrap());
        assert!(value["chain"]["signature_checked"].as_bool().unwrap());
        assert!(
            value["chain"]["findings"].as_array().unwrap().is_empty(),
            "expected no chain findings, got {}",
            value["chain"]["findings"]
        );
    }

    #[test]
    fn run_reports_chain_findings() {
        // Root first, leaf second: the input order is wrong.
        let (leaf, ca) = chain_pems();
        let pem = format!("{ca}{leaf}");

        let (code, out, _) = run_with(&["--now", "2030-01-01T00:00:00Z"], pem.as_bytes());
        assert_eq!(code, 1);
        assert!(out.contains("Chain:"));
        assert!(out.contains("X509011"));

        let (code, out, _) = run_with(
            &["--now", "2030-01-01T00:00:00Z", "--format", "json"],
            pem.as_bytes(),
        );
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        let findings = value["chain"]["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["code"], "X509011");
        assert_eq!(value["chain"]["ordered"], serde_json::json!([1, 0]));
    }

    #[test]
    fn run_reports_missing_intermediate_for_single_leaf() {
        let (leaf, _ca) = chain_pems();

        let (code, out, _) = run_with(
            &["--now", "2030-01-01T00:00:00Z", "--format", "json"],
            leaf.as_bytes(),
        );
        assert_eq!(code, 1);
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        let findings = value["chain"]["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["code"], "X509010");
        assert!(!value["chain"]["anchored"].as_bool().unwrap());
    }

    #[test]
    fn run_returns_exit_code_two_on_errors() {
        let (code, _, err) = run_with(&[], b"not a certificate");
        assert_eq!(code, 2);
        assert!(err.contains("Error parsing certificates"));

        let (code, _, err) = run_with(&["--bogus"], b"");
        assert_eq!(code, 2);
        assert!(err.contains("unknown option"));

        let (code, _, err) = run_with(&["--now", "nope"], b"");
        assert_eq!(code, 2);
        assert!(err.contains("Error:"));

        let missing =
            std::env::temp_dir().join(format!("x509-inspector-missing-{}.pem", std::process::id()));
        let missing = missing.to_string_lossy().into_owned();
        let (code, _, err) = run_with(&[missing.as_str()], b"");
        assert_eq!(code, 2);
        assert!(err.contains("Error reading input"));
    }

    #[test]
    fn host_applies_to_the_leaf_only() {
        let (leaf, ca) = chain_pems();
        let args = [
            "--host",
            "api.example.test",
            "--now",
            "2030-01-01T00:00:00Z",
        ];
        let (code, out, err) = run_with(&args, format!("{leaf}{ca}").as_bytes());
        assert_eq!(code, 0, "stdout: {out}\nstderr: {err}");
        assert!(!out.contains("X509006"));

        let args = ["--host", "other.test", "--now", "2030-01-01T00:00:00Z"];
        let (code, out, _) = run_with(&args, format!("{leaf}{ca}").as_bytes());
        assert_eq!(code, 1);
        assert_eq!(out.matches("X509006").count(), 1);
    }

    #[test]
    fn extensions_are_printed() {
        let (leaf, ca) = chain_pems();
        let input = format!("{leaf}{ca}");
        let now = "2030-01-01T00:00:00Z";
        let (_, out, _) = run_with(&["--now", now], input.as_bytes());
        assert!(out.contains("  CA: no\n"), "{out}");
        assert!(out.contains("  CA: yes\n"), "{out}");
        assert!(out.contains("  Subject Key ID: "), "{out}");

        let (_, out, _) = run_with(&["--format", "json", "--now", now], input.as_bytes());
        let value: serde_json::Value = serde_json::from_str(&out).unwrap();
        let leaf_ext = &value["certificates"][0]["extensions"];
        assert_eq!(leaf_ext["san_dns"][0], "api.example.test");
        assert_eq!(leaf_ext["ca"], false);
        assert_eq!(value["certificates"][1]["extensions"]["ca"], true);
    }

    #[test]
    fn timestamps_are_strict() {
        for bad in [
            "2030-02-29T00:00:00Z",
            "2030-04-31T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2030-01-01T00:00:60Z",
            "+030-01-01T00:00:00Z",
            "20\u{e9}0-01-01T00:00:0Z",
            "2030-01-01T00:00:\u{e9}Z",
        ] {
            assert!(parse_iso8601(bad).is_err(), "accepted {bad}");
        }
        assert!(parse_iso8601("2028-02-29T00:00:00Z").is_ok());
        assert!(parse_iso8601("2000-02-29T23:59:59Z").is_ok());
    }
}
