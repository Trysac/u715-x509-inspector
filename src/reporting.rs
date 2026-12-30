use std::fmt;

use crate::cert::Certificate;

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational notice.
    Notice,
    /// Warning: not fatal but should be reviewed.
    Warning,
    /// Error: serious problem.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Notice => write!(f, "notice"),
            Self::Warning => write!(f, "warning"),
            Self::Error => write!(f, "error"),
        }
    }
}

/// A single finding with a machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Code such as "X509001".
    pub code: String,
    /// Severity.
    pub severity: Severity,
    /// Human-readable description.
    pub message: String,
}

impl Finding {
    /// Creates a new finding.
    #[must_use]
    pub fn new(code: &str, severity: Severity, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            severity,
            message: message.into(),
        }
    }
}

/// A report of a single certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Subject distinguished name.
    pub subject: String,
    /// Issuer distinguished name.
    pub issuer: String,
    /// Serial number as colon-separated hex.
    pub serial_hex: String,
    /// Not-before timestamp (Unix seconds).
    pub not_before: i64,
    /// Not-after timestamp (Unix seconds).
    pub not_after: i64,
    /// Days remaining until expiration (negative if expired).
    pub days_left: i64,
    /// Public key description.
    pub key: String,
    /// Signature algorithm.
    pub signature_algorithm: String,
    /// SHA-256 fingerprint of DER.
    pub sha256_fingerprint: String,
}

impl Report {
    /// Builds a report for `cert` at time `now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// Returns an error if the certificate times are invalid (unlikely).
    pub fn of(cert: &Certificate, now: i64) -> Result<Self, InspectError> {
        if cert.not_after < cert.not_before {
            return Err(InspectError::InvalidTimestamp(
                "certificate not_after precedes not_before".into(),
            ));
        }
        let days_left = (cert.not_after - now).div_euclid(86400);
        let serial_hex = cert
            .serial
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let key = match cert.key_size {
            Some(size) => format!("{} {size} bits", cert.key_algorithm),
            None => cert.key_algorithm.clone(),
        };
        Ok(Self {
            subject: cert.subject.clone(),
            issuer: cert.issuer.clone(),
            serial_hex,
            not_before: cert.not_before,
            not_after: cert.not_after,
            days_left,
            key,
            signature_algorithm: cert.signature_algorithm.clone(),
            sha256_fingerprint: cert.sha256_fingerprint(),
        })
    }
}

/// Errors that can occur during inspection.
#[derive(Debug)]
pub enum InspectError {
    /// No certificate found in input.
    NoCertificate,
    /// Failed to parse input.
    ParseError(String),
    /// I/O error when reading a file.
    IoError(std::io::Error),
    /// Invalid command-line arguments.
    InvalidArgument(String),
    /// Invalid timestamp format.
    InvalidTimestamp(String),
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCertificate => write!(f, "no certificate found"),
            Self::ParseError(msg) => write!(f, "parse error: {msg}"),
            Self::IoError(e) => write!(f, "I/O error: {e}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::InvalidTimestamp(msg) => write!(f, "invalid timestamp: {msg}"),
        }
    }
}

impl PartialEq for InspectError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::NoCertificate, Self::NoCertificate) => true,
            (Self::IoError(a), Self::IoError(b)) => a.kind() == b.kind(),
            (Self::ParseError(a), Self::ParseError(b))
            | (Self::InvalidArgument(a), Self::InvalidArgument(b))
            | (Self::InvalidTimestamp(a), Self::InvalidTimestamp(b)) => a == b,
            _ => false,
        }
    }
}

impl std::error::Error for InspectError {}

impl From<std::io::Error> for InspectError {
    fn from(e: std::io::Error) -> Self {
        Self::IoError(e)
    }
}

impl From<InspectError> for std::io::Error {
    fn from(e: InspectError) -> Self {
        std::io::Error::other(e)
    }
}

#[cfg(test)]
mod tests {
    use super::{Finding, InspectError, Report, Severity};
    use crate::cert::{Certificate, ExtensionsInfo};

    fn base_cert() -> Certificate {
        Certificate {
            der: vec![1, 2, 3],
            tbs_der: Vec::new(),
            signature: Vec::new(),
            public_key_der: Vec::new(),
            subject: "CN=leaf".to_string(),
            issuer: "CN=ca".to_string(),
            serial: vec![0x0a, 0xbc],
            not_before: 1_000,
            not_after: 1_000 + 86_400 * 10,
            key_algorithm: "EC".to_string(),
            key_size: None,
            signature_algorithm: "ECDSAWithSHA256".to_string(),
            extensions: ExtensionsInfo::default(),
            critical_unknown_extensions: Vec::new(),
        }
    }

    #[test]
    fn severity_display_and_order() {
        assert_eq!(Severity::Notice.to_string(), "notice");
        assert_eq!(Severity::Warning.to_string(), "warning");
        assert_eq!(Severity::Error.to_string(), "error");
        assert!(Severity::Notice < Severity::Warning);
        assert!(Severity::Warning < Severity::Error);
    }

    #[test]
    fn finding_new_and_equality() {
        let finding = Finding::new("X509000", Severity::Notice, "hello");
        assert_eq!(finding.code, "X509000");
        assert_eq!(finding.severity, Severity::Notice);
        assert_eq!(finding.message, "hello");
        assert_eq!(finding, Finding::new("X509000", Severity::Notice, "hello"));
    }

    #[test]
    fn report_formats_fields() {
        let cert = base_cert();
        let report = Report::of(&cert, 1_000 + 86_400 * 4).unwrap();
        assert_eq!(report.subject, "CN=leaf");
        assert_eq!(report.issuer, "CN=ca");
        assert_eq!(report.serial_hex, "0a:bc");
        assert_eq!(report.not_before, 1_000);
        assert_eq!(report.not_after, 1_000 + 86_400 * 10);
        assert_eq!(report.days_left, 6);
        assert_eq!(report.key, "EC");
        assert_eq!(report.signature_algorithm, "ECDSAWithSHA256");
        assert_eq!(report.sha256_fingerprint.len(), 64);

        let mut rsa = base_cert();
        rsa.key_algorithm = "RSA".to_string();
        rsa.key_size = Some(2048);
        let report = Report::of(&rsa, 1_000).unwrap();
        assert_eq!(report.key, "RSA 2048 bits");

        // Expired certificates report a negative number of days left.
        let expired = Report::of(&cert, 1_000 + 86_400 * 20).unwrap();
        assert_eq!(expired.days_left, -10);
    }

    #[test]
    fn report_rejects_inverted_validity() {
        let mut cert = base_cert();
        cert.not_before = 2_000;
        cert.not_after = 1_000;
        let err = Report::of(&cert, 1_500).unwrap_err();
        assert!(matches!(err, InspectError::InvalidTimestamp(_)));
        assert!(err.to_string().contains("invalid timestamp"));
    }

    #[test]
    fn error_display_and_equality() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        assert_eq!(
            InspectError::NoCertificate.to_string(),
            "no certificate found"
        );
        assert_eq!(
            InspectError::ParseError("bad".into()).to_string(),
            "parse error: bad"
        );
        assert!(
            InspectError::IoError(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied"
            ))
            .to_string()
            .contains("I/O error")
        );
        assert_eq!(
            InspectError::InvalidArgument("arg".into()).to_string(),
            "invalid argument: arg"
        );
        assert_eq!(
            InspectError::InvalidTimestamp("time".into()).to_string(),
            "invalid timestamp: time"
        );

        assert_eq!(InspectError::NoCertificate, InspectError::NoCertificate);
        assert_eq!(
            InspectError::ParseError("bad".into()),
            InspectError::ParseError("bad".into())
        );
        assert_ne!(
            InspectError::ParseError("bad".into()),
            InspectError::ParseError("other".into())
        );
        assert_eq!(
            InspectError::IoError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "other message"
            )),
            InspectError::IoError(io)
        );
        assert_ne!(
            InspectError::InvalidArgument("a".into()),
            InspectError::InvalidTimestamp("a".into())
        );

        let from_io: InspectError = std::io::Error::other("boom").into();
        assert!(matches!(from_io, InspectError::IoError(_)));
        let back: std::io::Error = InspectError::NoCertificate.into();
        assert_eq!(back.kind(), std::io::ErrorKind::Other);
    }
}
