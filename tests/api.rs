use rcgen::{
    BasicConstraints, CertificateParams, CertifiedKey, CustomExtension, DnType, IsCa, Issuer,
    KeyPair, date_time_ymd, generate_simple_self_signed,
};
use x509_inspector::{Certificate, Chain, InspectError, Report, Severity, load};

fn parsed(cert: &rcgen::Certificate) -> Certificate {
    let der = cert.der();
    load(der.as_ref()).unwrap().remove(0)
}

fn fixed_params(
    names: Vec<String>,
    not_before: (i32, u8, u8),
    not_after: (i32, u8, u8),
) -> CertificateParams {
    let mut params = CertificateParams::new(names).unwrap();
    params.not_before = date_time_ymd(not_before.0, not_before.1, not_before.2);
    params.not_after = date_time_ymd(not_after.0, not_after.1, not_after.2);
    params
}

#[test]
fn load_accepts_pem_multiple_and_der() {
    let alpha = generate_simple_self_signed(vec!["a.example.test".to_string()]).unwrap();
    let beta = generate_simple_self_signed(vec!["b.example.test".to_string()]).unwrap();
    let pem = format!("{}\n{}", alpha.cert.pem(), beta.cert.pem());
    let bundled = load(pem.as_bytes()).unwrap();
    assert_eq!(bundled.len(), 2);

    let der = alpha.cert.der();
    let single = load(der.as_ref()).unwrap();
    assert_eq!(single.len(), 1);
}

#[test]
fn load_returns_no_certificate_on_empty() {
    assert_eq!(load(b"").unwrap_err(), InspectError::NoCertificate);
    assert!(load(b"garbage is not a certificate").is_err());
    // A PEM document that holds no certificate.
    assert_eq!(
        load(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").unwrap_err(),
        InspectError::NoCertificate
    );
}

#[test]
fn report_fields_are_correct() {
    let params = fixed_params(
        vec!["report.example.test".to_string()],
        (2020, 1, 1),
        (2030, 1, 1),
    );
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let loaded = load(cert.der().as_ref()).unwrap();
    let report = Report::of(&loaded[0], 1_600_000_000).unwrap();
    assert_ne!(report.subject, "");
    assert_ne!(report.issuer, "");
    assert!(report.serial_hex.len() >= 2);
    assert!(report.not_before < report.not_after);
    assert!(report.days_left > 0);
    assert!(report.key.contains("ECDSA") || report.key.contains("EC"));
    assert!(
        report.signature_algorithm.contains("RSA") || report.signature_algorithm.contains("ECDSA")
    );
    assert_eq!(report.sha256_fingerprint.len(), 64);
}

#[test]
fn matches_host_uses_only_san_and_wildcard() {
    let params = fixed_params(
        vec![
            "api.example.test".to_string(),
            "*.example.test".to_string(),
            "alt.example.com".to_string(),
        ],
        (2020, 1, 1),
        (2040, 1, 1),
    );
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert = parsed(&cert);
    assert!(cert.matches_host("api.example.test"));
    assert!(cert.matches_host("foo.example.test"));
    assert!(!cert.matches_host("example.test"));
    assert!(!cert.matches_host("a.b.example.test"));
    assert!(!cert.matches_host("other.test"));
}

#[test]
fn extensions_are_decoded() {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = fixed_params(Vec::new(), (2020, 1, 1), (2040, 1, 1));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca = parsed(&ca_cert);
    assert!(ca.extensions.basic_constraints_ca);
    assert!(ca.extensions.subject_key_id.is_some());

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = fixed_params(
        vec!["api.example.test".to_string()],
        (2020, 1, 1),
        (2040, 1, 1),
    );
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "leaf");
    leaf_params.use_authority_key_identifier_extension = true;
    let issuer = Issuer::new(ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf = parsed(&leaf_cert);
    let expected = ["api.example.test".to_string()];
    assert_eq!(leaf.san_dns(), expected.as_slice());
    assert!(leaf.extensions.authority_key_id.is_some());
}

#[test]
fn expiry_findings() {
    let now = 1_600_000_000; // arbitrary fixed date
    let warn_days = 30;

    let key = KeyPair::generate().unwrap();
    let params = fixed_params(
        vec!["expired.example.test".to_string()],
        (2000, 1, 1),
        (2001, 1, 1),
    );
    let cert = params.self_signed(&key).unwrap();
    let cert = parsed(&cert);
    assert!(
        cert.check_validity(now, warn_days)
            .iter()
            .any(|f| f.code == "X509001")
    );

    let key = KeyPair::generate().unwrap();
    let params = fixed_params(
        vec!["soon.example.test".to_string()],
        (2020, 1, 1),
        (2020, 2, 1),
    );
    let cert = params.self_signed(&key).unwrap();
    let cert = parsed(&cert);
    let now_soon = 1_578_000_000; // roughly 2020-01-05
    assert!(
        cert.check_validity(now_soon, warn_days)
            .iter()
            .any(|f| f.code == "X509002")
    );

    let key = KeyPair::generate().unwrap();
    let params = fixed_params(
        vec!["future.example.test".to_string()],
        (2030, 1, 1),
        (2031, 1, 1),
    );
    let cert = params.self_signed(&key).unwrap();
    let cert = parsed(&cert);
    assert!(
        cert.check_validity(now, warn_days)
            .iter()
            .any(|f| f.code == "X509003")
    );
}

fn sample_certificate() -> Certificate {
    Certificate {
        der: Vec::new(),
        tbs_der: Vec::new(),
        signature: Vec::new(),
        public_key_der: Vec::new(),
        subject: "CN=test".to_string(),
        issuer: "CN=test".to_string(),
        serial: vec![1],
        not_before: 0,
        not_after: 4_000_000_000,
        key_algorithm: "RSA".to_string(),
        key_size: Some(2048),
        signature_algorithm: "SHA256WithRSA".to_string(),
        extensions: x509_inspector::cert::ExtensionsInfo::default(),
        critical_unknown_extensions: Vec::new(),
    }
}

#[test]
fn weak_rsa_key_finding() {
    let mut cert = sample_certificate();
    assert!(
        !cert
            .check_validity(1_000, 30)
            .iter()
            .any(|f| f.code == "X509004")
    );
    cert.key_size = Some(1024);
    let findings = cert.check_validity(1_000, 30);
    assert!(findings.iter().any(|f| f.code == "X509004"));
    assert_eq!(
        findings
            .iter()
            .find(|f| f.code == "X509004")
            .map(|f| f.severity),
        Some(Severity::Warning)
    );
}

#[test]
fn weak_signature_algorithm_finding() {
    let mut cert = sample_certificate();
    cert.signature_algorithm = "SHA1WithRSA".to_string();
    assert!(
        cert.check_validity(1_000, 30)
            .iter()
            .any(|f| f.code == "X509005")
    );
    cert.signature_algorithm = "MD5WithRSA".to_string();
    assert!(
        cert.check_validity(1_000, 30)
            .iter()
            .any(|f| f.code == "X509005")
    );
    cert.signature_algorithm = "SHA256WithRSA".to_string();
    assert!(
        !cert
            .check_validity(1_000, 30)
            .iter()
            .any(|f| f.code == "X509005")
    );
}

#[test]
fn unknown_critical_extension() {
    let mut params = fixed_params(
        vec!["unknown.example.test".to_string()],
        (2020, 1, 1),
        (2040, 1, 1),
    );
    let mut ext = CustomExtension::from_oid_content(&[1, 2, 3, 4, 5], b"test".to_vec());
    ext.set_criticality(true);
    params.custom_extensions.push(ext);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert = parsed(&cert);
    let findings = cert.check_validity(1_600_000_000, 30);
    assert!(findings.iter().any(|f| f.code == "X509007"));
}

#[test]
fn chain_check_order_and_missing() {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = fixed_params(Vec::new(), (2020, 1, 1), (2040, 1, 1));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Test CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = fixed_params(
        vec!["leaf.example.test".to_string()],
        (2020, 1, 1),
        (2040, 1, 1),
    );
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "leaf");
    let issuer = Issuer::new(ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let ca = parsed(&ca_cert);
    let leaf = parsed(&leaf_cert);
    let now = 1_600_000_000;

    // Correct order: leaf then CA
    let result = Chain::check(&[leaf.clone(), ca.clone()], now);
    assert!(
        result.findings.is_empty(),
        "expected no findings, got {:?}",
        result.findings
    );
    assert!(
        result.anchored,
        "chain should be anchored (self-signed root)"
    );
    assert!(result.signature_checked);
    assert_eq!(result.ordered, vec![0, 1]);

    // Missing intermediate: only leaf provided
    let result = Chain::check(std::slice::from_ref(&leaf), now);
    assert!(result.findings.iter().any(|f| f.code == "X509010"));
    assert!(
        !result.anchored,
        "anchored: false when the last certificate is not self-signed"
    );

    // Wrong order: CA then leaf
    let result = Chain::check(&[ca.clone(), leaf.clone()], now);
    assert!(result.findings.iter().any(|f| f.code == "X509011"));
    assert_eq!(result.ordered, vec![1, 0]);

    // Fixtures are created in memory with rcgen and fixed dates;
    // no private key is stored in the repository.
}
#[test]
fn missing_intermediate_reports_only_missing_code() {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = fixed_params(Vec::new(), (2020, 1, 1), (2040, 1, 1));
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Missing CA");

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = fixed_params(
        vec!["leaf.example.test".to_string()],
        (2020, 1, 1),
        (2040, 1, 1),
    );
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "leaf");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &Issuer::new(ca_params, &ca_key))
        .unwrap();

    let mut root_params = fixed_params(Vec::new(), (2020, 1, 1), (2040, 1, 1));
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_params
        .distinguished_name
        .push(DnType::CommonName, "Other Root");
    let root_key = KeyPair::generate().unwrap();
    let root_cert = root_params.self_signed(&root_key).unwrap();

    let leaf = parsed(&leaf_cert);
    let root = parsed(&root_cert);

    // The supplied order is fine (leaf first); only the intermediate is missing,
    // so no generic "wrong order" finding may be reported.
    let result = Chain::check(&[leaf, root], 1_600_000_000);
    let codes: Vec<&str> = result.findings.iter().map(|f| f.code.as_str()).collect();
    assert_eq!(codes, vec!["X509010"]);
    assert!(!result.anchored);
}

#[test]
fn chain_not_anchored() {
    let cert = generate_simple_self_signed(vec!["self.example.test".to_string()]).unwrap();
    let der = cert.cert.der();
    let cert = load(der.as_ref()).unwrap().remove(0);
    let result = Chain::check(&[cert], 1_600_000_000);
    assert!(result.anchored, "self-signed should be anchored");
    assert!(
        result.findings.is_empty(),
        "expected no findings, got {:?}",
        result.findings
    );
}

#[test]
fn simple_self_signed_has_expected_fields() {
    let CertifiedKey { cert, .. } =
        generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
    let der = cert.der();
    let loaded = load(der.as_ref()).unwrap();
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].matches_host("example.test"));
}
