use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::Pem;
use x509_parser::prelude::parse_x509_certificate;
use x509_parser::signature_algorithm::RsaSsaPssParams;

use crate::reporting::{Finding, InspectError, Severity};

/// A parsed X.509 certificate with all information required for inspection,
/// including raw DER for fingerprint and signature verification.
#[derive(Debug, Clone)]
pub struct Certificate {
    /// Full DER encoding of the certificate.
    pub der: Vec<u8>,
    /// DER of the TBS (to-be-signed) portion.
    pub tbs_der: Vec<u8>,
    /// Signature value.
    pub signature: Vec<u8>,
    /// DER of subjectPublicKeyInfo (for issuer key verification).
    pub public_key_der: Vec<u8>,
    /// Subject as a string.
    pub subject: String,
    /// Issuer as a string.
    pub issuer: String,
    /// Serial number as big-endian bytes.
    pub serial: Vec<u8>,
    /// Not-before timestamp (Unix seconds).
    pub not_before: i64,
    /// Not-after timestamp (Unix seconds).
    pub not_after: i64,
    /// Public key algorithm name (e.g., "RSA").
    pub key_algorithm: String,
    /// Public key size in bits (for RSA).
    pub key_size: Option<u32>,
    /// Signature algorithm name.
    pub signature_algorithm: String,
    /// Extensions metadata.
    pub extensions: ExtensionsInfo,
    /// Critical extensions with unknown OIDs.
    pub critical_unknown_extensions: Vec<String>,
}

/// Parsed extension information.
#[derive(Debug, Clone, Default)]
pub struct ExtensionsInfo {
    /// Subject alternative names of type DNS; the only ones used for host matching.
    pub san_dns: Vec<String>,
    /// Subject alternative names of type IP address, in text form.
    pub san_ip: Vec<String>,
    /// Subject alternative names of type email address.
    pub san_email: Vec<String>,
    /// Subject alternative names of type URI.
    pub san_uri: Vec<String>,
    /// Basic constraints: CA flag.
    pub basic_constraints_ca: bool,
    /// Basic constraints: path length constraint (if present).
    pub basic_constraints_path_len: Option<u32>,
    /// Key usage bits as strings.
    pub key_usage: Vec<String>,
    /// Extended key usages: a name when known, otherwise the dotted OID.
    pub extended_key_usage: Vec<String>,
    /// Authority key identifier (hex).
    pub authority_key_id: Option<String>,
    /// Subject key identifier (hex).
    pub subject_key_id: Option<String>,
}

impl Certificate {
    /// Returns the subject alternative names as a list of DNS names.
    #[must_use]
    pub fn san_dns(&self) -> &[String] {
        &self.extensions.san_dns
    }

    /// Checks whether the certificate matches a hostname.
    /// Only uses DNS subject alternative names; wildcards cover exactly one label.
    #[must_use]
    pub fn matches_host(&self, host: &str) -> bool {
        let host = host.strip_suffix('.').unwrap_or(host);
        for pattern in &self.extensions.san_dns {
            if pattern_matches(host, pattern) {
                return true;
            }
        }
        false
    }

    /// Produces findings about expiry, weak key, weak signature algorithm, and
    /// unknown critical extensions.
    #[must_use]
    pub fn check_validity(&self, now: i64, warn_days: u32) -> Vec<Finding> {
        let mut findings = Vec::new();

        if now > self.not_after {
            findings.push(Finding::new(
                "X509001",
                Severity::Error,
                "certificate has expired",
            ));
        } else if now > self.not_after - i64::from(warn_days) * 86400 {
            findings.push(Finding::new(
                "X509002",
                Severity::Warning,
                format!("certificate expires within {warn_days} days"),
            ));
        }

        if now < self.not_before {
            findings.push(Finding::new(
                "X509003",
                Severity::Warning,
                "certificate is not yet valid",
            ));
        }

        if let Some(size) = self.key_size
            && self.key_algorithm == "RSA"
            && size < 2048
        {
            findings.push(Finding::new(
                "X509004",
                Severity::Warning,
                format!("RSA key size {size} bits is less than 2048"),
            ));
        }

        let sig_upper = self.signature_algorithm.to_ascii_uppercase();
        if sig_upper.contains("SHA1") || sig_upper.contains("MD5") {
            findings.push(Finding::new(
                "X509005",
                Severity::Warning,
                "weak signature algorithm: SHA-1 or MD5",
            ));
        }

        for oid in &self.critical_unknown_extensions {
            findings.push(Finding::new(
                "X509007",
                Severity::Error,
                format!("unknown critical extension: {oid}"),
            ));
        }

        findings
    }

    /// Computes SHA-256 fingerprint of the DER encoding.
    #[must_use]
    pub fn sha256_fingerprint(&self) -> String {
        hex_encode(&sha256(&self.der))
    }
}

fn pattern_matches(host: &str, pattern: &str) -> bool {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern);
    if !pattern.contains('*') {
        return host.eq_ignore_ascii_case(pattern);
    }
    // Wildcard must be in left-most label only.
    let parts: Vec<&str> = pattern.split('.').collect();
    if parts.first() != Some(&"*") {
        return false;
    }
    let host_parts: Vec<&str> = host.split('.').collect();
    if host_parts.len() != parts.len() || host_parts[0].is_empty() {
        return false;
    }
    // Compare all labels except the first.
    parts[1..]
        .iter()
        .zip(host_parts[1..].iter())
        .all(|(p, h)| p.eq_ignore_ascii_case(h))
}

/// Loads one or more certificates from PEM (multiple blocks) or a single DER.
///
/// Text before, between and after PEM blocks is ignored, and so are PEM blocks
/// that are not certificates.
///
/// # Errors
///
/// Returns [`InspectError::NoCertificate`] if the input is blank or has no
/// certificate block, and a parse error when the input cannot be decoded or
/// when bytes follow the certificate.
pub fn load(bytes: &[u8]) -> Result<Vec<Certificate>, InspectError> {
    let mut certs = Vec::new();
    if bytes.trim_ascii().is_empty() {
        return Err(InspectError::NoCertificate);
    }
    // A DER certificate starts with a SEQUENCE tag, so a marker inside one of
    // its fields does not turn it into PEM.
    let pem_start = if bytes.first() == Some(&0x30) && parse_x509_certificate(bytes).is_ok() {
        None
    } else {
        find_pem_start(bytes)
    };
    if let Some(start) = pem_start {
        for pem in Pem::iter_from_buffer(&bytes[start..]) {
            let pem = pem.map_err(|e| InspectError::ParseError(e.to_string()))?;
            if pem.label != "CERTIFICATE" {
                continue;
            }
            certs.push(parse_single_der(&pem.contents)?);
        }
        if certs.is_empty() {
            return Err(InspectError::NoCertificate);
        }
    } else {
        certs.push(parse_single_der(bytes).map_err(|e| match e {
            InspectError::ParseError(_) => {
                InspectError::ParseError("input is neither PEM nor valid DER".into())
            }
            other => other,
        })?);
    }
    Ok(certs)
}

/// Finds the first PEM header that starts a line.
fn find_pem_start(bytes: &[u8]) -> Option<usize> {
    const MARKER: &[u8] = b"-----BEGIN ";
    bytes
        .windows(MARKER.len())
        .enumerate()
        .find(|(i, window)| *window == MARKER && (*i == 0 || bytes[i - 1].is_ascii_whitespace()))
        .map(|(i, _)| i)
}

fn parse_single_der(der: &[u8]) -> Result<Certificate, InspectError> {
    let (rest, parsed) =
        parse_x509_certificate(der).map_err(|e| InspectError::ParseError(e.to_string()))?;
    if !rest.is_empty() {
        return Err(InspectError::ParseError(format!(
            "{} unexpected bytes after the certificate",
            rest.len()
        )));
    }

    let tbs_der = parsed.tbs_certificate.as_ref().to_vec();
    let signature = parsed.signature_value.data.to_vec();
    let public_key_der = parsed.tbs_certificate.subject_pki.raw.to_vec();

    let subject = parsed.subject().to_string();
    let issuer = parsed.issuer().to_string();
    let serial = parsed.tbs_certificate.serial.to_bytes_be();
    let not_before = parsed.validity().not_before.timestamp();
    let not_after = parsed.validity().not_after.timestamp();

    let key_algorithm = match parsed
        .tbs_certificate
        .subject_pki
        .algorithm
        .algorithm
        .to_id_string()
        .as_str()
    {
        "1.2.840.113549.1.1.1" => "RSA".to_string(),
        "1.2.840.10045.2.1" => "EC".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => other.to_string(),
    };

    let key_size = if key_algorithm == "RSA" {
        extract_rsa_key_size(&parsed.tbs_certificate.subject_pki.subject_public_key.data)
    } else {
        None
    };

    let signature_oid = parsed.signature_algorithm.algorithm.to_id_string();
    let signature_algorithm = if signature_oid == RSASSA_PSS_OID {
        pss_name(
            parsed
                .signature_algorithm
                .parameters
                .as_ref()
                .and_then(|p| RsaSsaPssParams::try_from(p).ok())
                .map(|p| p.hash_algorithm_oid().to_id_string())
                .as_deref(),
        )
    } else {
        signature_algorithm_name(&signature_oid)
    };

    let (extensions, critical_unknown) = parse_extensions(&parsed);

    Ok(Certificate {
        der: der.to_vec(),
        tbs_der,
        signature,
        public_key_der,
        subject,
        issuer,
        serial,
        not_before,
        not_after,
        key_algorithm,
        key_size,
        signature_algorithm,
        extensions,
        critical_unknown_extensions: critical_unknown,
    })
}

fn parse_extensions(parsed: &X509Certificate<'_>) -> (ExtensionsInfo, Vec<String>) {
    let mut extensions = ExtensionsInfo::default();
    let mut critical_unknown = Vec::new();
    for ext in parsed.extensions() {
        let oid = ext.oid.to_id_string();
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(dns) => extensions.san_dns.push((*dns).to_string()),
                        GeneralName::RFC822Name(email) => {
                            extensions.san_email.push((*email).to_string());
                        }
                        GeneralName::URI(uri) => extensions.san_uri.push((*uri).to_string()),
                        GeneralName::IPAddress(ip) => extensions.san_ip.push(ip_text(ip)),
                        _ => {}
                    }
                }
            }
            ParsedExtension::BasicConstraints(bc) => {
                extensions.basic_constraints_ca = bc.ca;
                extensions.basic_constraints_path_len = bc.path_len_constraint;
            }
            ParsedExtension::KeyUsage(ku) => {
                collect_key_usage(*ku, &mut extensions.key_usage);
            }
            ParsedExtension::ExtendedKeyUsage(eku) => {
                collect_extended_key_usage(eku, &mut extensions.extended_key_usage);
            }
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                if let Some(key_id) = &aki.key_identifier {
                    extensions.authority_key_id = Some(hex_encode(key_id.0));
                }
            }
            ParsedExtension::SubjectKeyIdentifier(ski) => {
                extensions.subject_key_id = Some(hex_encode(ski.0));
            }
            ParsedExtension::UnsupportedExtension { .. } | ParsedExtension::ParseError { .. }
                if ext.critical =>
            {
                critical_unknown.push(oid);
            }
            _ => {}
        }
    }
    (extensions, critical_unknown)
}

/// Formats an IP address name; bytes of any other length are shown as hex.
fn ip_text(bytes: &[u8]) -> String {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        std::net::Ipv4Addr::from(v4).to_string()
    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        std::net::Ipv6Addr::from(v6).to_string()
    } else {
        hex_encode(bytes)
    }
}

fn collect_key_usage(ku: x509_parser::extensions::KeyUsage, out: &mut Vec<String>) {
    let flags = [
        (ku.digital_signature(), "digitalSignature"),
        (ku.non_repudiation(), "nonRepudiation"),
        (ku.key_encipherment(), "keyEncipherment"),
        (ku.data_encipherment(), "dataEncipherment"),
        (ku.key_agreement(), "keyAgreement"),
        (ku.key_cert_sign(), "keyCertSign"),
        (ku.crl_sign(), "cRLSign"),
        (ku.encipher_only(), "encipherOnly"),
        (ku.decipher_only(), "decipherOnly"),
    ];
    for (present, name) in flags {
        if present {
            out.push(name.to_string());
        }
    }
}

fn collect_extended_key_usage(
    eku: &x509_parser::extensions::ExtendedKeyUsage<'_>,
    out: &mut Vec<String>,
) {
    let flags = [
        (eku.any, "anyExtendedKeyUsage"),
        (eku.server_auth, "serverAuth"),
        (eku.client_auth, "clientAuth"),
        (eku.code_signing, "codeSigning"),
        (eku.email_protection, "emailProtection"),
        (eku.time_stamping, "timeStamping"),
        (eku.ocsp_signing, "ocspSigning"),
    ];
    for (present, name) in flags {
        if present {
            out.push(name.to_string());
        }
    }
    out.extend(
        eku.other
            .iter()
            .map(x509_parser::asn1_rs::Oid::to_id_string),
    );
}

const RSASSA_PSS_OID: &str = "1.2.840.113549.1.1.10";

/// Names an RSASSA-PSS signature with its hash. The hash is `None` when the
/// parameters are absent or unreadable; SHA-1 is the default of the standard.
fn pss_name(hash_oid: Option<&str>) -> String {
    match hash_oid {
        Some("1.3.14.3.2.26") => "RSASSA-PSS-SHA1".to_string(),
        Some("2.16.840.1.101.3.4.2.1") => "RSASSA-PSS-SHA256".to_string(),
        Some("2.16.840.1.101.3.4.2.2") => "RSASSA-PSS-SHA384".to_string(),
        Some("2.16.840.1.101.3.4.2.3") => "RSASSA-PSS-SHA512".to_string(),
        Some(other) => format!("RSASSA-PSS ({other})"),
        None => "RSASSA-PSS".to_string(),
    }
}

fn signature_algorithm_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => "SHA1WithRSA".to_string(),
        "1.2.840.10040.4.3" => "DSAWithSHA1".to_string(),
        "1.2.840.113549.1.1.4" => "MD5WithRSA".to_string(),
        "1.2.840.113549.1.1.11" => "SHA256WithRSA".to_string(),
        "1.2.840.113549.1.1.12" => "SHA384WithRSA".to_string(),
        "1.2.840.113549.1.1.13" => "SHA512WithRSA".to_string(),
        RSASSA_PSS_OID => "RSASSA-PSS".to_string(),
        "1.2.840.10045.4.1" => "ECDSAWithSHA1".to_string(),
        "1.2.840.10045.4.3.2" => "ECDSAWithSHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ECDSAWithSHA384".to_string(),
        "1.2.840.10045.4.3.4" => "ECDSAWithSHA512".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        "1.3.101.113" => "Ed448".to_string(),
        other => other.to_string(),
    }
}

fn extract_rsa_key_size(public_key: &[u8]) -> Option<u32> {
    // public_key is the BIT STRING content: DER SEQUENCE of two INTEGERs.
    if public_key.first() != Some(&0x30) {
        return None;
    }
    let (seq, _) = der_read_element(public_key)?;
    let (modulus, _) = der_read_integer(seq)?;
    // Leading zero byte may be present for positive integers.
    let modulus = if modulus.first() == Some(&0) {
        &modulus[1..]
    } else {
        modulus
    };
    let first = *modulus.first()?;
    let byte_count = u32::try_from(modulus.len()).ok()?;
    Some(byte_count * 8 - first.leading_zeros())
}

/// Reads a DER TLV: returns `(content, rest)`.
fn der_read_element(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let mut idx = 1;
    let len_byte = data[idx];
    idx += 1;
    let len = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || idx + num_bytes > data.len() {
            return None;
        }
        let mut len = 0usize;
        for b in &data[idx..idx + num_bytes] {
            len = (len << 8) | (*b as usize);
        }
        idx += num_bytes;
        len
    };
    let end = idx.checked_add(len)?;
    Some((data.get(idx..end)?, data.get(end..)?))
}

/// Reads a DER INTEGER: returns `(content, rest)`.
fn der_read_integer(data: &[u8]) -> Option<(&[u8], &[u8])> {
    if data.first() != Some(&0x02) {
        return None;
    }
    der_read_element(data)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut words = [0u32; 64];
        for (i, word) in words.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let sigma0 = words[i - 15].rotate_right(7)
                ^ words[i - 15].rotate_right(18)
                ^ (words[i - 15] >> 3);
            let sigma1 = words[i - 2].rotate_right(17)
                ^ words[i - 2].rotate_right(19)
                ^ (words[i - 2] >> 10);
            words[i] = words[i - 16]
                .wrapping_add(sigma0)
                .wrapping_add(words[i - 7])
                .wrapping_add(sigma1);
        }

        let mut va = state[0];
        let mut vb = state[1];
        let mut vc = state[2];
        let mut vd = state[3];
        let mut ve = state[4];
        let mut vf = state[5];
        let mut vg = state[6];
        let mut vh = state[7];

        for i in 0..64 {
            let sigma1 = ve.rotate_right(6) ^ ve.rotate_right(11) ^ ve.rotate_right(25);
            let ch = (ve & vf) ^ ((!ve) & vg);
            let temp1 = vh
                .wrapping_add(sigma1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(words[i]);
            let sigma0 = va.rotate_right(2) ^ va.rotate_right(13) ^ va.rotate_right(22);
            let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
            let temp2 = sigma0.wrapping_add(maj);

            vh = vg;
            vg = vf;
            vf = ve;
            ve = vd.wrapping_add(temp1);
            vd = vc;
            vc = vb;
            vb = va;
            va = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(va);
        state[1] = state[1].wrapping_add(vb);
        state[2] = state[2].wrapping_add(vc);
        state[3] = state[3].wrapping_add(vd);
        state[4] = state[4].wrapping_add(ve);
        state[5] = state[5].wrapping_add(vf);
        state[6] = state[6].wrapping_add(vg);
        state[7] = state[7].wrapping_add(vh);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        der_read_element, der_read_integer, extract_rsa_key_size, hex_encode, ip_text,
        pattern_matches, pss_name, sha256, signature_algorithm_name,
    };

    #[test]
    fn pattern_matches_wildcard() {
        assert!(pattern_matches("api.example.test", "*.example.test"));
        assert!(!pattern_matches("example.test", "*.example.test"));
        assert!(!pattern_matches("a.b.example.test", "*.example.test"));
        assert!(!pattern_matches(".example.test", "*.example.test"));
        assert!(pattern_matches("api.example.test", "*.example.test."));
    }

    #[test]
    fn pss_names_carry_the_hash() {
        let cases = [
            (Some("1.3.14.3.2.26"), "RSASSA-PSS-SHA1"),
            (Some("2.16.840.1.101.3.4.2.1"), "RSASSA-PSS-SHA256"),
            (Some("2.16.840.1.101.3.4.2.2"), "RSASSA-PSS-SHA384"),
            (Some("2.16.840.1.101.3.4.2.3"), "RSASSA-PSS-SHA512"),
            (Some("1.2.3"), "RSASSA-PSS (1.2.3)"),
            (None, "RSASSA-PSS"),
        ];
        for (oid, expected) in cases {
            assert_eq!(pss_name(oid), expected);
        }
    }

    #[test]
    fn ip_names_are_formatted() {
        assert_eq!(ip_text(&[192, 0, 2, 7]), "192.0.2.7");
        let mut v6 = [0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[2] = 0x0d;
        v6[3] = 0xb8;
        v6[15] = 1;
        assert_eq!(ip_text(&v6), "2001:db8::1");
        assert_eq!(ip_text(&[1, 2, 3]), "010203");
    }

    #[test]
    fn other_names_and_usages_are_decoded() {
        use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, KeyPair, SanType};

        let mut params = CertificateParams::new(vec!["api.example.test".to_string()]).unwrap();
        params.subject_alt_names.extend([
            SanType::IpAddress("192.0.2.7".parse().unwrap()),
            SanType::Rfc822Name("ops@example.test".try_into().unwrap()),
            SanType::URI("https://example.test/id".try_into().unwrap()),
        ]);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![1, 2, 3, 4])];
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let info = crate::load(cert.der().as_ref())
            .unwrap()
            .remove(0)
            .extensions;
        assert_eq!(info.san_dns, ["api.example.test"]);
        assert_eq!(info.san_ip, ["192.0.2.7"]);
        assert_eq!(info.san_email, ["ops@example.test"]);
        assert_eq!(info.san_uri, ["https://example.test/id"]);
        assert_eq!(info.extended_key_usage, ["1.2.3.4"]);
    }

    #[test]
    fn ed25519_key_is_named() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["ed.example.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let loaded = crate::load(cert.der().as_ref()).unwrap().remove(0);
        assert_eq!(loaded.key_algorithm, "Ed25519");
        assert_eq!(loaded.signature_algorithm, "Ed25519");
    }

    #[test]
    fn load_accepts_text_around_pem_and_rejects_trailing_der() {
        let cert = rcgen::generate_simple_self_signed(vec!["api.example.test".to_string()])
            .unwrap()
            .cert;
        let pem = format!("subject=CN = api\nissuer=CN = api\n{}\n", cert.pem());
        assert_eq!(crate::load(pem.as_bytes()).unwrap().len(), 1);

        let mut der = cert.der().to_vec();
        der.push(0);
        assert!(matches!(
            crate::load(&der),
            Err(crate::InspectError::ParseError(_))
        ));
        assert!(matches!(
            crate::load(b" \r\n\t"),
            Err(crate::InspectError::NoCertificate)
        ));
    }

    #[test]
    fn pem_marker_inside_der_does_not_change_the_format() {
        let mut params =
            rcgen::CertificateParams::new(vec!["api.example.test".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "x -----BEGIN CERTIFICATE");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        assert_eq!(crate::load(cert.der().as_ref()).unwrap().len(), 1);
    }

    #[test]
    fn pattern_matches_exact_and_invalid_wildcard() {
        assert!(pattern_matches("API.Example.Test", "api.example.test"));
        assert!(!pattern_matches("api.example.test", "other.example.test"));
        assert!(!pattern_matches("api.example.test", "api.*.test"));
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            hex_encode(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn hex_encode_simple() {
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn signature_algorithm_names() {
        let cases = [
            ("1.2.840.113549.1.1.5", "SHA1WithRSA"),
            ("1.3.14.3.2.29", "SHA1WithRSA"),
            ("1.2.840.10040.4.3", "DSAWithSHA1"),
            ("1.2.840.113549.1.1.4", "MD5WithRSA"),
            ("1.2.840.113549.1.1.11", "SHA256WithRSA"),
            ("1.2.840.113549.1.1.12", "SHA384WithRSA"),
            ("1.2.840.113549.1.1.13", "SHA512WithRSA"),
            ("1.2.840.113549.1.1.10", "RSASSA-PSS"),
            ("1.2.840.10045.4.1", "ECDSAWithSHA1"),
            ("1.2.840.10045.4.3.2", "ECDSAWithSHA256"),
            ("1.2.840.10045.4.3.3", "ECDSAWithSHA384"),
            ("1.2.840.10045.4.3.4", "ECDSAWithSHA512"),
            ("1.3.101.112", "Ed25519"),
            ("1.3.101.113", "Ed448"),
            ("1.2.3.4", "1.2.3.4"),
        ];
        for (oid, expected) in cases {
            assert_eq!(signature_algorithm_name(oid), expected);
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else if len < 0x100 {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap());
        } else {
            out.push(0x82);
            out.push(u8::try_from(len >> 8).unwrap());
            out.push(u8::try_from(len & 0xff).unwrap());
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn rsa_key_size_from_public_key() {
        let mut modulus = vec![0x80u8];
        modulus.extend(std::iter::repeat_n(0x01u8, 255));
        let exponent = [0x01, 0x00, 0x01];

        let mut inner = der_tlv(0x02, &modulus);
        inner.extend(der_tlv(0x02, &exponent));
        assert_eq!(extract_rsa_key_size(&der_tlv(0x30, &inner)), Some(2048));

        // Leading zero byte of the positive integer is stripped.
        let mut with_zero = vec![0x00u8];
        with_zero.extend_from_slice(&modulus);
        let mut inner = der_tlv(0x02, &with_zero);
        inner.extend(der_tlv(0x02, &exponent));
        assert_eq!(extract_rsa_key_size(&der_tlv(0x30, &inner)), Some(2048));

        // Not a sequence, empty input, and a truncated TLV.
        assert_eq!(extract_rsa_key_size(&[0x31, 0x00]), None);
        assert_eq!(extract_rsa_key_size(&[]), None);
        assert_eq!(extract_rsa_key_size(&[0x30, 0x05, 0x02, 0x01, 0x00]), None);
        // Empty modulus.
        let inner = der_tlv(0x02, &[]);
        assert_eq!(extract_rsa_key_size(&der_tlv(0x30, &inner)), None);
    }

    #[test]
    fn der_helpers_handle_lengths() {
        let short = der_tlv(0x04, &[0u8; 10]);
        let (content, rest) = der_read_element(&short).unwrap();
        assert_eq!(content.len(), 10);
        assert!(rest.is_empty(), "expected no trailing bytes, got {rest:?}");

        let medium = der_tlv(0x04, &[0u8; 200]);
        let (content, _) = der_read_element(&medium).unwrap();
        assert_eq!(content.len(), 200);

        let long = der_tlv(0x04, &[0u8; 300]);
        let (content, _) = der_read_element(&long).unwrap();
        assert_eq!(content.len(), 300);

        // Too short, indefinite length, oversized length field, truncated content.
        assert!(der_read_element(&[0x04]).is_none());
        assert!(der_read_element(&[0x04, 0x80, 0x00]).is_none());
        assert!(der_read_element(&[0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x00]).is_none());
        assert!(der_read_element(&[0x04, 0x82, 0x01]).is_none());
        assert!(der_read_integer(&[0x04, 0x00]).is_none());
        assert!(der_read_integer(&[0x02, 0x01, 0x07]).is_some());
    }

    #[test]
    fn key_usage_extensions_are_decoded() {
        use rcgen::{
            CertificateParams, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, date_time_ymd,
        };

        let mut params = CertificateParams::new(vec!["usage.example.test".to_string()]).unwrap();
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2040, 1, 1);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::KeyCertSign,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let loaded = crate::load(cert.der().as_ref()).unwrap().remove(0);
        assert!(
            loaded
                .extensions
                .key_usage
                .iter()
                .any(|u| u == "digitalSignature")
        );
        assert!(
            loaded
                .extensions
                .key_usage
                .iter()
                .any(|u| u == "keyEncipherment")
        );
        assert!(
            loaded
                .extensions
                .key_usage
                .iter()
                .any(|u| u == "keyCertSign")
        );
        assert!(
            !loaded
                .extensions
                .key_usage
                .iter()
                .any(|u| u == "decipherOnly")
        );
        assert!(
            loaded
                .extensions
                .extended_key_usage
                .iter()
                .any(|u| u == "serverAuth")
        );
        assert!(
            loaded
                .extensions
                .extended_key_usage
                .iter()
                .any(|u| u == "clientAuth")
        );
    }

    #[test]
    fn load_extracts_ec_key_and_matches_host() {
        let cert = rcgen::generate_simple_self_signed(vec!["api.example.test".to_string()])
            .unwrap()
            .cert;
        let loaded = crate::load(cert.der().as_ref()).unwrap().remove(0);
        assert_eq!(loaded.key_algorithm, "EC");
        assert_eq!(loaded.key_size, None);
        assert!(loaded.matches_host("api.example.test"));
        assert!(loaded.matches_host("API.EXAMPLE.TEST."));
        assert!(!loaded.matches_host("other.test"));
        assert!(
            loaded.critical_unknown_extensions.is_empty(),
            "unexpected critical extensions: {:?}",
            loaded.critical_unknown_extensions
        );
    }

    #[test]
    fn load_rejects_invalid_input() {
        assert!(crate::load(&[0x30, 0x00]).is_err());
        assert!(crate::load(b"not a certificate at all").is_err());
        assert!(matches!(
            crate::load(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
            Err(crate::InspectError::ParseError(_))
        ));
        assert!(
            crate::load(b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n").is_err()
        );
    }
}
