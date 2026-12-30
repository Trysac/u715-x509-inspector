use x509_parser::prelude::parse_x509_certificate;

use crate::cert::Certificate;
use crate::reporting::{Finding, Severity};

/// Result of chain checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainResult {
    /// Indices into the original `certs` slice, ordered from leaf to root.
    pub ordered: Vec<usize>,
    /// Findings from chain checks.
    pub findings: Vec<Finding>,
    /// Whether the chain is anchored: the last certificate is self-signed and
    /// its own signature verifies.
    /// This does not indicate trust.
    pub anchored: bool,
    /// Whether at least one signature was checked, with any outcome. It is
    /// `false` when no issuer certificate was present to check against.
    pub signature_checked: bool,
}

/// Chain inspection logic.
pub struct Chain;

/// Verifies `child`'s signature using `issuer`'s public key.
fn verify_link(child: &Certificate, issuer: &Certificate) -> Result<(), String> {
    let (_, child_parsed) =
        parse_x509_certificate(&child.der).map_err(|e| format!("cannot parse certificate: {e}"))?;
    let (_, issuer_parsed) = parse_x509_certificate(&issuer.der)
        .map_err(|e| format!("cannot parse issuer certificate: {e}"))?;
    child_parsed
        .verify_signature(Some(&issuer_parsed.tbs_certificate.subject_pki))
        .map_err(|e| format!("signature verification failed: {e}"))
}

fn link_finding(reason: &str) -> Finding {
    Finding::new(
        "X509011",
        Severity::Error,
        format!("certificate chain is in the wrong order: {reason}"),
    )
}

/// Finds the certificate to start from: one that issued none of the others.
/// End-entity certificates come first, then those issued by someone else.
fn find_leaf(certs: &[Certificate]) -> usize {
    (0..certs.len())
        .filter(|&i| {
            !certs
                .iter()
                .enumerate()
                .any(|(j, other)| j != i && other.issuer == certs[i].subject)
        })
        .min_by_key(|&i| {
            let cert = &certs[i];
            (
                cert.extensions.basic_constraints_ca,
                cert.issuer == cert.subject,
            )
        })
        .unwrap_or(0)
}

/// Finds an unvisited certificate that carries the issuer name of `child` and
/// whose key verifies its signature.
fn find_signer(certs: &[Certificate], visited: &[bool], child: &Certificate) -> Option<usize> {
    (0..certs.len()).find(|&i| {
        !visited[i] && certs[i].subject == child.issuer && verify_link(child, &certs[i]).is_ok()
    })
}

impl Chain {
    /// Checks a chain of certificates.
    ///
    /// `certs` may be in any order; the function attempts to reorder them.
    /// Each certificate's signature is verified with the public key of the
    /// next certificate in the chain.
    ///
    /// If a certificate's issuer cannot be found, `X509010` is reported.
    /// If the order is wrong (the input was not leaf-to-root), a signature does
    /// not verify, or a certificate does not belong to the chain, `X509011` is
    /// reported.
    ///
    /// Note that `anchored` only says whether the last certificate is
    /// self-signed; it is not a trust decision.
    #[must_use]
    pub fn check(certs: &[Certificate], _now: i64) -> ChainResult {
        let n = certs.len();
        if n == 0 {
            return ChainResult {
                ordered: Vec::new(),
                findings: vec![Finding::new(
                    "X509010",
                    Severity::Error,
                    "missing intermediate certificate: no certificates provided",
                )],
                anchored: false,
                signature_checked: false,
            };
        }

        let leaf_idx = find_leaf(certs);
        let mut ordered = vec![leaf_idx];
        let mut visited = vec![false; n];
        visited[leaf_idx] = true;

        let mut findings = Vec::new();
        let mut signature_checked = false;
        let mut anchored = false;
        let mut current_idx = leaf_idx;

        // Follow the issuer chain.
        loop {
            let current = &certs[current_idx];
            if current.issuer == current.subject {
                signature_checked = true;
                match verify_link(current, current) {
                    Ok(()) => anchored = true,
                    // A CA may reissue its key under the same name, so the
                    // certificate that signed this one can still be present.
                    Err(reason) => {
                        if let Some(next_idx) = find_signer(certs, &visited, current) {
                            ordered.push(next_idx);
                            visited[next_idx] = true;
                            current_idx = next_idx;
                            continue;
                        }
                        findings.push(link_finding(&reason));
                    }
                }
                break;
            }
            let Some(named_idx) = certs.iter().position(|c| c.subject == current.issuer) else {
                findings.push(Finding::new(
                    "X509010",
                    Severity::Error,
                    "missing intermediate certificate",
                ));
                break;
            };
            signature_checked = true;
            let Some(next_idx) = find_signer(certs, &visited, current) else {
                let unvisited = (0..n).find(|&i| !visited[i] && certs[i].subject == current.issuer);
                findings.push(match unvisited {
                    Some(i) => link_finding(
                        &verify_link(current, &certs[i])
                            .err()
                            .unwrap_or_else(|| "signature verification failed".into()),
                    ),
                    None if verify_link(current, &certs[named_idx]).is_ok() => Finding::new(
                        "X509011",
                        Severity::Error,
                        "certificate chain is in the wrong order: contains a loop",
                    ),
                    None => link_finding("signature verification failed"),
                });
                break;
            };
            ordered.push(next_idx);
            visited[next_idx] = true;
            current_idx = next_idx;
        }

        if findings.is_empty() {
            let unused: Vec<String> = (0..n)
                .filter(|&i| !visited[i])
                .map(|i| i.to_string())
                .collect();
            if !unused.is_empty() {
                findings.push(Finding::new(
                    "X509011",
                    Severity::Error,
                    format!(
                        "certificates at input positions {} are not part of the chain",
                        unused.join(", ")
                    ),
                ));
            } else if !ordered.iter().copied().eq(0..n) {
                findings.push(Finding::new(
                    "X509011",
                    Severity::Error,
                    "certificate chain is not in the correct order",
                ));
            }
        }

        ChainResult {
            ordered,
            findings,
            anchored,
            signature_checked,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Chain;
    use crate::cert::Certificate;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd,
    };

    fn ca_params(cn: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.not_before = date_time_ymd(2029, 1, 1);
        params.not_after = date_time_ymd(2031, 1, 1);
        params.distinguished_name.push(DnType::CommonName, cn);
        params
    }

    fn end_entity_params(cn: &str) -> CertificateParams {
        let mut params = CertificateParams::new(vec!["leaf.example.test".to_string()]).unwrap();
        params.not_before = date_time_ymd(2029, 1, 1);
        params.not_after = date_time_ymd(2031, 1, 1);
        params.distinguished_name.push(DnType::CommonName, cn);
        params
    }

    fn parse(pem: &str) -> Certificate {
        crate::load(pem.as_bytes()).unwrap().remove(0)
    }

    fn codes(result: &super::ChainResult) -> Vec<&str> {
        result.findings.iter().map(|f| f.code.as_str()).collect()
    }

    /// Builds a two-level chain: a self-signed CA and a leaf signed by it.
    /// Returns the PEM strings `(leaf, ca)`.
    fn two_level_chain() -> (String, String) {
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params("root").self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = end_entity_params("leaf")
            .signed_by(&leaf_key, &Issuer::new(ca_params("root"), &ca_key))
            .unwrap();
        (leaf_cert.pem(), ca_cert.pem())
    }

    /// Builds a three-level chain: root CA, intermediate CA and leaf.
    /// Returns the PEM strings `(leaf, intermediate, root)`.
    fn three_level_chain() -> (String, String, String) {
        let root_key = KeyPair::generate().unwrap();
        let root_cert = ca_params("root").self_signed(&root_key).unwrap();

        let intermediate_key = KeyPair::generate().unwrap();
        let intermediate_cert = ca_params("inter")
            .signed_by(
                &intermediate_key,
                &Issuer::new(ca_params("root"), &root_key),
            )
            .unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = end_entity_params("leaf")
            .signed_by(
                &leaf_key,
                &Issuer::new(ca_params("inter"), &intermediate_key),
            )
            .unwrap();

        (leaf_cert.pem(), intermediate_cert.pem(), root_cert.pem())
    }

    #[test]
    fn empty_input_reports_missing_intermediate() {
        let result = Chain::check(&[], 0);
        assert_eq!(codes(&result), vec!["X509010"]);
        assert!(!result.anchored);
        assert!(!result.signature_checked);
        assert_eq!(result.ordered, Vec::<usize>::new());
    }

    #[test]
    fn leaf_without_intermediate_is_not_anchored() {
        let ca_key = KeyPair::generate().unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = end_entity_params("leaf")
            .signed_by(&leaf_key, &Issuer::new(ca_params("missing"), &ca_key))
            .unwrap();
        let leaf = parse(&leaf_cert.pem());

        let result = Chain::check(&[leaf], 0);
        assert_eq!(codes(&result), vec!["X509010"]);
        assert!(!result.anchored);
        assert_eq!(result.ordered, vec![0]);
        assert!(!result.signature_checked);
    }

    #[test]
    fn ordered_chain_passes() {
        let (leaf_pem, intermediate_pem, root_pem) = three_level_chain();
        let certs = vec![parse(&leaf_pem), parse(&intermediate_pem), parse(&root_pem)];
        let result = Chain::check(&certs, 1_893_456_000);
        assert!(result.findings.is_empty(), "got {:?}", result.findings);
        assert!(result.anchored);
        assert!(result.signature_checked);
        assert_eq!(result.ordered, vec![0, 1, 2]);
    }

    #[test]
    fn wrong_order_is_reported_and_fixed() {
        let (leaf_pem, root_pem) = two_level_chain();
        let root = parse(&root_pem);
        let leaf = parse(&leaf_pem);

        let result = Chain::check(&[root, leaf], 0);
        assert_eq!(codes(&result), vec!["X509011"]);
        assert_eq!(result.ordered, vec![1, 0]);
        assert!(result.anchored);
        assert!(result.signature_checked);
    }

    #[test]
    fn signature_mismatch_is_reported() {
        // The leaf is issued by a CA name that the supplied certificate shares,
        // but the supplied certificate holds a different key.
        let real_ca_key = KeyPair::generate().unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = end_entity_params("leaf")
            .signed_by(&leaf_key, &Issuer::new(ca_params("same ca"), &real_ca_key))
            .unwrap();

        let impostor_key = KeyPair::generate().unwrap();
        let impostor_cert = ca_params("same ca").self_signed(&impostor_key).unwrap();

        let leaf = parse(&leaf_cert.pem());
        let impostor = parse(&impostor_cert.pem());

        let result = Chain::check(&[leaf, impostor], 0);
        assert_eq!(codes(&result), vec!["X509011"]);
        assert_eq!(result.ordered, vec![0]);
        assert!(result.findings[0].message.contains("signature"));
        assert!(!result.anchored);
        assert!(result.signature_checked);
    }

    #[test]
    fn loop_is_reported() {
        let key_a = KeyPair::generate().unwrap();
        let key_b = KeyPair::generate().unwrap();
        let cert_a = end_entity_params("a")
            .signed_by(&key_a, &Issuer::new(end_entity_params("b"), &key_b))
            .unwrap();
        let cert_b = end_entity_params("b")
            .signed_by(&key_b, &Issuer::new(end_entity_params("a"), &key_a))
            .unwrap();

        let first = parse(&cert_a.pem());
        let second = parse(&cert_b.pem());

        let result = Chain::check(&[first, second], 0);
        assert_eq!(codes(&result), vec!["X509011"]);
        assert!(result.findings[0].message.contains("loop"));
        assert_eq!(result.ordered, vec![0, 1]);
        assert!(!result.anchored);
    }

    #[test]
    fn missing_intermediate_does_not_report_order_finding() {
        let missing_ca_key = KeyPair::generate().unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = end_entity_params("leaf")
            .signed_by(
                &leaf_key,
                &Issuer::new(ca_params("missing ca"), &missing_ca_key),
            )
            .unwrap();

        let root_key = KeyPair::generate().unwrap();
        let root_cert = ca_params("other root").self_signed(&root_key).unwrap();

        let leaf = parse(&leaf_cert.pem());
        let root = parse(&root_cert.pem());

        let result = Chain::check(&[leaf, root], 0);
        assert_eq!(codes(&result), vec!["X509010"]);
        assert!(!result.anchored);
        assert_eq!(result.ordered, vec![0]);
    }

    #[test]
    fn issuer_with_the_same_name_is_chosen_by_signature() {
        let (leaf_pem, root_pem) = two_level_chain();
        let (_, other_root_pem) = two_level_chain();
        for certs in [
            [parse(&leaf_pem), parse(&root_pem), parse(&other_root_pem)],
            [parse(&leaf_pem), parse(&other_root_pem), parse(&root_pem)],
        ] {
            let result = Chain::check(&certs, 0);
            assert!(result.anchored);
            assert_eq!(result.ordered.len(), 2);
            assert_eq!(certs[result.ordered[1]].der, parse(&root_pem).der);
            // The other root is not part of the chain.
            assert_eq!(codes(&result), vec!["X509011"]);
        }
    }

    #[test]
    fn unrelated_certificate_is_reported() {
        let (leaf_pem, root_pem) = two_level_chain();
        let key = KeyPair::generate().unwrap();
        let stranger = ca_params("stranger").self_signed(&key).unwrap();
        let result = Chain::check(
            &[parse(&leaf_pem), parse(&root_pem), parse(&stranger.pem())],
            0,
        );
        assert_eq!(codes(&result), vec!["X509011"]);
        assert!(result.findings[0].message.contains("positions 2"));
        assert_eq!(result.ordered, vec![0, 1]);
        assert!(result.anchored);
    }

    #[test]
    fn root_with_a_bad_self_signature_is_not_anchored() {
        let (_, root_pem) = two_level_chain();
        let mut root = parse(&root_pem);
        // The last byte belongs to the signature value.
        *root.der.last_mut().unwrap() ^= 1;
        let result = Chain::check(&[root], 0);
        assert!(!result.anchored);
        assert!(result.signature_checked);
        assert_eq!(codes(&result), vec!["X509011"]);
        assert!(result.findings[0].message.contains("signature"));
    }
}
