# Security

`x509-inspector` is a passive inspection tool; it does not establish trust. `anchored: true` only indicates that the last certificate is self-signed and its own signature verifies; it does not mean the holder is trusted.

## Threat Model

Defended:

- Untrusted certificate bytes are parsed as data with the memory-safe `x509-parser` crate. The test suite includes a property test that passes arbitrary bytes to `load` and checks that it does not panic.
- The tool does not connect to servers or execute certificate contents.
- Hostname checks use only DNS subject alternative names. A wildcard is valid only as the left-most label and covers exactly one label.
- Expiry, weak RSA key size, SHA-1/MD5 signature algorithms and unknown critical extensions are reported as findings.
- Chain links are verified with `x509-parser`'s signature verification. A signature algorithm the parser cannot verify is reported as `X509011` rather than accepted.

Not defended:

- Trust establishment, trust stores and revocation (CRL or OCSP).
- Any network interaction or server probing.
- Certificate creation or private key handling.
- Input size limits. The whole input is read into memory and every PEM block is decoded, so callers accepting untrusted uploads must limit the size first.
- Resource exhaustion beyond the parser's memory-safety properties.

## Reporting Vulnerabilities

Please report security issues privately to the maintainers.
