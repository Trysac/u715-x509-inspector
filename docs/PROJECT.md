# Project

## Objective

Load X.509 certificates from PEM (one or more blocks) or DER and report names, validity, extensions, weak RSA keys, SHA-1/MD5 signatures, hostname matching, chain order and link signature verification. The command-line program returns 0 for no findings, 1 for findings and 2 for an error.

## Scope

The library crate `x509_inspector` provides `load`, `Report`, `Certificate`, `Chain`, `Finding`, `Severity` and `InspectError`; `cli::run` drives the executable. Certificates are parsed with `x509-parser`; JSON output uses `serde_json`. The chain checker reorders certificates from leaf to root and verifies each link's signature with the next certificate's public key. Hostname matching uses DNS subject alternative names only, with a wildcard allowed only as the left-most label and matching exactly one label.

## Out of scope

Connecting to servers, revocation checking, trust stores and creating certificates.
