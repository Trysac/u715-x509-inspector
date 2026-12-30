# Architecture

`x509-inspector` is a Rust library and command-line tool for inspecting X.509
certificates and chains. It uses the `x509-parser` crate for ASN.1 parsing and
cryptographic signature verification: the `verify` feature of `x509-parser` is
enabled in this build, so `Chain::check` verifies each link's signature with
the public key of the next certificate in the chain.

## Modules

- `cert`: `Certificate` struct and `load` function; parsing PEM/DER,
  extracting fields, extension decoding, hostname matching.
- `reporting`: `Report`, `Finding`, `Severity`, `InspectError`.
- `chain_check`: `Chain::check` for ordering and signature validation.
- `cli`: command-line parsing and output formatting.

## Design Decisions

- Each `Certificate` stores raw DER of the full certificate, TBS, signature, and
  subject public key. This allows on-demand fingerprinting and signature
  verification without holding a borrowed parse result.
- Hostname matching is implemented per RFC 6125 (wildcard only in left-most
  label, one label only).
- CLI takes `--now` as ISO 8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) and converts to
  Unix timestamp.
- Exit codes follow the spec: 0, 1, 2.
