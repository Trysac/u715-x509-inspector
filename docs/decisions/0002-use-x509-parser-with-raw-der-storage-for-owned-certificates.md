# Use x509-parser with raw DER storage for owned certificates

Status: accepted (generated, pending human review)

## Context

The tool must inspect certificates without retaining borrowed data, allow chain signature verification, and support both PEM and DER input.

## Decision

Store raw DER of full certificate, TBS, signature, and public key in an owned Certificate struct. Use x509-parser for parsing and optional signature verification (feature `verify`). Fallback to name/AKI-SKI comparison when the feature is disabled.

## Consequences

Memory overhead per certificate is acceptable. Signature verification is only performed when the `verify` feature is enabled; otherwise, the tool reports `signature_checked: false` and relies on weaker structural checks.
