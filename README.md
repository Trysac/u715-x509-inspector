# x509-inspector

Inspect X.509 certificates and certificate chains from PEM (one or more blocks) or a single DER value. Production certificate problems are often a missing intermediate, a wrong name, or an expiry date nobody was watching.

## Installation

The package is named `trysac-x509-inspector`; the library crate is `x509_inspector` and the executable is `trysac-x509-inspector`. It is not published to a registry.

Add it from the repository in `Cargo.toml`:

```toml
[dependencies]
x509-inspector = { package = "trysac-x509-inspector", git = "https://github.com/Trysac/u715-x509-inspector" }
```

Build or install the executable from the repository:

```sh
cargo install --git https://github.com/Trysac/u715-x509-inspector
```

## Usage

### Library

```rust
use x509_inspector::{load, Report};

fn main() {
    let bytes = std::fs::read("chain.pem").unwrap();
    let certs = load(&bytes).unwrap();
    let report = Report::of(&certs[0], 1_893_456_000).unwrap();
    println!("Subject: {}", report.subject);
}
```

### Public API

- `x509_inspector::load(&[u8]) -> Result<Vec<Certificate>, InspectError>` accepts PEM with one or more `CERTIFICATE` blocks, ignores text before, between and after PEM blocks and ignores PEM blocks with other labels, or accepts one DER certificate. Blank input or input without a certificate block returns `InspectError::NoCertificate`; invalid PEM/DER or bytes after a certificate return `InspectError::ParseError`.
- `Report::of(&Certificate, i64) -> Result<Report, InspectError>` provides `subject`, `issuer`, `serial_hex`, `not_before`, `not_after`, `days_left`, `key`, `signature_algorithm` and `sha256_fingerprint`.
- `Certificate::matches_host(&str) -> bool` checks only DNS subject alternative names. Matching is case-insensitive, a trailing dot is ignored, and a wildcard is accepted only as the left-most `*` label and covers exactly one label.
- `Certificate::check_validity(now, warn_days) -> Vec<Finding>` reports `X509001` for an expired certificate, `X509002` when expiry is within `warn_days` days, `X509003` when the certificate is not yet valid, `X509004` for an RSA key under 2048 bits, `X509005` for a SHA-1 or MD5 signature, and `X509007` for an unknown critical extension. The CLI also reports `X509006` when the leaf does not match `--host`.
- `Chain::check(&[Certificate], i64) -> ChainResult` reorders certificates from leaf to root, verifies each link's signature with the next certificate's public key through `x509-parser`, and reports `X509010` for a missing intermediate (or no certificates) and `X509011` for wrong order, failed signature verification, a loop, a certificate outside the chain, or a failed self-signature. `anchored` is true only when the last certificate is self-signed and its own signature verifies; it is not a trust decision. `signature_checked` is false when no issuer was present to check against.
- `x509_inspector::cli::run(args, stdin, stdout, stderr) -> i32` runs the command-line interface and returns 0 for no findings, 1 for findings and 2 for an error.

`InspectError` includes `NoCertificate`, `ParseError`, `InvalidArgument` and `InvalidTimestamp`. There is no input size limit: the whole input is read into memory and every PEM block is decoded.

### Command line

```sh
trysac-x509-inspector chain.pem --host api.example.test --now 2030-01-01T00:00:00Z --format text
```

Options:

- `--host NAME`: check the leaf certificate's DNS subject alternative names.
- `--now TIMESTAMP`: use `YYYY-MM-DDTHH:MM:SSZ` instead of the current time.
- `--format text|json`: select text or JSON output; the default is `text`.
- `--warn-days N`: start the expiry warning `N` days before `not_after`; the default is 30.

A file argument is optional. Without a file, or with `-`, input is read from standard input. Exit codes are 0 for no findings, 1 for findings and 2 for unreadable, invalid or unparsable input.

## How to verify

Run the test suite:

```sh
cargo test
```

Run all quality gates:

```sh
cargo run --locked --manifest-path scripts/check/Cargo.toml
```

## Security

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model and reporting.

## License

MIT
