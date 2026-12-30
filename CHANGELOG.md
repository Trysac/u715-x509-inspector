# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- `--host` is checked against the leaf only, so a chain with CA certificates can pass.
- `--now` rejects impossible dates, signs and non-ASCII text without a panic.
- Bytes after a DER certificate are an error, and text before a PEM block is ignored.
- `anchored` requires a valid self-signature; `signature_checked` is `false` when nothing was checked.
- When several certificates share the issuer name, the one whose key verifies is used; certificates outside the chain are reported.
- RSASSA-PSS with SHA-1 and the other SHA-1 algorithm identifiers are reported as weak.

### Changed

- The CLI prints every decoded extension, and IP, email and URI alternative names and unlisted key usages are kept.

### Added

- Added initial implementation of X.509 inspector library and CLI.
- Initial project structure from the factory utility template.
