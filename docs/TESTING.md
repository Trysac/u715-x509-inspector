# Testing

## Running

```sh
cargo test
cargo llvm-cov
cargo run --locked --manifest-path scripts/check/Cargo.toml
```

## Policy

Tests are deterministic: they use no network, do not depend on the wall clock, and do not depend on test order. Fixtures are created in-process with `rcgen` and fixed dates; no private keys are stored in the repository. Every bug fix starts with a test that reproduces it.

## Tiers

All tests run locally with `cargo test`. They use no network and no external service.

## Layout

Unit tests live next to the code in `src/cert.rs` and `src/chain_check.rs`. They cover PEM and DER loading, hostname matching, extension decoding, RSA key-size extraction, signature algorithm naming, SHA-256 fingerprints, validity and weakness findings, chain ordering, missing intermediates, wrong order, signature mismatches, loops, unrelated certificates and failed self-signatures.

Integration tests live in `tests/`: `tests/api.rs` exercises the public library API, `tests/cli.rs` starts the built executable via Cargo's `CARGO_BIN_EXE_*` environment variable and checks exit codes and output, and `tests/property.rs` uses `proptest` to check that arbitrary input to `load` does not panic.
