//! # x509-inspector
//!
//! Inspect X.509 certificates and chains: names, validity, extensions, weak algorithms,
//! and chain ordering.
//!
//! The main entry point is [`load`] to parse certificates from PEM or DER.
//! Use [`Certificate::matches_host`] for hostname validation and [`Chain::check`] for
//! chain ordering and signature status.
//!
//! # Example
//!
//! ```rust
//! use x509_inspector::{load, Report};
//! use rcgen::generate_simple_self_signed;
//!
//! let generated = generate_simple_self_signed(vec!["example.test".to_string()]).unwrap();
//! let der = generated.cert.der();
//! let certs = load(der.as_ref()).unwrap();
//! assert_eq!(certs.len(), 1);
//! let report = Report::of(&certs[0], 0).unwrap();
//! println!("{}", report.subject);
//! ```

pub mod cert;
pub mod chain_check;
pub mod cli;
pub mod reporting;

pub use cert::{Certificate, load};
pub use chain_check::{Chain, ChainResult};
pub use reporting::{Finding, InspectError, Report, Severity};
