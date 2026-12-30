use std::path::PathBuf;
use std::process::Command;

use rcgen::{CertificateParams, KeyPair, date_time_ymd};

// The documented invocation is (the executable is named after the package):
//   trysac-x509-inspector chain.pem --host api.example.test --now 2030-01-01T00:00:00Z --format text|json
//
// The built executable is the package's binary target.
const BIN: &str = env!("CARGO_BIN_EXE_trysac-x509-inspector");

fn temp_chain_path(name: &str) -> (PathBuf, PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("x509-inspector-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("chain.pem");
    (dir, path)
}

fn fixed_cert_pem(names: Vec<String>) -> String {
    let mut params = CertificateParams::new(names).unwrap();
    params.not_before = date_time_ymd(2029, 1, 1);
    params.not_after = date_time_ymd(2031, 1, 1);
    let key = KeyPair::generate().unwrap();
    params.self_signed(&key).unwrap().pem()
}

#[test]
fn cli_exit_codes() {
    let (dir, path) = temp_chain_path("exit-codes");
    let pem = fixed_cert_pem(vec!["api.example.test".to_string()]);
    std::fs::write(&path, pem.as_bytes()).unwrap();

    // No issues: trysac-x509-inspector chain.pem --host api.example.test --now 2030-01-01T00:00:00Z --format text
    let output = Command::new(BIN)
        .arg(&path)
        .arg("--host")
        .arg("api.example.test")
        .arg("--now")
        .arg("2030-01-01T00:00:00Z")
        .arg("--format")
        .arg("text")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("api.example.test"));

    // Same input in JSON format: trysac-x509-inspector chain.pem --host api.example.test --now 2030-01-01T00:00:00Z --format json
    let output = Command::new(BIN)
        .arg(&path)
        .arg("--host")
        .arg("api.example.test")
        .arg("--now")
        .arg("2030-01-01T00:00:00Z")
        .arg("--format")
        .arg("json")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["certificates"].as_array().unwrap().len(), 1);
    assert_eq!(
        value["certificates"][0]["findings"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // With host mismatch: exit code 1
    let output = Command::new(BIN)
        .arg(&path)
        .arg("--host")
        .arg("wrong.example.test")
        .arg("--now")
        .arg("2030-01-01T00:00:00Z")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));

    // Unreadable input: exit code 2
    let missing = dir.join("does-not-exist.pem");
    let output = Command::new(BIN).arg(&missing).output().unwrap();
    assert_eq!(output.status.code(), Some(2));

    std::fs::remove_dir_all(&dir).ok();
}
