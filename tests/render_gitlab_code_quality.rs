// SPDX-License-Identifier: MIT
//! `render --format gitlab-code-quality` turns a saved report into GitLab's
//! Code Quality JSON.

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
}

fn save_report() -> PathBuf {
    let output = bin()
        .arg(wasm("v1.wasm"))
        .arg(wasm("v2.wasm"))
        .args(["--format", "json", "--no-timestamp"])
        .output()
        .expect("failed to run binary");
    assert_eq!(output.status.code(), Some(1));
    let path = std::env::temp_dir().join(format!(
        "safeguard-gitlab-report-{}.json",
        std::process::id()
    ));
    std::fs::write(&path, output.stdout).unwrap();
    path
}

fn render(report: &PathBuf) -> Output {
    bin()
        .arg("render")
        .arg(report)
        .args(["--format", "gitlab-code-quality"])
        .output()
        .expect("failed to run binary")
}

#[test]
fn findings_become_code_quality_entries_with_stable_fingerprints() {
    let report = save_report();

    let first = render(&report);
    let second = render(&report);

    // v1 -> v2 is unsafe, so the exit code says so.
    assert_eq!(first.status.code(), Some(1));
    let entries: Value = serde_json::from_slice(&first.stdout).expect("stdout was not JSON");
    let entries = entries.as_array().expect("expected a JSON array");
    assert!(!entries.is_empty(), "the unsafe report must have findings");

    let mut fingerprints = Vec::new();
    for entry in entries {
        for field in ["description", "check_name", "fingerprint", "severity", "location"] {
            assert!(entry.get(field).is_some(), "{field} missing in {entry}");
        }
        assert!(["critical", "major", "info"].contains(&entry["severity"].as_str().unwrap()));
        assert!(entry["location"]["path"].is_string());
        assert!(entry["location"]["lines"]["begin"].is_u64());
        fingerprints.push(entry["fingerprint"].as_str().unwrap().to_string());
    }
    assert!(entries.iter().any(|e| e["severity"] == "critical"));

    // The same report always yields the same fingerprints.
    let again: Value = serde_json::from_slice(&second.stdout).unwrap();
    let again: Vec<String> = again
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["fingerprint"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(fingerprints, again);

    std::fs::remove_file(report).ok();
}
