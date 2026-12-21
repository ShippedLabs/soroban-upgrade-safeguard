// SPDX-License-Identifier: MIT

//! `categories --category` looks up one entry and cannot also filter by
//! `--severity`, so the two flags conflict.

use std::process::Command;

#[test]
fn categories_rejects_severity_with_category() {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args(["categories", "--category", "Struct Field Removed"])
        .args(["--severity", "info"])
        .output()
        .expect("failed to run binary");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "stderr: {stderr}");
    assert!(stderr.contains("cannot be used with"), "stderr: {stderr}");
}
