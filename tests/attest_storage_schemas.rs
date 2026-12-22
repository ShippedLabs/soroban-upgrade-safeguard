// SPDX-License-Identifier: MIT
//! `attest` needs both storage schemas or neither.

use std::path::PathBuf;
use std::process::{Command, Output};

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

/// Run `attest` with only one of the two schema flags. Clap rejects the
/// combination before any file is read, so the other paths need not exist.
fn attest_with(flag: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args(["attest", "report.json"])
        .arg("--old-wasm")
        .arg(wasm("v1.wasm"))
        .arg("--new-wasm")
        .arg(wasm("v2.wasm"))
        .args(["--private-key", "missing.pk8", "--key-id", "release-key"])
        .args(["--output", "out.dsse.json"])
        .args([flag, "schema.json"])
        .output()
        .expect("failed to run binary")
}

#[test]
fn old_schema_alone_is_a_usage_error_naming_the_new_one() {
    let output = attest_with("--old-storage-schema");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--new-storage-schema"), "stderr was: {stderr}");
}

#[test]
fn new_schema_alone_is_a_usage_error_naming_the_old_one() {
    let output = attest_with("--new-storage-schema");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--old-storage-schema"), "stderr was: {stderr}");
}
