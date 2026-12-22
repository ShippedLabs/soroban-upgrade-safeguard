// SPDX-License-Identifier: MIT
//! `fuzz-minimize` must refuse an input that does not fail.

use std::path::PathBuf;
use std::process::Command;

fn valid_wasm() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join("v1.wasm")
}

#[test]
fn fuzz_minimize_rejects_an_input_that_does_not_fail_and_writes_no_fixture() {
    let output_dir = std::env::temp_dir().join(format!(
        "soroban-upgrade-safeguard-not-failing-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&output_dir);

    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("fuzz-minimize")
        .arg(valid_wasm())
        .arg("--output-dir")
        .arg(&output_dir)
        .output()
        .expect("failed to run binary");

    assert_ne!(output.status.code(), Some(0), "a passing input must be rejected");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Input does not trigger a failure"),
        "stderr was: {stderr}"
    );
    assert!(
        !output_dir.exists(),
        "no fixture directory may be created for a rejected input"
    );
}
