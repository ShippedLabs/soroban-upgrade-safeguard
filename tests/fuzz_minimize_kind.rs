// SPDX-License-Identifier: MIT
//! `fuzz-minimize --kind` accepts only the supported kinds.

use std::path::PathBuf;
use std::process::Command;

fn valid_wasm() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join("v1.wasm")
}

#[test]
fn fuzz_minimize_rejects_an_unknown_kind_and_lists_the_supported_ones() {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("fuzz-minimize")
        .arg(valid_wasm())
        .args(["--kind", "nope"])
        .output()
        .expect("failed to run binary");

    assert_ne!(output.status.code(), Some(0), "--kind nope must not succeed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Unknown input kind 'nope'"), "stderr was: {stderr}");
    for kind in ["parser", "decoder", "mapper", "report"] {
        assert!(stderr.contains(kind), "supported kind {kind} not listed: {stderr}");
    }
}
