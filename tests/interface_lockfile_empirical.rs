// SPDX-License-Identifier: MIT
//! `--interface-lockfile` refuses empirical validation.

use std::path::PathBuf;
use std::process::{Command, Output};

const MESSAGE: &str = "Cannot use empirical validation with --interface-lockfile";

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn run(flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args(["--interface-lockfile", "interface.lock.json", "--no-config"])
        .args(flags)
        .arg(wasm("v1.wasm"))
        .output()
        .expect("failed to run binary")
}

#[test]
fn empirical_with_a_lockfile_is_rejected() {
    let output = run(&["--empirical"]);

    assert_ne!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(MESSAGE), "stderr was: {stderr}");
}

#[test]
fn empirical_file_with_a_lockfile_is_rejected() {
    let output = run(&["--empirical-file", "snapshot.json"]);

    assert_ne!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(MESSAGE), "stderr was: {stderr}");
}
