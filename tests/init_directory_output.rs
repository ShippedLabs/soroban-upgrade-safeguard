// SPDX-License-Identifier: MIT
//! Test that `init` reports a directory output path clearly.
//!
//! It must name the directory before suggesting `--force`, and suggest the
//! config file name rather than `report.json`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "soroban-upgrade-safeguard-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("failed to create temp directory");
    dir
}

fn assert_directory_error(stderr: &str, dir: &Path) {
    assert!(
        stderr.contains("is a directory"),
        "error must state the path is a directory, got: {stderr}"
    );
    assert!(
        stderr.contains(".safeguard.toml"),
        "error must suggest .safeguard.toml, got: {stderr}"
    );
    assert!(
        !stderr.contains("report.json"),
        "error must not suggest report.json, got: {stderr}"
    );
    assert!(
        !stderr.contains("already exists"),
        "error must report the directory before the exists check, got: {stderr}"
    );
    assert!(
        !stderr.contains("--force"),
        "error must not suggest --force for a directory, got: {stderr}"
    );
    assert!(
        stderr.contains(&dir.display().to_string()),
        "error must name the offending directory, got: {stderr}"
    );
}

#[test]
fn init_reports_directory_output_before_force_hint() {
    let dir = temp_dir("init_dir_output");
    let output = bin()
        .arg("init")
        .arg(wasm("v1.wasm"))
        .arg(wasm("v2.wasm"))
        .arg("--output")
        .arg(&dir)
        .output()
        .expect("failed to run init with directory output");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "init with directory output must exit 1, stderr: {stderr}"
    );
    assert_directory_error(&stderr, &dir);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_with_force_still_reports_directory_output() {
    let dir = temp_dir("init_dir_output_force");
    let output = bin()
        .arg("init")
        .arg("--force")
        .arg(wasm("v1.wasm"))
        .arg(wasm("v2.wasm"))
        .arg("--output")
        .arg(&dir)
        .output()
        .expect("failed to run init --force with directory output");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "init --force with directory output must exit 1, stderr: {stderr}"
    );
    assert_directory_error(&stderr, &dir);

    let _ = fs::remove_dir_all(&dir);
}
