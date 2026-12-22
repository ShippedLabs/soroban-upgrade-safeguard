// SPDX-License-Identifier: MIT
//! `init --contract-id` and `--rpc-url` require each other.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn init(config_path: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("init")
        .args(flags)
        .arg(wasm("v2.wasm"))
        .arg("--output")
        .arg(config_path)
        .output()
        .expect("failed to run binary")
}

fn config_path(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("init-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("failed to create scratch dir");
    dir.join("config.toml")
}

#[test]
fn contract_id_without_rpc_url_is_a_usage_error() {
    let path = config_path("contract-id-only");
    let output = init(&path, &["--contract-id", CONTRACT_ID]);

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--rpc-url"), "stderr was: {stderr}");
    assert!(!path.exists(), "no config file may be created");
}

#[test]
fn rpc_url_without_contract_id_is_a_usage_error() {
    let path = config_path("rpc-url-only");
    let output = init(&path, &["--rpc-url", "https://rpc.example.invalid"]);

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--contract-id"), "stderr was: {stderr}");
    assert!(!path.exists(), "no config file may be created");
}
