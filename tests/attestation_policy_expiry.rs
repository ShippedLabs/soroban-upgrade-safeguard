// SPDX-License-Identifier: MIT
//! `verify-attestation --policy-expires-at`, on the attest-then-verify flow
//! from `tests/attestation_cli.rs`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use ring::{rand::SystemRandom, signature};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
}

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/wasm")
        .join(name)
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "safeguard-policy-expiry-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// Create a report, sign it, and return (report, public key, envelope).
fn attest(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let report = dir.join("report.json");
    let key = dir.join("signing-key.pk8");
    let public_key = dir.join("signing-key.pub");
    let envelope = dir.join("report.dsse.json");

    let output = bin()
        .arg(wasm("v1.wasm"))
        .arg(wasm("v2.wasm"))
        .args(["--format", "json", "--no-timestamp"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    std::fs::write(&report, output.stdout).unwrap();

    let key_bytes = signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let pair = signature::Ed25519KeyPair::from_pkcs8(key_bytes.as_ref()).unwrap();
    std::fs::write(&key, key_bytes.as_ref()).unwrap();
    std::fs::write(&public_key, signature::KeyPair::public_key(&pair).as_ref()).unwrap();

    let output = bin()
        .arg("attest")
        .arg(&report)
        .arg("--old-wasm")
        .arg(wasm("v1.wasm"))
        .arg("--new-wasm")
        .arg(wasm("v2.wasm"))
        .arg("--private-key")
        .arg(&key)
        .args(["--key-id", "release-key", "--output"])
        .arg(&envelope)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    (report, public_key, envelope)
}

fn verify_expiring_at(
    expires_at: &str,
    report: &Path,
    public_key: &Path,
    envelope: &Path,
) -> Output {
    bin()
        .arg("verify-attestation")
        .arg(envelope)
        .arg("--trusted-key")
        .arg(format!("release-key={}", public_key.display()))
        .arg("--old-wasm")
        .arg(wasm("v1.wasm"))
        .arg("--new-wasm")
        .arg(wasm("v2.wasm"))
        .arg("--report")
        .arg(report)
        .args(["--policy-expires-at", expires_at])
        .output()
        .unwrap()
}

#[test]
fn an_expired_policy_fails_verification() {
    let dir = temp_dir();
    let (report, public_key, envelope) = attest(&dir);

    let output = verify_expiring_at("1", &report, &public_key, &envelope);

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("verification policy expired"), "stdout was: {stdout}");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_far_future_expiry_still_verifies() {
    let dir = temp_dir();
    let (report, public_key, envelope) = attest(&dir);

    // Year 3000.
    let output = verify_expiring_at("32503680000", &report, &public_key, &envelope);

    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["verified"], true);
    std::fs::remove_dir_all(dir).ok();
}
