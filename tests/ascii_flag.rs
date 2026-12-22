// SPDX-License-Identifier: MIT
//! `--ascii` swaps emoji markers for ASCII without changing the verdict.

use std::path::PathBuf;
use std::process::{Command, Output};

/// (emoji, ASCII replacement) pairs from the report renderer.
const MARKERS: [(&str, &str); 5] = [
    ("🔴", "[CRITICAL]"),
    ("🟡", "[WARN]"),
    ("🔵", "[INFO]"),
    ("✅", "[PASS]"),
    ("❌", "[FAIL]"),
];

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn compare(extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg(wasm("v1.wasm"))
        .arg(wasm("v2.wasm"))
        .args(["--no-color", "--no-timestamp"])
        .args(extra)
        .output()
        .expect("failed to run binary")
}

#[test]
fn ascii_replaces_the_markers_and_keeps_the_exit_code() {
    let plain = compare(&[]);
    let ascii = compare(&["--ascii"]);

    assert_eq!(
        ascii.status.code(),
        plain.status.code(),
        "--ascii must not change the verdict"
    );

    let plain_body = String::from_utf8(plain.stdout).expect("stdout was not valid UTF-8");
    let ascii_body = String::from_utf8(ascii.stdout).expect("stdout was not valid UTF-8");

    let mut checked = 0;
    for (emoji, replacement) in MARKERS {
        if plain_body.contains(emoji) {
            checked += 1;
            assert!(!ascii_body.contains(emoji), "{emoji} still in the --ascii report");
            assert!(
                ascii_body.contains(replacement),
                "{replacement} missing from the --ascii report"
            );
        }
    }
    assert!(checked > 0, "the default report showed no markers to replace");
}
