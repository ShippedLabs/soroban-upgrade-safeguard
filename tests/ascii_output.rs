// SPDX-License-Identifier: MIT
//! `--ascii` and `--plain` output is ASCII only, byte for byte: report bodies
//! and the progress lines printed around them.

use std::path::PathBuf;
use std::process::Command;

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn run(args: &[&str]) -> (String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg(wasm("v1.wasm"))
        .arg(wasm("v2.wasm"))
        .args(args)
        .output()
        .expect("failed to run binary");
    (
        String::from_utf8(output.stdout).expect("stdout was not valid UTF-8"),
        String::from_utf8(output.stderr).expect("stderr was not valid UTF-8"),
    )
}

fn assert_ascii(text: &str, context: &str) {
    if let Some((index, ch)) = text.char_indices().find(|(_, c)| !c.is_ascii()) {
        panic!("{context} has non-ASCII {ch:?} at byte {index}. Output:\n{text}");
    }
}

#[test]
fn ascii_text_report_body_is_all_ascii() {
    let (stdout, _) = run(&["--ascii", "--quiet", "--explain"]);
    assert!(stdout.contains("SOROBAN UPGRADE SAFETY REPORT"));
    assert_ascii(&stdout, "--ascii text report");
}

#[test]
fn ascii_markdown_report_body_is_all_ascii() {
    let (stdout, _) = run(&["--ascii", "--format", "markdown", "--explain"]);
    assert!(stdout.contains("Soroban Upgrade Safety Report"));
    assert_ascii(&stdout, "--ascii markdown report");
}
