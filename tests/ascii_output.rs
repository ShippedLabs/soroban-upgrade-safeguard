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

#[test]
fn ascii_progress_lines_are_all_ascii() {
    let (stdout, stderr) = run(&["--ascii"]);
    assert!(stdout.contains("SOROBAN UPGRADE SAFETY REPORT"));
    assert_ascii(&stdout, "--ascii stdout");
    assert_ascii(&stderr, "--ascii stderr");
}

#[test]
fn plain_progress_lines_are_all_ascii() {
    let (stdout, stderr) = run(&["--plain"]);
    assert_ascii(&stdout, "--plain stdout");
    assert_ascii(&stderr, "--plain stderr");
}

#[test]
fn ascii_batch_progress_lines_are_all_ascii() {
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("ascii_batch_progress");
    let _ = std::fs::remove_dir_all(&tmp);
    let (old, new) = (tmp.join("old"), tmp.join("new"));
    std::fs::create_dir_all(&old).unwrap();
    std::fs::create_dir_all(&new).unwrap();
    std::fs::copy(wasm("v1.wasm"), old.join("c.wasm")).unwrap();
    std::fs::copy(wasm("v2.wasm"), new.join("c.wasm")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("--old-dir")
        .arg(&old)
        .arg("--new-dir")
        .arg(&new)
        .arg("--ascii")
        .output()
        .expect("failed to run binary");
    let stdout = String::from_utf8(output.stdout).expect("stdout was not valid UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("stderr was not valid UTF-8");
    assert_ascii(&stdout, "--ascii batch stdout");
    assert_ascii(&stderr, "--ascii batch stderr");

    let _ = std::fs::remove_dir_all(&tmp);
}
