// SPDX-License-Identifier: MIT
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn run_with_stdin(subcommand: &str, stdin_bytes: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args([subcommand, "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn binary");

    let mut stdin = child.stdin.take().expect("stdin should be piped");
    stdin.write_all(stdin_bytes).expect("failed to write stdin");
    drop(stdin);

    let output = child.wait_with_output().expect("failed to wait on binary");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (
        output.status.code().expect("terminated by signal"),
        stdout,
        stderr,
    )
}

#[test]
fn lint_dash_reads_wasm_from_stdin() {
    let bytes = std::fs::read(wasm("v1.wasm")).expect("read fixture");

    let (_code, _stdout, stderr) = run_with_stdin("lint", &bytes);

    assert!(
        !stderr.contains("File access error"),
        "'-' must be read as stdin, not a file name: {stderr}"
    );
}

#[test]
fn lint_empty_stdin_matches_extract_error() {
    let (lint_code, _, lint_err) = run_with_stdin("lint", &[]);
    let (extract_code, _, extract_err) = run_with_stdin("extract", &[]);

    assert_ne!(lint_code, 0, "empty stdin must fail");
    assert_eq!(lint_code, extract_code);
    let first = extract_err.lines().next().unwrap_or_default();
    assert!(
        lint_err.contains(first),
        "lint should report the same error as extract: {lint_err}"
    );
}
