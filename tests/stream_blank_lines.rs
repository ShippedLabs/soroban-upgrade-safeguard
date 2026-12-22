// SPDX-License-Identifier: MIT
//! `stream` ignores blank lines but still counts them in line numbers.

use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

fn stream(input: &[u8]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args(["stream", "--no-config"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn binary");
    child
        .stdin
        .take()
        .expect("stdin was not piped")
        .write_all(input)
        .expect("failed to write to stdin");

    let output = child.wait_with_output().expect("failed to wait for binary");
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout)
        .expect("stdout was not valid UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("result line was not JSON"))
        .collect()
}

#[test]
fn blank_and_whitespace_only_lines_produce_no_result() {
    assert!(stream(b"\n   \n\t\n\n").is_empty());
}

#[test]
fn a_bad_line_after_blank_ones_reports_its_true_line_number() {
    // Lines 1-3 are blank or whitespace; the bad line is line 4.
    let results = stream(b"\n   \n\t\nnot json\n");

    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0]["status"], "malformed");
    assert_eq!(results[0]["id"], "__line_4");
    let error = results[0]["error"].as_str().unwrap();
    assert!(error.contains("Line 4"), "error was: {error}");
}
