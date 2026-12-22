// SPDX-License-Identifier: MIT
//! `preflight --output` writes the report to a file, even when the check fails.

use std::process::Command;

#[test]
fn output_file_holds_the_report_and_stdout_is_empty() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-upgrade-safeguard-preflight-output-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("report.txt");

    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args([
            "preflight",
            "--rpc-url",
            "http://127.0.0.1:1",
            "--allow-http-local",
            "--format",
            "json",
            "--output",
        ])
        .arg(&path)
        .output()
        .expect("failed to run binary");

    // The endpoint is unreachable, so the check fails and the exit code says so.
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty(), "stdout must be empty with --output");

    let written = std::fs::read_to_string(&path).expect("the report file was not written");
    let report: serde_json::Value = serde_json::from_str(&written).expect("file was not JSON");
    assert_eq!(report["transport"]["success"], false, "{report}");
    std::fs::remove_dir_all(dir).ok();
}
