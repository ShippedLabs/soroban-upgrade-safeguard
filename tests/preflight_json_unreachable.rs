// SPDX-License-Identifier: MIT
//! `preflight --format json` against an endpoint nothing listens on.

use std::process::Command;

#[test]
fn unreachable_endpoint_reports_a_failed_transport_as_json_and_exits_one() {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args([
            "preflight",
            "--rpc-url",
            "http://127.0.0.1:1",
            "--allow-http-local",
            "--format",
            "json",
        ])
        .output()
        .expect("failed to run binary");

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON: {e}\n{}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    assert_eq!(report["transport"]["success"], false, "{report}");
}
