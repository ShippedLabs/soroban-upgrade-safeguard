// SPDX-License-Identifier: MIT

//! The lockfile comparison builds no impact graph, so `--impact-graph` with
//! `--interface-lockfile` must fail up front instead of being ignored.

use std::process::Command;

#[test]
fn interface_lockfile_rejects_impact_graph() {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args([
            "v2.wasm",
            "--interface-lockfile",
            "lock.json",
            "--impact-graph",
        ])
        .output()
        .expect("failed to run binary");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("--impact-graph with --interface-lockfile"),
        "stderr: {stderr}"
    );
}
