// SPDX-License-Identifier: MIT
//! `stream` keeps going after a malformed line: the bad line yields a
//! `malformed` result and the next valid job still produces a `success`.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

#[test]
fn stream_recovers_after_a_malformed_line() {
    let dir = std::env::temp_dir().join(format!(
        "soroban-upgrade-safeguard-stream-recovers-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("failed to create temp working directory");

    let path = wasm("v1.wasm");
    let job = serde_json::json!({
        "schema_version": 1,
        "id": "good",
        "old": { "local": path.to_str().unwrap() },
        "new": { "local": path.to_str().unwrap() },
    });
    let input = format!("{{\"bad json\n{job}\n");

    let mut child = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("stream")
        .arg("--input-order")
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn binary");
    child
        .stdin
        .take()
        .expect("stdin was not piped")
        .write_all(input.as_bytes())
        .expect("failed to write to stdin");

    let output = child.wait_with_output().expect("failed to wait for binary");
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8(output.stdout).expect("stdout was not valid UTF-8");
    let results: Vec<Value> = stdout
        .lines()
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("result line was not valid JSON: {e}\n{line}"))
        })
        .collect();

    assert_eq!(results.len(), 2, "expected two result lines: {stdout}");
    assert_eq!(results[0]["status"], "malformed");
    assert_eq!(results[0]["id"], "__line_1");
    assert_eq!(results[1]["status"], "success");
}
