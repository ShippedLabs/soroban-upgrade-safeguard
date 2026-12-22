// SPDX-License-Identifier: MIT
//! `fuzz-minimize --no-promote` prints the minimized bytes and writes nothing.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// Bytes the parser rejects, so there is a failure to minimize.
const FAILING_INPUT: &[u8] = b"\xde\xad\xbe\xef garbage that is not WASM or XDR";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "soroban-upgrade-safeguard-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("failed to create scratch dir");
    dir
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
}

#[test]
fn no_promote_prints_the_minimized_bytes_and_creates_no_fixture_directory() {
    let input_dir = scratch("no-promote-input");
    let work_dir = scratch("no-promote-cwd");
    let input = input_dir.join("failing.bin");
    fs::write(&input, FAILING_INPUT).unwrap();

    // The default output directory is relative to the working directory, so an
    // empty one makes any created fixture directory easy to spot.
    let output = bin()
        .current_dir(&work_dir)
        .arg("fuzz-minimize")
        .arg(&input)
        .arg("--no-promote")
        .output()
        .expect("failed to run binary");

    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(!output.stdout.is_empty(), "stdout must hold the minimized bytes");
    assert!(output.stdout.len() <= FAILING_INPUT.len());
    assert_eq!(
        fs::read_dir(&work_dir).unwrap().count(),
        0,
        "--no-promote must not create any file or directory"
    );

    // The printed bytes are still a failing input, not a message.
    let minimized = input_dir.join("minimized.bin");
    fs::write(&minimized, &output.stdout).unwrap();
    let again = bin()
        .current_dir(&work_dir)
        .arg("fuzz-minimize")
        .arg(&minimized)
        .arg("--no-promote")
        .output()
        .expect("failed to run binary");
    assert_eq!(again.status.code(), Some(0), "minimized bytes must still fail");
}

#[test]
fn no_promote_with_output_dir_is_rejected() {
    let input_dir = scratch("no-promote-conflict");
    let input = input_dir.join("failing.bin");
    fs::write(&input, FAILING_INPUT).unwrap();
    let output_dir = input_dir.join("fixtures");

    let output = bin()
        .arg("fuzz-minimize")
        .arg(&input)
        .arg("--no-promote")
        .arg("--output-dir")
        .arg(&output_dir)
        .output()
        .expect("failed to run binary");

    assert_ne!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used with"), "stderr was: {stderr}");
    assert!(!output_dir.exists());
}
