// SPDX-License-Identifier: MIT
//! `categories --output` writes the listing to a file instead of stdout.

use std::path::PathBuf;
use std::process::Command;

fn categories() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"));
    command.arg("categories");
    command
}

#[test]
fn output_file_matches_stdout_leaves_stdout_empty_and_creates_parents() {
    let expected = categories().output().expect("failed to run binary");
    assert_eq!(expected.status.code(), Some(0));
    assert!(!expected.stdout.is_empty());

    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("categories-output");
    let _ = std::fs::remove_dir_all(&base);
    // Neither `nested` nor `deeper` exists yet.
    let target = base.join("nested").join("deeper").join("categories.txt");

    let output = categories()
        .arg("--output")
        .arg(&target)
        .output()
        .expect("failed to run binary");

    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stdout.is_empty(), "stdout must be empty with --output");
    assert_eq!(
        std::fs::read(&target).expect("output file was not written"),
        expected.stdout,
        "the file must hold what stdout would have"
    );
}
