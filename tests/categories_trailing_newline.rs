// SPDX-License-Identifier: MIT

//! `categories` output on stdout ends with exactly one newline in every format.

use std::process::Command;

#[test]
fn categories_stdout_ends_with_one_newline() {
    for format in ["text", "json", "markdown"] {
        let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
            .args(["categories", "--format", format])
            .output()
            .expect("failed to run binary");

        assert_eq!(output.status.code(), Some(0), "format: {format}");
        assert_eq!(output.stdout.last(), Some(&b'\n'), "format: {format}");
        assert!(!output.stdout.ends_with(b"\n\n"), "format: {format}");
    }
}
