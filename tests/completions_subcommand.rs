// SPDX-License-Identifier: MIT
//! Integration tests for the `completions` subcommand.

use std::process::Command;

fn completions(shell: &str) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args(["completions", shell])
        .output()
        .expect("failed to run binary")
}

#[test]
fn help_lists_completions_and_supported_shells() {
    let help = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("--help")
        .output()
        .expect("failed to run binary");
    assert_eq!(help.status.code(), Some(0));
    let stdout = String::from_utf8(help.stdout).expect("stdout was not valid UTF-8");
    assert!(stdout.contains("completions"), "{stdout}");
    assert!(
        stdout.contains("Generate a shell completion script on stdout"),
        "{stdout}"
    );

    let completion_help = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .args(["completions", "--help"])
        .output()
        .expect("failed to run binary");
    assert_eq!(completion_help.status.code(), Some(0));
    let stdout = String::from_utf8(completion_help.stdout).expect("stdout was not valid UTF-8");
    for shell in ["bash", "elvish", "fish", "powershell", "zsh"] {
        assert!(stdout.contains(shell), "missing {shell} from help: {stdout}");
    }
}

#[test]
fn every_supported_shell_prints_a_script_naming_the_binary() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let output = completions(shell);
        assert_eq!(output.status.code(), Some(0), "{shell} must exit 0");

        let stdout = String::from_utf8(output.stdout).expect("stdout was not valid UTF-8");
        assert!(!stdout.trim().is_empty(), "{shell} printed no script");
        assert!(
            stdout.contains("soroban-upgrade-safeguard"),
            "{shell} script does not name the binary"
        );
    }
}

#[test]
fn an_unknown_shell_is_rejected() {
    let output = completions("not-a-shell");

    assert_ne!(output.status.code(), Some(0), "unknown shell must not succeed");
    assert!(output.stdout.is_empty(), "no script may be printed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not-a-shell"), "stderr was: {stderr}");
}
