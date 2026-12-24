// SPDX-License-Identifier: MIT
//! `--show-config` labels where each cache directory came from.

use serde_json::Value;
use std::process::Command;

const REMOTE_ENV: &str = "SOROBAN_SAFEGUARD_REMOTE_CACHE";
const OCI_ENV: &str = "SOROBAN_SAFEGUARD_OCI_CACHE";

fn show_config(extra: &[&str], remote_env: Option<&str>, oci_env: Option<&str>) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"));
    command
        .args(["--show-config", "--no-config", "--format", "json"])
        .args(extra)
        .env_remove(REMOTE_ENV)
        .env_remove(OCI_ENV);
    if let Some(dir) = remote_env {
        command.env(REMOTE_ENV, dir);
    }
    if let Some(dir) = oci_env {
        command.env(OCI_ENV, dir);
    }

    let output = command.output().expect("failed to run binary");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("stdout was not valid JSON")
}

fn source(config: &Value, section: &str) -> String {
    config[section]["cache_dir"]["source"]
        .as_str()
        .unwrap_or_else(|| panic!("no source for {section}.cache_dir in {config}"))
        .to_string()
}

#[test]
fn cache_variables_are_labelled_env() {
    let config = show_config(&[], Some("env-remote-cache"), Some("env-oci-cache"));

    assert!(
        source(&config, "remote_fetch").starts_with("env"),
        "{config}"
    );
    assert!(source(&config, "oci_fetch").starts_with("env"), "{config}");
    assert_eq!(
        config["remote_fetch"]["cache_dir"]["value"],
        "env-remote-cache"
    );
    assert_eq!(config["oci_fetch"]["cache_dir"]["value"], "env-oci-cache");
}

#[test]
fn the_matching_flag_changes_the_label_to_cli() {
    let config = show_config(
        &[
            "--remote-cache-dir",
            "cli-remote-cache",
            "--oci-cache-dir",
            "cli-oci-cache",
        ],
        Some("env-remote-cache"),
        Some("env-oci-cache"),
    );

    assert_eq!(source(&config, "remote_fetch"), "cli");
    assert_eq!(source(&config, "oci_fetch"), "cli");
    assert_eq!(
        config["remote_fetch"]["cache_dir"]["value"],
        "cli-remote-cache"
    );
    assert_eq!(config["oci_fetch"]["cache_dir"]["value"], "cli-oci-cache");
}
