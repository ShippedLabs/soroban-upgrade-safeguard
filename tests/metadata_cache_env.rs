// SPDX-License-Identifier: MIT
//! `SOROBAN_SAFEGUARD_METADATA_CACHE` and `--metadata-cache-dir`.

use std::path::{Path, PathBuf};
use std::process::Command;

const ENV_VAR: &str = "SOROBAN_SAFEGUARD_METADATA_CACHE";

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("metadata-cache-env-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Number of cache entries (`payload.json` files) anywhere under `dir`.
fn entries(dir: &Path) -> usize {
    let Ok(read) = std::fs::read_dir(dir) else {
        return 0;
    };
    read.flatten()
        .map(|entry| {
            let path = entry.path();
            if path.is_dir() {
                entries(&path)
            } else {
                usize::from(path.file_name().is_some_and(|name| name == "payload.json"))
            }
        })
        .sum()
}

fn compare(env_dir: &Path, extra: &[&Path]) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"));
    command.arg(wasm("v1.wasm")).arg(wasm("v2.wasm")).env(ENV_VAR, env_dir);
    if let [flag_dir] = extra {
        command.arg("--metadata-cache-dir").arg(flag_dir);
    }
    let output = command.output().expect("failed to run binary");
    // v1 -> v2 is a breaking change, so the run exits 1; it must not crash.
    assert_eq!(output.status.code(), Some(1), "{}", String::from_utf8_lossy(&output.stderr));
}

#[test]
fn the_env_variable_selects_the_cache_directory() {
    let env_dir = scratch("env");

    compare(&env_dir, &[]);

    assert!(entries(&env_dir) > 0, "no cache entries written to {}", env_dir.display());
}

#[test]
fn the_flag_takes_precedence_over_the_env_variable() {
    let env_dir = scratch("precedence-env");
    let flag_dir = scratch("precedence-flag");

    compare(&env_dir, &[&flag_dir]);

    assert!(entries(&flag_dir) > 0, "flag directory got no entries");
    assert_eq!(entries(&env_dir), 0, "the env directory must stay unused");
}
