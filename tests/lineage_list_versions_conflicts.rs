// SPDX-License-Identifier: MIT
//! `--list-versions` conflicts with `--record-version` and `--retire-version`.

use soroban_upgrade_safeguard::lineage::{LineageRecord, LineageStore, LiveStatus};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output};

fn store_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "safeguard-list-versions-conflict-{name}-{}.json",
        std::process::id()
    ))
}

fn write_store(path: &PathBuf) {
    let mut store = LineageStore::default();
    store
        .record_version(LineageRecord {
            version_id: "v1.0.0".to_string(),
            order: 1,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            status: LiveStatus::Live,
            wasm_hash: "wasm-1".to_string(),
            interface_hash: "interface-v1".to_string(),
            spec_json: None,
            storage_schema: None,
            metadata: BTreeMap::new(),
        })
        .unwrap();
    store.save_to_path(path).unwrap();
}

fn run(path: &PathBuf, flag: &str, version: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("--lineage-store")
        .arg(path)
        .args(["--list-versions", flag, version])
        .output()
        .expect("failed to run binary")
}

#[test]
fn list_versions_with_record_or_retire_is_a_usage_error_and_leaves_the_store_alone() {
    for (name, flag, version) in [
        ("record", "--record-version", "v2.0.0"),
        ("retire", "--retire-version", "v1.0.0"),
    ] {
        let path = store_path(name);
        write_store(&path);
        let original = std::fs::read(&path).unwrap();

        let output = run(&path, flag, version);

        assert_eq!(output.status.code(), Some(2), "{flag} must be a usage error");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--list-versions"), "stderr was: {stderr}");
        assert!(stderr.contains(flag), "stderr was: {stderr}");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            original,
            "the lineage store must not change"
        );
        std::fs::remove_file(path).unwrap();
    }
}
