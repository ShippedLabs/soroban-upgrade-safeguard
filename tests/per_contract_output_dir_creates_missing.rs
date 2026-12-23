// SPDX-License-Identifier: MIT
//! `--per-contract-output-dir` creates the output directory, parents included,
//! when it does not exist yet.

use std::path::PathBuf;
use std::process::Command;

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

#[test]
fn per_contract_output_dir_is_created_when_missing() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("per-contract-dir-created-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let old_dir = root.join("old");
    let new_dir = root.join("new");
    std::fs::create_dir_all(&old_dir).expect("failed to create old dir");
    std::fs::create_dir_all(&new_dir).expect("failed to create new dir");
    for name in ["x.wasm", "y.wasm"] {
        std::fs::copy(wasm("v1.wasm"), old_dir.join(name)).expect("failed to stage old fixture");
        std::fs::copy(wasm("v1.wasm"), new_dir.join(name)).expect("failed to stage new fixture");
    }

    // Neither `out` nor `out/sub` exists before the run.
    let output_dir = root.join("out").join("sub");
    assert!(
        !output_dir.exists(),
        "output dir must not exist before the run"
    );

    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("--old-dir")
        .arg(&old_dir)
        .arg("--new-dir")
        .arg(&new_dir)
        .arg("--per-contract-output-dir")
        .arg(&output_dir)
        .arg("--format")
        .arg("json")
        .output()
        .expect("failed to run batch comparison");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        output_dir.is_dir(),
        "output dir was not created\n{combined}"
    );
    for name in ["x.json", "y.json"] {
        let path = output_dir.join(name);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{} was not written: {e}\n{combined}", path.display()));
        serde_json::from_str::<serde_json::Value>(&text)
            .unwrap_or_else(|e| panic!("{name} is not valid JSON: {e}\n{text}"));
    }

    let _ = std::fs::remove_dir_all(&root);
}
