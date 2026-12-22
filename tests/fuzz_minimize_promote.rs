// SPDX-License-Identifier: MIT
//! Integration test for the `fuzz-minimize` subcommand: a truncated WASM is
//! minimized and promoted to a fixture in `--output-dir`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fuzz_minimize_promotes_a_truncated_wasm_fixture() {
    let wasm = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join("v1.wasm");
    let bytes = fs::read(&wasm).expect("failed to read fixture");
    assert!(bytes.len() > 40, "fixture must be longer than the truncation");

    let work = std::env::temp_dir().join(format!(
        "soroban-upgrade-safeguard-fuzz-minimize-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();

    let input = work.join("truncated.wasm");
    fs::write(&input, &bytes[..40]).unwrap();
    let output_dir = work.join("fixtures");

    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("fuzz-minimize")
        .arg(&input)
        .arg("--output-dir")
        .arg(&output_dir)
        .output()
        .expect("failed to run binary");

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut bins = Vec::new();
    let mut metas = Vec::new();
    for entry in fs::read_dir(&output_dir).expect("output dir was not created") {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if name.ends_with(".meta.json") {
            metas.push(path);
        } else if name.ends_with(".bin") {
            bins.push(path);
        }
    }

    assert_eq!(bins.len(), 1, "expected exactly one .bin");
    assert_eq!(metas.len(), 1, "expected exactly one .meta.json");
    assert!(
        fs::metadata(&bins[0]).unwrap().len() < 40,
        "the promoted .bin must be smaller than the input"
    );

    let _ = fs::remove_dir_all(&work);
}
