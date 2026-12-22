// SPDX-License-Identifier: MIT
//! `--exclude` with `**` and `*` against nested directories.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn wasm(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("wasm")
        .join(name)
}

/// Build an `old`/`new` pair of directories under a uniquely named folder of
/// `CARGO_TARGET_TMPDIR`, so parallel tests never share a tree.
fn fixture(name: &str) -> (PathBuf, PathBuf) {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("exclude-globstar-{name}"));
    let _ = std::fs::remove_dir_all(&base);
    (base.join("old"), base.join("new"))
}

/// Put the same unchanged fixture at `relative` on both sides.
fn place(old: &Path, new: &Path, relative: &str) {
    for dir in [old, new] {
        let target = dir.join(relative);
        std::fs::create_dir_all(target.parent().unwrap()).expect("failed to create directory");
        std::fs::copy(wasm("v1.wasm"), &target).expect("failed to copy wasm");
    }
}

fn run(old: &Path, new: &Path, pattern: &str) -> (Output, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_soroban-upgrade-safeguard"))
        .arg("--old-dir")
        .arg(old)
        .arg("--new-dir")
        .arg(new)
        .args(["--exclude", pattern])
        .output()
        .expect("failed to run binary");
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout was not valid UTF-8");
    (output, stdout)
}

#[test]
fn double_star_excludes_files_at_any_depth() {
    let (old, new) = fixture("double-star");
    place(&old, &new, "keep.wasm");
    place(&old, &new, "vendor/a.wasm");
    place(&old, &new, "vendor/deep/nested/b.wasm");

    let (_, stdout) = run(&old, &new, "vendor/**");

    assert!(stdout.contains("Loaded 1 pair(s) for comparison."), "{stdout}");
    assert!(stdout.contains("Comparing contract pair: keep"), "{stdout}");
    assert!(stdout.contains("Skipped 4 .wasm artifact(s) matching --exclude:"), "{stdout}");
    assert!(
        stdout.contains("vendor/deep/nested/b.wasm [old dir] matched 'vendor/**'"),
        "{stdout}"
    );
    assert!(
        stdout.contains("vendor/a.wasm [new dir] matched 'vendor/**'"),
        "{stdout}"
    );
}

#[test]
fn single_star_leaves_a_deeper_file_in_the_comparison() {
    let (old, new) = fixture("single-star");
    place(&old, &new, "vendor/a.wasm");
    place(&old, &new, "vendor/deep/b.wasm");

    let (_, stdout) = run(&old, &new, "vendor/*");

    assert!(stdout.contains("Loaded 1 pair(s) for comparison."), "{stdout}");
    assert!(stdout.contains("Comparing contract pair: vendor/deep/b"), "{stdout}");
    assert!(stdout.contains("Skipped 2 .wasm artifact(s) matching --exclude:"), "{stdout}");
    assert!(stdout.contains("vendor/a.wasm [old dir] matched 'vendor/*'"), "{stdout}");
}
