// SPDX-License-Identifier: MIT

//! Canonical WASM section-layout check.
//!
//! A small, dependency-free scan of a module's top-level sections that runs
//! before contract-spec analysis. It reports structural anomalies (standard
//! sections out of order or repeated, conflicting duplicate metadata sections)
//! separately from harmless compiler variation (identical duplicate custom
//! sections, a `name` section placed early). Results are recorded in the
//! report scope and are never mixed with upgrade findings.
//!
//! The scan only reads section headers and hashes custom-section contents, so
//! its memory use is bounded by [`MAX_SECTIONS`] and it never decodes
//! untrusted section payloads.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Upper bound on sections inspected, shared with the other entry limits.
pub const MAX_SECTIONS: usize = crate::limits::DEFAULT_MAX_ENTRIES;

/// Custom sections that must not be repeated with different content.
const METADATA_SECTIONS: [&str; 6] = [
    "name",
    "contractenvmetav0",
    "contractspecv0",
    "contractmetav0",
    "sourceMappingURL",
    "external_debug_info",
];

/// How strictly the layout is enforced. `Off` skips the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CanonicalMode {
    /// Do not check the layout (default).
    #[default]
    Off,
    /// Report every anomaly, but fail only on structural ones.
    Compat,
    /// Fail on any anomaly, including harmless compiler variation.
    Strict,
}

/// One layout anomaly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CanonicalIssue {
    /// Stable rule identifier.
    pub rule: String,
    /// `structural` anomalies fail both modes; `variation` only fails strict.
    pub class: String,
    pub message: String,
    /// Byte offset of the section header the issue refers to.
    pub byte_offset: u64,
}

/// Result of the layout check for one module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CanonicalReport {
    /// `old` or `new`.
    pub build: String,
    pub mode: String,
    pub issues: Vec<CanonicalIssue>,
}

impl CanonicalReport {
    /// Whether the issues are acceptable under the report's mode.
    pub fn passes(&self) -> bool {
        match self.mode.as_str() {
            "strict" => self.issues.is_empty(),
            _ => self.issues.iter().all(|i| i.class != "structural"),
        }
    }
}

impl CanonicalMode {
    pub fn as_str(self) -> &'static str {
        match self {
            CanonicalMode::Off => "off",
            CanonicalMode::Compat => "compat",
            CanonicalMode::Strict => "strict",
        }
    }
}

/// Position of a standard section id in the canonical order, which differs
/// from numeric id order (tag sits before global, data count before code).
fn rank(id: u8) -> Option<u8> {
    Some(match id {
        1 => 1,   // type
        2 => 2,   // import
        3 => 3,   // function
        4 => 4,   // table
        5 => 5,   // memory
        13 => 6,  // tag
        6 => 7,   // global
        7 => 8,   // export
        8 => 9,   // start
        9 => 10,  // element
        12 => 11, // data count
        10 => 12, // code
        11 => 13, // data
        _ => return None,
    })
}

fn read_leb_u32(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result: u32 = 0;
    for shift in (0..35).step_by(7) {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        result |= u32::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(result);
        }
    }
    None
}

fn issue(rule: &str, class: &str, message: String, offset: usize) -> CanonicalIssue {
    CanonicalIssue {
        rule: rule.to_string(),
        class: class.to_string(),
        message,
        byte_offset: offset as u64,
    }
}

/// Scan the top-level sections of `bytes` and report layout anomalies.
///
/// Malformed headers are reported as structural issues and stop the scan;
/// the regular parser reports the detailed decode error afterwards.
pub fn check_layout(build: &str, bytes: &[u8], mode: CanonicalMode) -> CanonicalReport {
    let mut issues = Vec::new();
    if bytes.len() >= 8 && &bytes[..4] == b"\0asm" {
        scan_sections(bytes, &mut issues);
    }
    CanonicalReport {
        build: build.to_string(),
        mode: mode.as_str().to_string(),
        issues,
    }
}

fn scan_sections(bytes: &[u8], issues: &mut Vec<CanonicalIssue>) {
    let mut pos = 8usize;
    let mut last_rank = 0u8;
    let mut last_standard_start = 0usize;
    let mut seen_standard: HashMap<u8, usize> = HashMap::new();
    let mut custom: HashMap<String, (String, usize)> = HashMap::new();
    let mut name_offset: Option<usize> = None;
    let mut count = 0usize;

    while pos < bytes.len() {
        count += 1;
        if count > MAX_SECTIONS {
            issues.push(issue(
                "section-limit",
                "structural",
                format!("more than {MAX_SECTIONS} sections; layout check stopped"),
                pos,
            ));
            return;
        }
        let start = pos;
        let id = bytes[pos];
        pos += 1;
        let Some(size) = read_leb_u32(bytes, &mut pos) else {
            issues.push(issue(
                "section-header",
                "structural",
                "section size is not a valid LEB128 value".to_string(),
                start,
            ));
            return;
        };
        let Some(end) = pos.checked_add(size as usize).filter(|e| *e <= bytes.len()) else {
            issues.push(issue(
                "section-header",
                "structural",
                format!("section {id} extends past the end of the module"),
                start,
            ));
            return;
        };

        if id == 0 {
            let mut p = pos;
            let name_len = read_leb_u32(bytes, &mut p).map(|n| n as usize);
            let name = name_len
                .and_then(|n| p.checked_add(n).filter(|e| *e <= end).map(|e| (p, e)))
                .map(|(s, e)| String::from_utf8_lossy(&bytes[s..e]).into_owned());
            if let (Some(name), Some(n)) = (name, name_len) {
                let content = &bytes[p + n..end];
                let digest = hex::encode(Sha256::digest(content));
                if name == "name" {
                    name_offset.get_or_insert(start);
                }
                if METADATA_SECTIONS.contains(&name.as_str()) {
                    match custom.get(&name) {
                        Some((first_digest, first_offset)) if *first_digest != digest => {
                            issues.push(issue(
                                "conflicting-custom-section",
                                "structural",
                                format!(
                                    "custom section '{name}' appears again with different \
                                     content (first at offset {first_offset})"
                                ),
                                start,
                            ));
                        }
                        Some((_, first_offset)) => {
                            issues.push(issue(
                                "duplicate-custom-section",
                                "variation",
                                format!(
                                    "custom section '{name}' repeats identical content \
                                     (first at offset {first_offset})"
                                ),
                                start,
                            ));
                        }
                        None => {
                            custom.insert(name, (digest, start));
                        }
                    }
                }
            }
        } else {
            match rank(id) {
                None => issues.push(issue(
                    "unknown-section-id",
                    "structural",
                    format!("unknown standard section id {id}"),
                    start,
                )),
                Some(r) => {
                    if let Some(first) = seen_standard.get(&id) {
                        issues.push(issue(
                            "duplicate-standard-section",
                            "structural",
                            format!(
                                "standard section {id} appears again (first at offset {first})"
                            ),
                            start,
                        ));
                    } else {
                        seen_standard.insert(id, start);
                        if r < last_rank {
                            issues.push(issue(
                                "section-order",
                                "structural",
                                format!("standard section {id} appears out of canonical order"),
                                start,
                            ));
                        }
                    }
                    last_rank = last_rank.max(r);
                    last_standard_start = start;
                }
            }
        }
        pos = end;
    }

    if let Some(offset) = name_offset {
        if offset < last_standard_start {
            issues.push(issue(
                "name-section-position",
                "variation",
                "the 'name' section appears before the last standard section".to_string(),
                offset,
            ));
        }
    }
}
