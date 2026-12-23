// SPDX-License-Identifier: MIT

//! The report model, and the renderers that operate on it.
//!
//! The three output formats used to be produced only from a live
//! [`crate::report::SafetyReport`], which meant a pipeline that stored the JSON
//! could not later turn it into the Markdown a reviewer wanted without rerunning
//! the whole comparison against inputs that may have moved.
//!
//! [`RenderableReport`] breaks that coupling. It is the owned, round-trippable
//! model that `--format json` emits, and the text and Markdown renderers are
//! implemented *on it* rather than on the live report. A live run and a
//! re-render of that run's JSON therefore go through exactly the same code, so
//! they cannot drift apart.
//!
//! ```text
//!   SafetyReport ──to_renderable()──► RenderableReport ──► text / markdown / json
//!                                            ▲
//!                       saved report.json ───┘  (RenderableReport::from_json_str)
//! ```

use std::collections::{BTreeMap, BTreeSet};

use colored::Colorize;
use serde::{Deserialize, Serialize};

use crate::diff::{CompatibilityAxis, Severity};
use crate::report::{AxisStatus, ReportedFinding};

/// Version of the JSON report shape.
pub const REPORT_SCHEMA_VERSION: u32 = 1;

/// Provenance metadata embedded in every report for auditability.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Provenance {
    /// Tool version from crate metadata (CARGO_PKG_VERSION).
    pub tool_version: String,
    /// Timestamp in ISO 8601 / RFC 3339 format.
    /// Empty string when `--no-timestamp` is active.
    #[serde(default)]
    pub timestamp: String,
    /// Input identifiers: paths, contract IDs, or content hashes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<String>,
    /// Resolved ledger sequence number (if fetched via RPC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sequence: Option<u64>,
    /// Stellar network passphrase / identifier (if fetched via RPC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// Sanitized RPC endpoint URL (if fetched via RPC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpc_endpoint: Option<String>,
    /// On-chain code hash (if fetched via RPC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_hash: Option<String>,
    /// Ledger sequence until which the sampled ledger entry is live
    /// (`liveUntilLedgerSeq`), if the RPC reported one. Absent when the
    /// entry has no TTL or the endpoint did not report it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_until_ledger_seq: Option<u64>,
    /// Symlink resolution for the old and/or new input, when either was a
    /// local path that was (or passed through) a symlink. Empty when
    /// neither input was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symlinks: Vec<crate::loader::SymlinkResolution>,
    /// The Git commit (full SHA) the tool was invoked from, when the working
    /// directory is inside a Git repository and the `git` binary is
    /// available. `None` otherwise — Git metadata is captured on a
    /// best-effort basis and is never required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
}

/// Severity counts, serialized as a nested `counts` object.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct SeverityCounts {
    pub critical: usize,
    pub warning: usize,
    pub info: usize,
}

/// Summary of lineage validation results, present only when `--lineage-store`
/// was given.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LineageSummary {
    /// How many live historical versions lineage validation actually checked
    /// the candidate against. `0` means the candidate passed *vacuously*
    /// (nothing in history was compared against it, typically
    /// `--max-live-versions 0`), not that history was checked and found
    /// compatible — see `docs/lineage-walkthrough.md`.
    pub historical_versions_checked: usize,
}

/// Errors from reading a saved JSON report.
#[derive(Debug)]
pub enum RenderError {
    /// The bytes were not valid JSON, or did not match the report shape.
    Malformed(serde_json::Error),
    /// The input was empty after trimming whitespace.
    EmptyInput,
    /// The report declares a schema version this build cannot render.
    IncompatibleSchema {
        found: u32,
        supported: u32,
        tool_version: String,
    },
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RenderError::Malformed(err) => write!(
                f,
                "not a valid Soroban Upgrade Safeguard JSON report: {err}. \
                 Expected a document produced by `--format json`."
            ),
            RenderError::EmptyInput => write!(
                f,
                "render input is empty or whitespace-only. Expected a saved JSON report produced by `--format json`."
            ),
            RenderError::IncompatibleSchema {
                found,
                supported,
                tool_version,
            } => write!(
                f,
                "report uses schema version {found}, but this build of \
                 soroban-upgrade-safeguard {} only understands version \
                 {supported}. The report was written by tool version {tool_version}. \
                 Re-run the comparison with this build, or use a build that \
                 supports schema version {found}.",
                env!("CARGO_PKG_VERSION"),
            ),
        }
    }
}

impl std::error::Error for RenderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RenderError::Malformed(err) => Some(err),
            RenderError::EmptyInput => None,
            RenderError::IncompatibleSchema { .. } => None,
        }
    }
}

/// The machine-readable report, and the input to every renderer.
///
/// This is what `--format json` writes and what the `render` subcommand reads
/// back. It carries everything the text and Markdown renderers need, which is
/// what makes a stored report a complete artifact rather than a summary.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct RenderableReport {
    /// Shape version of this document. See [`REPORT_SCHEMA_VERSION`].
    #[serde(default = "default_schema_version")]
    pub report_schema_version: u32,
    /// Provenance metadata (tool version, timestamp, inputs).
    #[serde(default)]
    pub provenance: Provenance,
    pub is_safe: bool,
    pub strict: bool,
    pub counts: SeverityCounts,
    /// Findings (of any severity) acknowledged by the suppression config.
    pub suppressed_count: usize,
    pub total_findings: usize,
    pub recommended_bump: String,
    /// Interface hash of the old build, when the pipeline supplied specs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_interface_hash: Option<String>,
    /// Interface hash of the new build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_interface_hash: Option<String>,
    /// Analysis scope and storage coverage for this report.
    #[serde(default)]
    pub scope: crate::report::AnalysisScope,
    #[serde(default)]
    pub storage_coverage: String,
    /// Categories in a [`BTreeMap`] so the JSON key order is stable and
    /// diffable across runs.
    pub findings_by_category: BTreeMap<String, Vec<ReportedFinding>>,
    /// Per-axis pass/warning/fail verdict.
    #[serde(default)]
    pub axis_verdicts: BTreeMap<CompatibilityAxis, AxisStatus>,
    /// Axes whose findings gate `is_safe` (per policy and `--strict`).
    #[serde(default)]
    pub gated_axes: BTreeSet<CompatibilityAxis>,
    /// Findings grouped by the compatibility axis they were classified under.
    #[serde(default)]
    pub findings_by_axis: BTreeMap<CompatibilityAxis, Vec<ReportedFinding>>,
    #[serde(default)]
    pub call_abi: crate::call_abi::CallAbiCompatibility,
    #[serde(default)]
    pub empirical: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub empirical_findings: Vec<crate::empirical::EmpiricalFinding>,
    /// Coverage and integrity status of the empirical storage snapshot's
    /// manifest. `None` when empirical validation did not run, or ran
    /// against a live RPC sample rather than a manifest-bearing local
    /// snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_integrity: Option<crate::snapshot_manifest::SnapshotIntegrityReport>,
    /// The upgrade's impact graph, present only when `--impact-graph`
    /// requested it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact_graph: Option<crate::impact_graph::ImpactGraph>,
    /// Summary of lineage validation results, present only when
    /// `--lineage-store` was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<LineageSummary>,
    /// What this run recorded about a `--policy-bundle`, present only
    /// when one was given — and, since a failed bundle aborts the run
    /// before a report exists, always reflects a *verified* bundle. See
    /// `docs/policy-bundles.md`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_bundle: Option<crate::policy_bundle::BundleProvenance>,
    /// Configured compatibility budgets ([`crate::budget`]) that were exceeded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub budget_violations: Vec<crate::budget::BudgetViolation>,
    /// Migration history, present only once this document has been through
    /// `upgrade-report` (or [`crate::migration::upgrade_to_latest`]) at least
    /// once. Absent on a report written directly by a live run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<crate::migration::MigrationRecord>,
    /// Findings covered by a verified data migration. See
    /// [`crate::contract_migration`] — not to be confused with [`Self::migration`]
    /// above, which is this *report document's own* schema-version history.
    #[serde(default)]
    pub migrated_count: usize,
    /// Whether the upgrade is fully, partly, or not at all migrated.
    #[serde(default)]
    pub migration_status: crate::contract_migration::MigrationStatus,
    /// Declared migrations that did not verify, and coverage gaps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migration_diagnostics: Vec<crate::contract_migration::MigrationDiagnostic>,

    /// Static complexity profile for the old WASM build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complexity_old: Option<crate::wasm_complexity::WasmComplexityProfile>,
    /// Static complexity profile for the new WASM build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complexity_new: Option<crate::wasm_complexity::WasmComplexityProfile>,
    /// Delta between the old and new complexity profiles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complexity_delta: Option<crate::wasm_complexity::WasmComplexityDelta>,
    /// Complexity budget entries exceeded by the new build. Always gates
    /// `is_safe` when present.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub complexity_violations: Vec<crate::wasm_complexity::ComplexityViolation>,
}

fn default_schema_version() -> u32 {
    REPORT_SCHEMA_VERSION
}

/// The conventional terminal width, used when width-aware text wrapping is
/// requested (a terminal, or an explicit `--width`) but no more specific
/// number could be determined.
pub const DEFAULT_TEXT_WIDTH: usize = 80;

/// Floor on `--width`/detected width: below this, word-wrapping a typical
/// finding message would produce more line breaks than content, which is
/// unreadable rather than merely narrow. A degenerate value is clamped up to
/// this rather than rejected, so a scripting mistake narrows output instead
/// of failing the run.
pub const MIN_TEXT_WIDTH: usize = 20;

/// Word-wrap `message` to fit within `width` columns when printed after
/// `prefix` (typically a short severity marker plus a trailing space) on the
/// first line. Continuation lines are indented to align under where the
/// message text starts, not under `prefix` itself, and the wrap never
/// breaks between `prefix` and the first word of `message` — a marker is
/// never left alone on its own line, even if that pushes the first line
/// past `width`. Never splits a single word across lines either, for the
/// same reason: a word is the smallest unit a reader can use to keep their
/// place in a broken-up sentence.
///
/// Column counts are approximate — each `char` counts as one column, which
/// slightly undercounts a handful of "wide" display characters (some CJK,
/// some emoji). That's a deliberate simplification: getting it exactly right
/// needs a Unicode East-Asian-width table, which is more machinery than a
/// line-wrapping nicety for finding messages (overwhelmingly ASCII) justifies.
fn wrap_with_prefix(prefix: &str, message: &str, width: usize) -> String {
    wrap_with_hanging(prefix, prefix.chars().count(), message, width)
}

/// Like [`wrap_with_prefix`], but continuation lines are indented by
/// `indent_width` columns instead of the width of `prefix`.
fn wrap_with_hanging(prefix: &str, indent_width: usize, message: &str, width: usize) -> String {
    let indent = " ".repeat(indent_width);
    // When the prefix alone doesn't leave room to wrap meaningfully, don't
    // try — one long line beats a "line" per word.
    let available = width.saturating_sub(indent_width);

    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in message.split_whitespace() {
        let candidate_len = if current.is_empty() {
            word.chars().count()
        } else {
            current.chars().count() + 1 + word.chars().count()
        };
        if !current.is_empty() && available > 0 && candidate_len > available {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() || lines.is_empty() {
        lines.push(current);
    }

    let mut out = String::with_capacity(prefix.len() + message.len());
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            out.push_str(prefix);
        } else {
            out.push('\n');
            out.push_str(&indent);
        }
        out.push_str(line);
    }
    out
}

impl RenderableReport {
    /// Redact local filesystem paths embedded in provenance, in place.
    ///
    /// Currently that means resolved symlink targets (`provenance.symlinks`),
    /// which are absolute by construction and can expose a username or
    /// workspace layout. Interface hashes, contract IDs, and RPC endpoints
    /// (already sanitized by [`crate::rpc::redact_url`]) are untouched.
    pub fn redact_local_paths(&mut self) {
        for symlink in &mut self.provenance.symlinks {
            symlink.requested = crate::redact::redact_local_path(&symlink.requested);
            symlink.resolved = crate::redact::redact_local_path(&symlink.resolved);
        }
    }

    /// Parse a previously emitted JSON report.
    pub fn from_json_str(json: &str) -> Result<Self, RenderError> {
        if json.trim().is_empty() {
            return Err(RenderError::EmptyInput);
        }

        let probe: SchemaProbe = serde_json::from_str(json).map_err(RenderError::Malformed)?;
        if probe.report_schema_version > REPORT_SCHEMA_VERSION {
            return Err(RenderError::IncompatibleSchema {
                found: probe.report_schema_version,
                supported: REPORT_SCHEMA_VERSION,
                tool_version: probe.tool_version,
            });
        }

        // Handle backward compatibility: old reports may have `lineage_versions_checked`
        // as a flat field instead of the new `lineage` object.
        let mut value: serde_json::Value =
            serde_json::from_str(json).map_err(RenderError::Malformed)?;
        if let Some(obj) = value.as_object_mut() {
            if obj.get("lineage").is_none() {
                if let Some(checked) = obj.remove("lineage_versions_checked") {
                    obj.insert(
                        "lineage".to_string(),
                        serde_json::json!({"historical_versions_checked": checked}),
                    );
                }
            }
        }

        serde_json::from_value(value).map_err(RenderError::Malformed)
    }

    /// True when both builds' interface hashes are known and equal.
    pub fn interface_unchanged(&self) -> Option<bool> {
        match (&self.old_interface_hash, &self.new_interface_hash) {
            (Some(old), Some(new)) => Some(old == new),
            _ => None,
        }
    }

    /// The interface-hash block shared by the text and Markdown headers.
    fn interface_hash_lines(&self) -> Vec<(&'static str, String)> {
        let mut lines = Vec::new();
        if let Some(old) = &self.old_interface_hash {
            lines.push(("Old Interface Hash", old.clone()));
        }
        if let Some(new) = &self.new_interface_hash {
            lines.push(("New Interface Hash", new.clone()));
        }
        if let Some(unchanged) = self.interface_unchanged() {
            lines.push((
                "Interface",
                if unchanged {
                    "unchanged (identical interface hash)".to_string()
                } else {
                    "changed (interface hash differs)".to_string()
                },
            ));
        }
        lines
    }

    /// Render provenance as a compact text block for human-readable outputs.
    fn provenance_block_text(&self) -> String {
        let mut block = String::new();
        block.push_str(
            &"────────────────────────────────────────\n"
                .dimmed()
                .to_string(),
        );
        block.push_str(&format!("Tool:     v{}\n", self.provenance.tool_version).dimmed());
        if !self.provenance.timestamp.is_empty() {
            block.push_str(&format!("Time:     {}\n", self.provenance.timestamp).dimmed());
        }
        for input in &self.provenance.inputs {
            block.push_str(&format!("Input:    {input}\n").dimmed());
        }
        if let Some(seq) = self.provenance.ledger_sequence {
            block.push_str(&format!("Ledger:   {seq}\n").dimmed());
        }
        if let Some(ref net) = self.provenance.network {
            block.push_str(&format!("Network:  {net}\n").dimmed());
        }
        if let Some(ref rpc) = self.provenance.rpc_endpoint {
            block.push_str(&format!("RPC:      {rpc}\n").dimmed());
        }
        if let Some(ref hash) = self.provenance.code_hash {
            block.push_str(&format!("CodeHash: {hash}\n").dimmed());
        }
        if let Some(seq) = self.provenance.live_until_ledger_seq {
            block.push_str(&format!("LiveUntil: ledger {seq}\n").dimmed());
        }
        for symlink in &self.provenance.symlinks {
            block.push_str(
                &format!("Symlink:  {} -> {}\n", symlink.requested, symlink.resolved).dimmed(),
            );
        }
        if let Some(ref commit) = self.provenance.git_commit {
            block.push_str(&format!("Commit:   {commit}\n").dimmed());
        }
        block.push_str(
            &"────────────────────────────────────────\n"
                .dimmed()
                .to_string(),
        );
        block
    }

    /// Render provenance as a compact Markdown block.
    fn provenance_block_markdown(&self) -> String {
        let mut block = String::new();
        block.push_str("###### Provenance\n\n");
        block.push_str(&format!(
            "- **Tool**: {}\n",
            markdown_code_span(&format!(
                "soroban-upgrade-safeguard v{}",
                self.provenance.tool_version
            ))
        ));
        if !self.provenance.timestamp.is_empty() {
            block.push_str(&format!(
                "- **Timestamp**: {}\n",
                markdown_code_span(&self.provenance.timestamp)
            ));
        }
        for input in &self.provenance.inputs {
            block.push_str(&format!("- **Input**: {}\n", markdown_code_span(input)));
        }
        if let Some(seq) = self.provenance.ledger_sequence {
            block.push_str(&format!("- **Ledger Sequence**: `{seq}`\n"));
        }
        if let Some(ref net) = self.provenance.network {
            block.push_str(&format!("- **Network**: `{net}`\n"));
        }
        if let Some(ref rpc) = self.provenance.rpc_endpoint {
            block.push_str(&format!("- **RPC Endpoint**: `{rpc}`\n"));
        }
        if let Some(ref hash) = self.provenance.code_hash {
            block.push_str(&format!("- **Code Hash**: `{hash}`\n"));
        }
        if let Some(seq) = self.provenance.live_until_ledger_seq {
            block.push_str(&format!("- **Live Until Ledger**: `{seq}`\n"));
        }
        for symlink in &self.provenance.symlinks {
            block.push_str(&format!(
                "- **Symlink**: {} -> {}\n",
                markdown_code_span(&symlink.requested),
                markdown_code_span(&symlink.resolved)
            ));
        }
        if let Some(ref commit) = self.provenance.git_commit {
            block.push_str(&format!("- **Commit**: {}\n", markdown_code_span(commit)));
        }
        block.push('\n');
        block
    }

    /// Render the structured, human-readable text output for the CLI.
    /// Render as plain text (no width-aware wrapping). Equivalent to
    /// `to_text_with_width(explain, None)`; kept as the default entry point
    /// so every existing caller (and every fixture built against this
    /// method's output) is unaffected by the addition of width-aware
    /// wrapping.
    pub fn to_text(&self, explain: bool) -> String {
        self.to_text_with_width(explain, None)
    }

    /// Filter displayed text findings without changing counts or verdicts.
    pub fn to_text_with_min_severity(
        &self,
        explain: bool,
        width: Option<usize>,
        minimum: &Severity,
    ) -> String {
        if *minimum == Severity::Info {
            return self.to_text_with_width(explain, width);
        }
        let mut view = self.clone();
        let visible = |finding: &ReportedFinding| match minimum {
            Severity::Info => true,
            Severity::Warning => finding.finding.severity != Severity::Info,
            Severity::Critical => finding.finding.severity == Severity::Critical,
        };
        for findings in view.findings_by_category.values_mut() {
            findings.retain(&visible);
        }
        for findings in view.findings_by_axis.values_mut() {
            findings.retain(&visible);
        }
        view.to_text_with_width(explain, width)
    }

    /// Render as plain text, word-wrapping each finding message to fit
    /// `width` columns when given. `None` renders exactly like [`Self::to_text`]
    /// — unwrapped, matching current behavior. The wrap is applied only to
    /// finding/suppressed-finding message lines (see [`wrap_with_prefix`]);
    /// banners, counts, and headings are never wrapped, since breaking those
    /// up would hurt readability rather than help it. Never used by
    /// [`Self::to_json`]/[`Self::to_markdown`] — width-aware formatting is a
    /// text-only concern.
    pub fn to_text_with_width(&self, explain: bool, width: Option<usize>) -> String {
        let mut output = String::new();
        output.push_str(
            &"\n========================================\n"
                .bold()
                .to_string(),
        );
        output.push_str(
            &"    SOROBAN UPGRADE SAFETY REPORT\n"
                .bold()
                .cyan()
                .to_string(),
        );
        if self.strict {
            output.push_str(&"    [STRICT MODE ACTIVE]\n".bold().yellow().to_string());
        }
        output.push_str(
            &"========================================\n"
                .bold()
                .to_string(),
        );

        let status = if self.is_safe {
            "✅ PASSED (No breaking changes detected)".green().bold()
        } else if self.strict && self.counts.critical == 0 {
            "❌ FAILED (Warnings detected in strict mode)".red().bold()
        } else {
            "❌ FAILED (Critical breaking changes detected)"
                .red()
                .bold()
        };
        output.push_str(&format!("Status: {}\n", status));
        output.push_str(&format!("Analysis scope: {}\n", self.scope.summary_line()));
        output.push_str(&format!("Storage coverage: {}\n", self.storage_coverage));

        output.push_str("\nCompatibility Verdicts:\n");
        let axes_in_order = vec![
            crate::diff::CompatibilityAxis::StorageLayout,
            crate::diff::CompatibilityAxis::CallAbi,
            crate::diff::CompatibilityAxis::EventIndexer,
            crate::diff::CompatibilityAxis::SourceLevel,
            crate::diff::CompatibilityAxis::RuntimeSurface,
        ];
        for axis in axes_in_order {
            let axis_status = self
                .axis_verdicts
                .get(&axis)
                .cloned()
                .unwrap_or(crate::report::AxisStatus::Passed);
            let status_str = match axis_status {
                crate::report::AxisStatus::Passed => "✅ PASSED".green().bold(),
                crate::report::AxisStatus::Warning => "⚠️ WARNING (Non-gated)".yellow().bold(),
                crate::report::AxisStatus::Failed => "❌ FAILED".red().bold(),
            };
            let label = match axis {
                crate::diff::CompatibilityAxis::StorageLayout => "Storage Layout",
                crate::diff::CompatibilityAxis::CallAbi => "Call ABI",
                crate::diff::CompatibilityAxis::EventIndexer => "Event & Indexer",
                crate::diff::CompatibilityAxis::SourceLevel => "Source Level",
                crate::diff::CompatibilityAxis::RuntimeSurface => "Runtime Surface",
            };
            output.push_str(&format!("  - {:<18} {}\n", label, status_str));
        }
        output.push_str(&self.directional_call_abi_text(width));
        output.push('\n');

        let crit_str = if self.counts.critical > 0 {
            self.counts.critical.to_string().red().bold()
        } else {
            self.counts.critical.to_string().green()
        };
        let warn_str = if self.counts.warning > 0 {
            self.counts.warning.to_string().yellow().bold()
        } else {
            self.counts.warning.to_string().normal()
        };
        let info_str = self.counts.info.to_string().blue();

        output.push_str(&format!("Critical: {}\n", crit_str));
        output.push_str(&format!("Warnings: {}\n", warn_str));
        output.push_str(&format!("Info:     {}\n", info_str));
        if self.suppressed_count > 0 {
            output.push_str(&format!(
                "Suppressed: {}\n",
                self.suppressed_count.to_string().magenta().bold()
            ));
        }
        let bump_str = match self.recommended_bump.as_str() {
            "major" => "major".red().bold(),
            "minor" => "minor".yellow().bold(),
            "patch" => "patch".green().bold(),
            other => other.normal(),
        };
        output.push_str(&format!("Recommended Bump: {}\n", bump_str));
        for (label, value) in self.interface_hash_lines() {
            output.push_str(&format!("{}: {}\n", label, value.dimmed()));
        }
        output.push_str(
            &"----------------------------------------\n\n"
                .dimmed()
                .to_string(),
        );

        output.push_str(&self.provenance_block_text());

        if self.total_findings == 0 {
            output.push_str(&"No relevant changes detected. The upgrade is identical in its exports and types.\n".green().to_string());
            return output;
        }

        for axis in &[
            crate::diff::CompatibilityAxis::StorageLayout,
            crate::diff::CompatibilityAxis::CallAbi,
            crate::diff::CompatibilityAxis::EventIndexer,
            crate::diff::CompatibilityAxis::SourceLevel,
            crate::diff::CompatibilityAxis::RuntimeSurface,
        ] {
            let group = match self.findings_by_axis.get(axis) {
                Some(g) if !g.is_empty() => g,
                _ => continue,
            };

            let label = match axis {
                crate::diff::CompatibilityAxis::StorageLayout => "STORAGE LAYOUT COMPATIBILITY",
                crate::diff::CompatibilityAxis::CallAbi => "CALL ABI COMPATIBILITY",
                crate::diff::CompatibilityAxis::EventIndexer => "EVENT & INDEXER COMPATIBILITY",
                crate::diff::CompatibilityAxis::SourceLevel => "SOURCE LEVEL COMPATIBILITY",
                crate::diff::CompatibilityAxis::RuntimeSurface => "RUNTIME SURFACE COMPATIBILITY",
            };

            output.push_str(
                &format!("--- [{}] ---\n", label)
                    .magenta()
                    .bold()
                    .to_string(),
            );

            for reported in group {
                self.append_finding_text(&mut output, reported, width, explain);
            }
            output.push('\n');
        }

        self.append_unclassified_text(&mut output, width, explain);

        if !self.is_safe {
            if self.strict && self.counts.critical == 0 {
                output.push_str(
                    &"⚠️  ACTION REQUIRED: Strict mode is active and warnings were detected.\n"
                        .yellow()
                        .bold()
                        .to_string(),
                );
                output.push_str(
                    &"These warnings must be resolved or strict mode disabled to proceed.\n"
                        .yellow()
                        .to_string(),
                );
            } else {
                output.push_str(&"⚠️  ACTION REQUIRED: The new contract version modifies existing storage layouts or function interfaces.\n".red().bold().to_string());
                output.push_str(&"Deploying this upgrade will result in orphaned data, serialization panics, or broken integrations.\n".red().to_string());
            }
        }

        if self.empirical {
            output.push_str(
                &"\n========================================\n"
                    .bold()
                    .to_string(),
            );
            output.push_str(
                &"    EMPIRICAL STORAGE VALIDATION SUMMARY\n"
                    .bold()
                    .magenta()
                    .to_string(),
            );
            output.push_str(
                &"========================================\n"
                    .bold()
                    .to_string(),
            );
            let successes = self
                .empirical_findings
                .iter()
                .filter(|ef| ef.is_success)
                .count();
            let failures = self
                .empirical_findings
                .iter()
                .filter(|ef| !ef.is_success)
                .count();
            let total_sampled = self.empirical_findings.len();
            output.push_str(&format!("Total Sampled UDT Values: {}\n", total_sampled));
            output.push_str(&format!(
                "  - Decoded Successfully: {}\n",
                successes.to_string().green()
            ));
            output.push_str(&format!(
                "  - Failed to Decode:     {}\n",
                if failures > 0 {
                    failures.to_string().red().bold().to_string()
                } else {
                    failures.to_string()
                }
            ));
            output.push_str("Limits: Stellar RPC does not support wildcard ledger enumeration. Coverage is bounded to instance storage or offline files.\n");

            if let Some(integrity) = &self.snapshot_integrity {
                use crate::snapshot_manifest::SnapshotIntegrity;
                output.push_str("\nSnapshot Integrity:\n");
                let status_label = match integrity.integrity {
                    SnapshotIntegrity::Verified => "verified".green().to_string(),
                    SnapshotIntegrity::Unverified => {
                        "unverified (no manifest)".yellow().to_string()
                    }
                    SnapshotIntegrity::Failed => "failed".red().bold().to_string(),
                };
                output.push_str(&format!("  - Status: {}\n", status_label));
                output.push_str(&format!(
                    "  - Coverage: {}/{} entries verified\n",
                    integrity.entries_verified, integrity.entries_total
                ));
                if let Some(cid) = &integrity.contract_id {
                    output.push_str(&format!("  - Contract: {cid}\n"));
                }
                if let Some(ledger) = integrity.ledger_sequence {
                    output.push_str(&format!("  - Ledger sequence: {ledger}\n"));
                }
                for issue in &integrity.issues {
                    output.push_str(&format!("  - ⚠️  {issue}\n"));
                }
            }
        }

        if let Some(graph) = &self.impact_graph {
            output.push('\n');
            output.push_str(
                &"========================================\n"
                    .bold()
                    .to_string(),
            );
            output.push_str(&"    IMPACT GRAPH\n".bold().cyan().to_string());
            output.push_str(
                &"========================================\n"
                    .bold()
                    .to_string(),
            );
            output.push_str(&format!(
                "Nodes: {}  Edges: {}\n",
                graph.limits.node_count, graph.limits.edge_count
            ));
            if graph.limits.truncated {
                output.push_str(
                    &format!(
                        "⚠️  Truncated to fit limits (max {} nodes / {} edges; full graph had {} nodes / {} edges)\n",
                        graph.limits.max_nodes,
                        graph.limits.max_edges,
                        graph.limits.total_nodes,
                        graph.limits.total_edges
                    )
                    .yellow()
                    .to_string(),
                );
            }
            output.push_str(
                "See --format json for the full graph (nodes, edges, and their kinds).\n",
            );
        }

        if let Some(lineage) = &self.lineage {
            output.push('\n');
            if lineage.historical_versions_checked == 0 {
                output.push_str(
                    &"⚠️  Lineage: 0 historical versions checked — the candidate passed \
                       vacuously; nothing in history was actually compared against it \
                       (see --max-live-versions).\n"
                        .yellow()
                        .to_string(),
                );
            } else {
                output.push_str(&format!(
                    "Lineage: {} historical version(s) checked.\n",
                    lineage.historical_versions_checked
                ));
            }
        }

        if let Some(bundle) = &self.policy_bundle {
            output.push('\n');
            output.push_str(&format!(
                "🏛️  Policy bundle: {} (signer(s): {})\n",
                bundle.bundle_id,
                bundle.signer_identities.join(", ")
            ));
        }

        if !self.budget_violations.is_empty() {
            output.push('\n');
            output.push_str(
                &"========================================\n"
                    .bold()
                    .to_string(),
            );
            output.push_str(&"    COMPATIBILITY BUDGETS\n".bold().red().to_string());
            output.push_str(
                &"========================================\n"
                    .bold()
                    .to_string(),
            );
            for violation in &self.budget_violations {
                output.push_str(&format!("🔴 {violation}\n").red().to_string());
            }
        }

        if self.complexity_delta.is_some() {
            output.push('\n');
            output.push_str(
                &"========================================\n"
                    .bold()
                    .to_string(),
            );
            output.push_str(&"    WASM COMPLEXITY DELTA\n".bold().cyan().to_string());
            output.push_str(
                &"========================================\n"
                    .bold()
                    .to_string(),
            );
            output.push_str(
                &"(Static analysis only — not an execution-cost estimate)\n"
                    .dimmed()
                    .to_string(),
            );
            output.push_str(&self.complexity_delta_text());
            if !self.complexity_violations.is_empty() {
                output.push('\n');
                output.push_str(
                    &"--- Complexity Budget Violations ---\n"
                        .red()
                        .bold()
                        .to_string(),
                );
                for v in &self.complexity_violations {
                    output.push_str(&format!("🔴 {v}\n").red().to_string());
                }
            }
        }

        output
    }

    /// Keys identifying the findings already rendered inside the per-axis
    /// sections, so the unclassified pass below does not re-render them.
    fn classified_finding_keys(&self) -> BTreeSet<(String, String, Option<String>)> {
        self.findings_by_axis
            .values()
            .flatten()
            .map(|r| {
                (
                    r.finding.category.clone(),
                    r.finding.message.clone(),
                    r.finding.target.clone(),
                )
            })
            .collect()
    }

    /// Findings that carry no compatibility axis (for example environment
    /// metadata) and are therefore absent from every per-axis section.
    fn unclassified_findings(&self) -> Vec<&ReportedFinding> {
        let classified = self.classified_finding_keys();
        self.findings_by_category
            .values()
            .flatten()
            .filter(|r| {
                !classified.contains(&(
                    r.finding.category.clone(),
                    r.finding.message.clone(),
                    r.finding.target.clone(),
                ))
            })
            .collect()
    }

    fn append_finding_text(
        &self,
        output: &mut String,
        reported: &ReportedFinding,
        width: Option<usize>,
        explain: bool,
    ) {
        let finding = &reported.finding;

        if reported.suppressed {
            let body = match width {
                Some(w) => wrap_with_prefix("🔕 [SUPPRESSED] ", &finding.message, w),
                None => format!("🔕 [SUPPRESSED] {}", finding.message),
            };
            output.push_str(&format!("{}\n", body.dimmed()));
            if let Some(reason) = &reported.suppression_reason {
                output.push_str(&format!("    ↳ reason: {}\n", reason).dimmed().to_string());
            }
            return;
        }

        let (prefix, body) = match finding.severity {
            Severity::Critical => ("🔴 ", finding.message.as_str()),
            Severity::Warning => ("🟡 ", finding.message.as_str()),
            Severity::Info => ("🔵 ", finding.message.as_str()),
        };
        // A targetless finding has no symbol to pin the message to, so the
        // category stands in as its label in text output.
        let message = if finding.target.is_none() {
            format!("[{}] {body}", finding.category)
        } else {
            body.to_string()
        };
        let line = match width {
            Some(w) => wrap_with_prefix(prefix, &message, w),
            None => format!("{prefix}{message}"),
        };
        let formatted = match finding.severity {
            Severity::Critical => line.red(),
            Severity::Warning => line.yellow(),
            Severity::Info => line.cyan(),
        };
        output.push_str(&format!("{}\n", formatted));
        if self.empirical {
            if let Some(ref udt_name) = finding.type_name {
                let matching_emp: Vec<&crate::empirical::EmpiricalFinding> = self
                    .empirical_findings
                    .iter()
                    .filter(|ef| &ef.type_name == udt_name)
                    .collect();
                if !matching_emp.is_empty() {
                    let has_failures = matching_emp.iter().any(|ef| !ef.is_success);
                    if has_failures {
                        for ef in matching_emp.iter().filter(|ef| !ef.is_success) {
                            if let Some(ref err) = ef.error {
                                output.push_str(
                                    &format!(
                                        "    ↳ 🔴 [CONFIRMED] Stored data failed to decode: {}\n",
                                        err
                                    )
                                    .red()
                                    .bold()
                                    .to_string(),
                                );
                            }
                        }
                    } else {
                        output.push_str(&"    ↳ 🟢 [CONTRADICTED] Sampled stored values all decoded successfully under the new spec.\n".green().to_string());
                    }
                } else {
                    output.push_str(
                        &"    ↳ ⚪ [UNCONFIRMED] No matching stored data found in the sample.\n"
                            .dimmed()
                            .to_string(),
                    );
                }
            }
        }
        if explain {
            if let Some(remediation) = &reported.remediation {
                output.push_str(
                    &format!("    ↳ guidance: {}\n", remediation)
                        .green()
                        .to_string(),
                );
            }
        }
    }

    fn append_unclassified_text(&self, output: &mut String, width: Option<usize>, explain: bool) {
        let unclassified = self.unclassified_findings();
        if unclassified.is_empty() {
            return;
        }
        output.push_str(&"--- [OTHER FINDINGS] ---\n".magenta().bold().to_string());
        for reported in unclassified {
            output.push_str(&format!("[{}]\n", reported.finding.category));
            self.append_finding_text(output, reported, width, explain);
        }
        output.push('\n');
    }

    fn append_finding_markdown(
        &self,
        output: &mut String,
        reported: &ReportedFinding,
        explain: bool,
    ) {
        let finding = &reported.finding;

        if reported.suppressed {
            output.push_str(&format!(
                "- 🔕 **[SUPPRESSED]** {}\n",
                markdown_escape_text(&finding.message)
            ));
            if let Some(reason) = &reported.suppression_reason {
                output.push_str(&format!("  - ↳ reason: {}\n", markdown_escape_text(reason)));
            }
            return;
        }

        let emoji = match finding.severity {
            Severity::Critical => "🔴",
            Severity::Warning => "🟡",
            Severity::Info => "🔵",
        };
        output.push_str(&format!(
            "- {} {}\n",
            emoji,
            markdown_escape_text(&finding.message)
        ));
        if self.empirical {
            if let Some(ref udt_name) = finding.type_name {
                let matching_emp: Vec<&crate::empirical::EmpiricalFinding> = self
                    .empirical_findings
                    .iter()
                    .filter(|ef| &ef.type_name == udt_name)
                    .collect();
                if !matching_emp.is_empty() {
                    let has_failures = matching_emp.iter().any(|ef| !ef.is_success);
                    if has_failures {
                        for ef in matching_emp.iter().filter(|ef| !ef.is_success) {
                            if let Some(ref err) = ef.error {
                                output.push_str(&format!(
                                    "  - ↳ 🔴 **[CONFIRMED]** Stored data failed to decode: {}\n",
                                    markdown_code_span(err)
                                ));
                            }
                        }
                    } else {
                        output.push_str("  - ↳ 🟢 **[CONTRADICTED]** Sampled stored values all decoded successfully under the new spec.\n");
                    }
                } else {
                    output.push_str(
                        "  - ↳ ⚪ **[UNCONFIRMED]** No matching stored data found in the sample.\n",
                    );
                }
            }
        }
        if explain {
            if let Some(remediation) = &reported.remediation {
                output.push_str(&format!(
                    "  - ↳ guidance: {}\n",
                    markdown_escape_text(remediation)
                ));
            }
        }
    }

    fn append_unclassified_markdown(&self, output: &mut String, explain: bool) {
        let unclassified = self.unclassified_findings();
        if unclassified.is_empty() {
            return;
        }
        output.push_str("### Other Findings\n\n");
        let mut current_category: Option<&str> = None;
        for reported in unclassified {
            if current_category != Some(reported.finding.category.as_str()) {
                current_category = Some(&reported.finding.category);
                output.push_str(&format!(
                    "### {}\n\n",
                    markdown_escape_text(&reported.finding.category)
                ));
            }
            self.append_finding_markdown(output, reported, explain);
        }
        output.push('\n');
    }

    /// Filter displayed findings while retaining the original counts and verdict.
    pub fn to_markdown_with_min_severity(&self, minimum: &Severity) -> String {
        self.to_markdown_explained(minimum, false)
    }

    /// Like [`Self::to_markdown_with_min_severity`], and adds the remediation
    /// guidance under each finding when `explain` is set.
    pub fn to_markdown_explained(&self, minimum: &Severity, explain: bool) -> String {
        if *minimum == Severity::Info {
            return self.to_markdown_with_explain(explain);
        }
        let mut view = self.clone();
        let visible = |finding: &ReportedFinding| match minimum {
            Severity::Info => true,
            Severity::Warning => finding.finding.severity != Severity::Info,
            Severity::Critical => finding.finding.severity == Severity::Critical,
        };
        for findings in view.findings_by_category.values_mut() {
            findings.retain(&visible);
        }
        for findings in view.findings_by_axis.values_mut() {
            findings.retain(&visible);
        }
        view.to_markdown_with_explain(explain)
    }

    pub fn to_markdown(&self) -> String {
        self.to_markdown_with_explain(false)
    }

    fn to_markdown_with_explain(&self, explain: bool) -> String {
        let mut output = String::new();
        output.push_str("# Soroban Upgrade Safety Report\n\n");

        let status = if self.is_safe {
            "✅ PASSED (No breaking changes detected)"
        } else {
            "❌ FAILED (Critical breaking changes detected)"
        };
        output.push_str(&format!("## Status: {}\n\n", status));
        output.push_str(&format!(
            "**Analysis scope**: {}  \n",
            markdown_code_span(&self.scope.summary_line())
        ));
        output.push_str(&format!(
            "**Storage coverage**: {}\n\n",
            markdown_code_span(&self.storage_coverage)
        ));

        output.push_str("### Compatibility Verdicts\n\n");
        output.push_str("| Compatibility Axis | Status | Gated |\n");
        output.push_str("| :--- | :--- | :--- |\n");

        let axes_in_order = vec![
            crate::diff::CompatibilityAxis::StorageLayout,
            crate::diff::CompatibilityAxis::CallAbi,
            crate::diff::CompatibilityAxis::EventIndexer,
            crate::diff::CompatibilityAxis::SourceLevel,
            crate::diff::CompatibilityAxis::RuntimeSurface,
        ];

        for axis in axes_in_order {
            let status = self
                .axis_verdicts
                .get(&axis)
                .cloned()
                .unwrap_or(crate::report::AxisStatus::Passed);
            let status_str = match status {
                crate::report::AxisStatus::Passed => "✅ PASSED",
                crate::report::AxisStatus::Warning => "⚠️ WARNING",
                crate::report::AxisStatus::Failed => "❌ FAILED",
            };
            let label = match axis {
                crate::diff::CompatibilityAxis::StorageLayout => "Storage Layout",
                crate::diff::CompatibilityAxis::CallAbi => "Call ABI",
                crate::diff::CompatibilityAxis::EventIndexer => "Event & Indexer",
                crate::diff::CompatibilityAxis::SourceLevel => "Source Level",
                crate::diff::CompatibilityAxis::RuntimeSurface => "Runtime Surface",
            };
            let gated = if self.gated_axes.contains(&axis) {
                "Yes"
            } else {
                "No"
            };
            output.push_str(&format!("| **{}** | {} | {} |\n", label, status_str, gated));
        }
        output.push('\n');

        output.push_str("### Summary Table\n\n");
        output.push_str("| Finding Severity | Count |\n");
        output.push_str("| :--- | :--- |\n");
        output.push_str(&format!("| **Critical** | {} |\n", self.counts.critical));
        output.push_str(&format!("| **Warning** | {} |\n", self.counts.warning));
        output.push_str(&format!("| **Info** | {} |\n", self.counts.info));
        if self.suppressed_count > 0 {
            output.push_str(&format!("| **Suppressed** | {} |\n", self.suppressed_count));
        }
        output.push_str(&format!(
            "\n**Recommended SemVer Bump**: {}\n\n",
            markdown_code_span(&self.recommended_bump)
        ));
        output.push_str(&self.directional_call_abi_markdown());
        for (label, value) in self.interface_hash_lines() {
            output.push_str(&format!(
                "**{}**: {}\n\n",
                markdown_escape_text(label),
                markdown_code_span(&value)
            ));
        }
        output.push_str("---\n\n");

        output.push_str(&self.provenance_block_markdown());
        output.push_str("---\n\n");

        if self.total_findings == 0 {
            output.push_str("No relevant changes detected. The upgrade is identical in its exports and types.\n");
            return output;
        }

        for axis in &[
            crate::diff::CompatibilityAxis::StorageLayout,
            crate::diff::CompatibilityAxis::CallAbi,
            crate::diff::CompatibilityAxis::EventIndexer,
            crate::diff::CompatibilityAxis::SourceLevel,
            crate::diff::CompatibilityAxis::RuntimeSurface,
        ] {
            let group = match self.findings_by_axis.get(axis) {
                Some(g) if !g.is_empty() => g,
                _ => continue,
            };

            let label = match axis {
                crate::diff::CompatibilityAxis::StorageLayout => "Storage Layout Compatibility",
                crate::diff::CompatibilityAxis::CallAbi => "Call ABI Compatibility",
                crate::diff::CompatibilityAxis::EventIndexer => "Event & Indexer Compatibility",
                crate::diff::CompatibilityAxis::SourceLevel => "Source Level Compatibility",
                crate::diff::CompatibilityAxis::RuntimeSurface => "Runtime Surface Compatibility",
            };

            output.push_str(&format!("### {}\n\n", markdown_escape_text(label)));
            let mut current_category: Option<&str> = None;
            for reported in group {
                let finding = &reported.finding;
                if current_category != Some(finding.category.as_str()) {
                    current_category = Some(&finding.category);
                    output.push_str(&format!(
                        "### {}\n\n",
                        markdown_escape_text(&finding.category)
                    ));
                }
                self.append_finding_markdown(&mut output, reported, explain);
            }
            output.push('\n');
        }

        self.append_unclassified_markdown(&mut output, explain);

        if !self.is_safe {
            output.push_str("### ⚠️ Action Required\n\n");
            output.push_str("- The new contract version modifies existing storage layouts or function interfaces.\n");
            output.push_str("- Deploying this upgrade will result in orphaned data, serialization panics, or broken integrations.\n\n");
        }

        if self.empirical {
            output.push_str("### 📊 Empirical Storage Validation Summary\n\n");
            let successes = self
                .empirical_findings
                .iter()
                .filter(|ef| ef.is_success)
                .count();
            let failures = self
                .empirical_findings
                .iter()
                .filter(|ef| !ef.is_success)
                .count();
            let total_sampled = self.empirical_findings.len();
            output.push_str(&format!(
                "- **Total Sampled UDT Values**: {}\n",
                total_sampled
            ));
            output.push_str(&format!("- **Decoded Successfully**: {}\n", successes));
            output.push_str(&format!("- **Failed to Decode**: {}\n", failures));
            output.push_str("- **Limits**: Stellar RPC does not support wildcard ledger enumeration. Coverage is bounded to instance storage or offline files.\n\n");

            if let Some(integrity) = &self.snapshot_integrity {
                use crate::snapshot_manifest::SnapshotIntegrity;
                output.push_str("#### Snapshot Integrity\n\n");
                let status_label = match integrity.integrity {
                    SnapshotIntegrity::Verified => "✅ verified",
                    SnapshotIntegrity::Unverified => "⚠️ unverified (no manifest)",
                    SnapshotIntegrity::Failed => "🔴 failed",
                };
                output.push_str(&format!("- **Status**: {}\n", status_label));
                output.push_str(&format!(
                    "- **Coverage**: {}/{} entries verified\n",
                    integrity.entries_verified, integrity.entries_total
                ));
                if let Some(cid) = &integrity.contract_id {
                    output.push_str(&format!("- **Contract**: `{cid}`\n"));
                }
                if let Some(ledger) = integrity.ledger_sequence {
                    output.push_str(&format!("- **Ledger sequence**: {ledger}\n"));
                }
                if !integrity.issues.is_empty() {
                    output.push_str("- **Issues**:\n");
                    for issue in &integrity.issues {
                        output.push_str(&format!("  - {issue}\n"));
                    }
                }
                output.push('\n');
            }
        }

        if let Some(graph) = &self.impact_graph {
            output.push_str("### 🕸️ Impact Graph\n\n");
            output.push_str(&format!(
                "- **Nodes**: {}\n- **Edges**: {}\n",
                graph.limits.node_count, graph.limits.edge_count
            ));
            if graph.limits.truncated {
                output.push_str(&format!(
                    "- **Truncated**: yes (max {} nodes / {} edges; full graph had {} nodes / {} edges)\n",
                    graph.limits.max_nodes,
                    graph.limits.max_edges,
                    graph.limits.total_nodes,
                    graph.limits.total_edges
                ));
            }
            output.push_str(
                "- See `--format json` for the full graph (nodes, edges, and their kinds).\n\n",
            );
        }

        if let Some(lineage) = &self.lineage {
            if lineage.historical_versions_checked == 0 {
                output.push_str(
                    "### ⚠️ Lineage\n\n0 historical versions checked — the candidate passed \
                     vacuously; nothing in history was actually compared against it (see \
                     `--max-live-versions`).\n\n",
                );
            } else {
                output.push_str(&format!(
                    "### Lineage\n\n{} historical version(s) checked.\n\n",
                    lineage.historical_versions_checked
                ));
            }
        }

        if let Some(bundle) = &self.policy_bundle {
            output.push_str(&format!(
                "### 🏛️ Policy Bundle\n\n- **Bundle ID**: {}\n- **Signer(s)**: {}\n\n",
                bundle.bundle_id,
                bundle.signer_identities.join(", ")
            ));
        }

        if !self.budget_violations.is_empty() {
            output.push_str("### 🔴 Compatibility Budgets Exceeded\n\n");
            output.push_str("| Scope | Metric | Measured | Limit |\n|---|---|---|---|\n");
            for violation in &self.budget_violations {
                output.push_str(&format!(
                    "| `{}` | {:?} | {} | {} |\n",
                    violation.scope, violation.metric, violation.measured, violation.limit
                ));
            }
            output.push('\n');
        }

        if self.complexity_delta.is_some() {
            output.push_str("### 📊 WASM Complexity Delta\n\n");
            output.push_str("> **Static analysis only** — these counts describe the code section as decoded by the tool. They are not Soroban host gas estimates or execution profiling data.\n\n");
            output.push_str(&self.complexity_delta_markdown());
            if !self.complexity_violations.is_empty() {
                output.push_str("#### 🔴 Complexity Budget Violations\n\n");
                for v in &self.complexity_violations {
                    output.push_str(&format!("- {v}\n"));
                }
                output.push('\n');
            }
        }

        output
    }

    /// Render GitHub Actions workflow command annotations.
    ///
    /// Emits one annotation per finding, levelled to match the severity:
    /// - `Critical` → `::error`
    /// - `Warning`  → `::warning`
    /// - `Info`     → `::notice`
    ///
    /// Suppressed findings are emitted as `::notice` instead of their original
    /// severity, so they appear in the log without blocking the run.
    /// Filter annotations without changing the final pass/fail line.
    pub fn to_github_actions_with_min_severity(&self, minimum: &Severity) -> String {
        if *minimum == Severity::Info {
            return self.to_github_actions();
        }
        let mut view = self.clone();
        for findings in view.findings_by_category.values_mut() {
            findings.retain(|reported| match minimum {
                Severity::Info => true,
                Severity::Warning => reported.finding.severity != Severity::Info,
                Severity::Critical => reported.finding.severity == Severity::Critical,
            });
        }
        view.to_github_actions()
    }

    pub fn to_github_actions(&self) -> String {
        let mut output = String::new();
        let mut categories: Vec<_> = self.findings_by_category.keys().collect();
        categories.sort();
        for category in categories {
            if let Some(findings) = self.findings_by_category.get(category) {
                for reported in findings {
                    let finding = &reported.finding;
                    let level = if reported.suppressed {
                        "notice"
                    } else {
                        match finding.severity {
                            Severity::Critical => "error",
                            Severity::Warning => "warning",
                            Severity::Info => "notice",
                        }
                    };
                    let message = finding.message.replace(['\r', '\n'], " ");
                    output.push_str(&format!("::{level}::[{category}] {message}\n"));
                }
            }
        }
        output.push_str(&format!(
            "Soroban Upgrade Safeguard: {}\n",
            if self.is_safe { "PASSED" } else { "FAILED" }
        ));
        output
    }

    /// GitLab Code Quality report limited to findings at or above `minimum`.
    pub fn to_gitlab_code_quality_with_min_severity(&self, minimum: &Severity) -> String {
        let mut view = self.clone();
        for findings in view.findings_by_category.values_mut() {
            findings.retain(|reported| match minimum {
                Severity::Info => true,
                Severity::Warning => reported.finding.severity != Severity::Info,
                Severity::Critical => reported.finding.severity == Severity::Critical,
            });
        }
        view.to_gitlab_code_quality()
    }

    /// GitLab Code Quality report: a JSON array that GitLab shows in merge
    /// requests. Each finding keeps its rule id, and its fingerprint is a hash
    /// of the rule, category, target and message, so it is stable across runs.
    /// Names and messages are encoded by the JSON serializer, never spliced
    /// into the output by hand.
    pub fn to_gitlab_code_quality(&self) -> String {
        use sha2::{Digest, Sha256};

        let path = self
            .provenance
            .inputs
            .last()
            .map(String::as_str)
            .unwrap_or("contract.wasm");
        let mut entries = Vec::new();
        for (category, findings) in &self.findings_by_category {
            for reported in findings {
                let finding = &reported.finding;
                let rule = if reported.rule_id.is_empty() {
                    category.as_str()
                } else {
                    reported.rule_id.as_str()
                };
                let target = finding.target.as_deref().unwrap_or("");
                // A suppressed finding stays visible but cannot block the pipeline.
                let severity = if reported.suppressed {
                    "info"
                } else {
                    match finding.severity {
                        Severity::Critical => "critical",
                        Severity::Warning => "major",
                        Severity::Info => "info",
                    }
                };
                let mut hasher = Sha256::new();
                hasher.update(format!("{rule}\n{category}\n{target}\n{}", finding.message));
                entries.push(serde_json::json!({
                    "description": format!(
                        "[{category}] {}{}",
                        if reported.suppressed { "(suppressed) " } else { "" },
                        finding.message
                    ),
                    "check_name": rule,
                    "fingerprint": hex::encode(hasher.finalize()),
                    "severity": severity,
                    "location": { "path": path, "lines": { "begin": 1 } },
                }));
            }
        }
        serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".to_string())
    }

    /// Render the complexity delta section as plain text.
    fn complexity_delta_text(&self) -> String {
        let mut out = String::new();
        let delta = match &self.complexity_delta {
            Some(d) => d,
            None => return out,
        };

        let fmt_delta = |d: &crate::wasm_complexity::MetricDelta| -> String {
            let sign = if d.absolute >= 0 { "+" } else { "" };
            match d.pct {
                Some(pct) => format!(
                    "{} → {} ({}{}, {}{:.2}%)",
                    d.old, d.new, sign, d.absolute, sign, pct
                ),
                None => format!("{} → {} ({}{})", d.old, d.new, sign, d.absolute),
            }
        };

        out.push_str(&format!(
            "  {:<22} {}\n",
            "defined_functions:",
            fmt_delta(&delta.defined_functions)
        ));
        out.push_str(&format!(
            "  {:<22} {}\n",
            "total_instructions:",
            fmt_delta(&delta.total_instructions)
        ));
        out.push_str("  Per-family instruction counts:\n");
        for (family, d) in &delta.by_family {
            out.push_str(&format!(
                "    {:<20} {}\n",
                format!("{family}:"),
                fmt_delta(d)
            ));
        }
        out
    }

    /// Render the complexity delta section as Markdown.
    fn complexity_delta_markdown(&self) -> String {
        let mut out = String::new();
        let delta = match &self.complexity_delta {
            Some(d) => d,
            None => return out,
        };

        out.push_str("| Metric | Old | New | Δ Absolute | Δ % |\n");
        out.push_str("|---|---:|---:|---:|---:|\n");

        let fmt_pct = |pct: Option<f64>| -> String {
            match pct {
                Some(p) => format!("{:+.2}%", p),
                None => "—".to_string(),
            }
        };
        let d = &delta.defined_functions;
        out.push_str(&format!(
            "| `defined_functions` | {} | {} | {:+} | {} |\n",
            d.old,
            d.new,
            d.absolute,
            fmt_pct(d.pct)
        ));
        let d = &delta.total_instructions;
        out.push_str(&format!(
            "| `total_instructions` | {} | {} | {:+} | {} |\n",
            d.old,
            d.new,
            d.absolute,
            fmt_pct(d.pct)
        ));
        for (family, d) in &delta.by_family {
            out.push_str(&format!(
                "| `{}` | {} | {} | {:+} | {} |\n",
                family,
                d.old,
                d.new,
                d.absolute,
                fmt_pct(d.pct)
            ));
        }
        out.push('\n');
        out
    }

    fn directional_call_abi_text(&self, width: Option<usize>) -> String {
        let mut out = String::from("\nDirectional Call ABI:\n");
        for verdict in [
            &self.call_abi.old_client_to_new_contract,
            &self.call_abi.new_client_to_old_contract,
        ] {
            let label = match verdict.direction {
                crate::call_abi::CallDirection::OldClientToNewContract => {
                    "old client -> new contract"
                }
                crate::call_abi::CallDirection::NewClientToOldContract => {
                    "new client -> old contract"
                }
            };
            out.push_str(&format!(
                "  - {:<28} {}\n",
                label,
                if verdict.compatible {
                    "PASSED"
                } else {
                    "FAILED"
                }
            ));
            for br in verdict.breaks.iter().take(8) {
                let detail = format!("{}: {}", br.path, br.reason);
                match width {
                    Some(w) => {
                        out.push_str(&format!("{}\n", wrap_with_hanging("      ", 8, &detail, w)))
                    }
                    None => out.push_str(&format!("      {detail}\n")),
                }
            }
        }
        out
    }

    fn directional_call_abi_markdown(&self) -> String {
        let mut out = String::from("### Directional Call ABI\n\n");
        for verdict in [
            &self.call_abi.old_client_to_new_contract,
            &self.call_abi.new_client_to_old_contract,
        ] {
            let label = match verdict.direction {
                crate::call_abi::CallDirection::OldClientToNewContract => {
                    "Old client → new contract"
                }
                crate::call_abi::CallDirection::NewClientToOldContract => {
                    "New client → old contract"
                }
            };
            let compatibility = if verdict.compatible {
                "passed"
            } else {
                "failed"
            };
            out.push_str(&format!(
                "- **{}**: {}\n",
                label,
                markdown_code_span(compatibility)
            ));
            for br in verdict.breaks.iter().take(8) {
                out.push_str(&format!(
                    "  - {} — {}\n",
                    markdown_code_span(&br.path),
                    markdown_escape_text(&br.reason)
                ));
            }
        }
        out.push('\n');
        out
    }
}

/// Minimal view used to read the schema version before full deserialization.
#[derive(Deserialize)]
struct SchemaProbe {
    #[serde(default = "default_schema_version")]
    report_schema_version: u32,
    #[serde(default = "unknown_tool_version")]
    tool_version: String,
}

fn unknown_tool_version() -> String {
    "unknown".to_string()
}

fn markdown_escape_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.replace("\r\n", "\n").replace('\r', "\n").chars() {
        match ch {
            '\n' => escaped.push_str("\\n"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '!' | '|' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn markdown_code_span(value: &str) -> String {
    let normalized = value.replace("\r\n", "\n").replace('\r', "\n");
    let normalized = normalized.replace('\n', "\\n");
    let mut longest_backtick_run = 0;
    let mut current_run = 0;
    for ch in normalized.chars() {
        if ch == '`' {
            current_run += 1;
            longest_backtick_run = longest_backtick_run.max(current_run);
        } else {
            current_run = 0;
        }
    }
    let fence = "`".repeat(longest_backtick_run + 1);
    format!("{fence}{normalized}{fence}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{DiffReport, Finding};
    use crate::report::SafetyReport;
    use crate::spec::ContractSpec;

    fn finding(severity: Severity, category: &str, message: &str) -> Finding {
        Finding {
            severity,
            axes: Vec::new(),
            category: category.to_string(),
            message: message.to_string(),
            type_name: None,
            target: Some("thing".to_string()),
            change: None,
            root_target: None,
        }
    }

    fn targetless_finding(severity: Severity, category: &str, message: &str) -> Finding {
        Finding {
            severity,
            axes: Vec::new(),
            category: category.to_string(),
            message: message.to_string(),
            type_name: None,
            target: None,
            change: None,
            root_target: None,
        }
    }

    fn sample_report() -> SafetyReport {
        let diff = DiffReport {
            findings: vec![
                finding(
                    Severity::Critical,
                    "Function Removed",
                    "Function 'a' was removed.",
                ),
                finding(Severity::Warning, "Parameter Renamed", "Parameter renamed."),
                finding(Severity::Info, "Function Added", "New function 'b' added."),
            ],
        };
        let empty_spec = ContractSpec::default();
        SafetyReport::new_with_specs(&diff, &empty_spec, &empty_spec)
    }

    #[test]
    fn round_trip_text_matches_a_live_run() {
        let live = sample_report();
        // `to_renderable` re-stamps the clock on every call, so both sides of
        // the comparison must share one render to stay independent of the wall
        // clock second boundary.
        let live_renderable = live.to_renderable();
        let live_text = live_renderable.to_text(false);

        let json = serde_json::to_string_pretty(&live_renderable).unwrap();
        let restored = RenderableReport::from_json_str(&json).unwrap();

        assert_eq!(restored.to_text(false), live_text);
    }

    #[test]
    fn round_trip_markdown_matches_a_live_run() {
        let live = sample_report();
        let live_renderable = live.to_renderable();
        let live_markdown = live_renderable.to_markdown();

        let json = serde_json::to_string_pretty(&live_renderable).unwrap();
        let restored = RenderableReport::from_json_str(&json).unwrap();

        assert_eq!(restored.to_markdown(), live_markdown);
    }

    #[test]
    fn round_trip_preserves_explain_guidance() {
        let diff = DiffReport {
            findings: vec![finding(
                Severity::Critical,
                "Function Removed",
                "Function 'a' was removed.",
            )],
        };
        let empty_spec = ContractSpec::default();
        let live = SafetyReport::with_suppressions_with_specs(
            &diff,
            &crate::suppression::SuppressionConfig::default(),
            true,
            false,
            &empty_spec,
            &empty_spec,
            None,
        );

        let live_renderable = live.to_renderable();
        let json = serde_json::to_string(&live_renderable).unwrap();
        let restored = RenderableReport::from_json_str(&json).unwrap();

        assert_eq!(
            restored.to_text(true),
            live_renderable.to_text(true),
            "remediation guidance must survive the round trip"
        );
        assert!(restored.to_text(true).contains("guidance:"));
    }

    #[test]
    fn round_trip_is_idempotent() {
        let json = serde_json::to_string(&sample_report().to_renderable()).unwrap();
        let once = RenderableReport::from_json_str(&json).unwrap();
        let twice_json = serde_json::to_string(&once).unwrap();
        let twice = RenderableReport::from_json_str(&twice_json).unwrap();

        assert_eq!(once.to_text(false), twice.to_text(false));
        assert_eq!(once.to_markdown(), twice.to_markdown());
        assert_eq!(json, twice_json);
    }

    #[test]
    fn a_newer_schema_version_is_rejected_clearly() {
        let mut value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&sample_report().to_renderable()).unwrap())
                .unwrap();
        value["report_schema_version"] = serde_json::json!(REPORT_SCHEMA_VERSION + 1);
        value["tool_version"] = serde_json::json!("99.0.0");

        let err = RenderableReport::from_json_str(&value.to_string())
            .expect_err("a newer schema must be rejected");

        let message = err.to_string();
        assert!(matches!(err, RenderError::IncompatibleSchema { .. }));
        assert!(message.contains("schema version"), "got: {message}");
        assert!(
            message.contains("99.0.0"),
            "should name the writing tool version, got: {message}"
        );
    }

    #[test]
    fn malformed_json_is_rejected_clearly() {
        let err = RenderableReport::from_json_str("{ not json").unwrap_err();
        assert!(matches!(err, RenderError::Malformed(_)));
        assert!(err.to_string().contains("not a valid"), "got: {err}");
    }

    #[test]
    fn a_json_document_of_the_wrong_shape_is_rejected() {
        let err = RenderableReport::from_json_str(r#"{"hello": "world"}"#).unwrap_err();
        assert!(matches!(err, RenderError::Malformed(_)));
    }

    #[test]
    fn backward_compat_lineage_versions_checked_migrated_to_lineage_object() {
        // Old report format had a flat `lineage_versions_checked` field.
        // New format uses `lineage` object with `historical_versions_checked`.
        // This test ensures old reports are correctly migrated.
        let mut old_report = serde_json::to_value(sample_report().to_renderable()).unwrap();
        // Remove new `lineage` field if present (it shouldn't be in sample_report)
        if let Some(obj) = old_report.as_object_mut() {
            obj.remove("lineage");
            obj.insert("lineage_versions_checked".to_string(), serde_json::json!(3));
        }
        let json = serde_json::to_string(&old_report).unwrap();

        let restored = RenderableReport::from_json_str(&json).unwrap();
        assert!(restored.lineage.is_some());
        assert_eq!(
            restored
                .lineage
                .as_ref()
                .unwrap()
                .historical_versions_checked,
            3
        );

        // Ensure the migrated field doesn't appear in output JSON
        let output_json = serde_json::to_value(&restored).unwrap();
        assert!(output_json.get("lineage_versions_checked").is_none());
        assert!(output_json.get("lineage").is_some());
    }

    #[test]
    fn backward_compat_prefers_lineage_object_when_both_present() {
        // If both fields are present (shouldn't happen), `lineage` object wins.
        let mut mixed_report = serde_json::to_value(sample_report().to_renderable()).unwrap();
        if let Some(obj) = mixed_report.as_object_mut() {
            obj.insert(
                "lineage".to_string(),
                serde_json::json!({"historical_versions_checked": 5}),
            );
            obj.insert(
                "lineage_versions_checked".to_string(),
                serde_json::json!(99),
            );
        }
        let json = serde_json::to_string(&mixed_report).unwrap();

        let restored = RenderableReport::from_json_str(&json).unwrap();
        assert!(restored.lineage.is_some());
        assert_eq!(restored.lineage.unwrap().historical_versions_checked, 5);
    }

    #[test]
    fn interface_unchanged_reflects_the_hashes() {
        let mut report = sample_report().to_renderable();
        assert_eq!(report.interface_unchanged(), None);

        report.old_interface_hash = Some("aa".to_string());
        assert_eq!(report.interface_unchanged(), None);

        report.new_interface_hash = Some("aa".to_string());
        assert_eq!(report.interface_unchanged(), Some(true));

        report.new_interface_hash = Some("bb".to_string());
        assert_eq!(report.interface_unchanged(), Some(false));
    }

    #[test]
    fn interface_hashes_appear_in_both_human_formats() {
        let mut report = sample_report().to_renderable();
        report.old_interface_hash = Some("a".repeat(64));
        report.new_interface_hash = Some("b".repeat(64));

        let text = report.to_text(false);
        assert!(text.contains("Old Interface Hash"));
        assert!(text.contains(&"b".repeat(64)));
        assert!(text.contains("changed (interface hash differs)"));

        let markdown = report.to_markdown();
        assert!(markdown.contains("**New Interface Hash**"));
        assert!(markdown.contains("unchanged") || markdown.contains("changed"));
    }

    #[test]
    fn provenance_appears_in_json_output() {
        let live = sample_report();
        let mut renderable = live.to_renderable();
        renderable.provenance = Provenance {
            tool_version: "0.1.0".to_string(),
            timestamp: "2024-01-15T10:30:00Z".to_string(),
            inputs: vec!["v1.wasm".to_string(), "v2.wasm".to_string()],
            ..Default::default()
        };

        let json = serde_json::to_string_pretty(&renderable).unwrap();
        assert!(json.contains("\"provenance\""));
        assert!(json.contains("0.1.0"));
        assert!(json.contains("2024-01-15T10:30:00Z"));
        assert!(json.contains("v1.wasm"));
        assert!(json.contains("v2.wasm"));
    }

    #[test]
    fn provenance_appears_in_text_output() {
        let live = sample_report();
        let mut renderable = live.to_renderable();
        renderable.provenance = Provenance {
            tool_version: "0.1.0".to_string(),
            timestamp: "2024-01-15T10:30:00Z".to_string(),
            inputs: vec!["v1.wasm".to_string(), "v2.wasm".to_string()],
            ..Default::default()
        };

        let text = renderable.to_text(false);
        assert!(text.contains("Tool:"));
        assert!(text.contains("v0.1.0"));
        assert!(text.contains("Time:"));
        assert!(text.contains("Input:"));
        assert!(text.contains("v1.wasm"));
    }

    #[test]
    fn provenance_appears_in_markdown_output() {
        let live = sample_report();
        let mut renderable = live.to_renderable();
        renderable.provenance = Provenance {
            tool_version: "0.1.0".to_string(),
            timestamp: "2024-01-15T10:30:00Z".to_string(),
            inputs: vec!["v1.wasm".to_string(), "v2.wasm".to_string()],
            ..Default::default()
        };

        let markdown = renderable.to_markdown();
        assert!(markdown.contains("###### Provenance"));
        assert!(markdown.contains("soroban-upgrade-safeguard v0.1.0"));
        assert!(markdown.contains("2024-01-15T10:30:00Z"));
    }

    #[test]
    fn markdown_escapes_sensitive_punctuation_in_findings() {
        let diff = DiffReport {
            findings: vec![Finding {
                severity: Severity::Critical,
                axes: Vec::new(),
                category: "Function [Removed]|Changed".to_string(),
                message: "target `name` has [brackets] | and a newline\nnext line".to_string(),
                type_name: Some("Type|Name`With`Punctuation".to_string()),
                target: Some("thing".to_string()),
                change: None,
                root_target: None,
            }],
        };
        let empty_spec = ContractSpec::default();
        let report = SafetyReport::new_with_specs(&diff, &empty_spec, &empty_spec);

        let markdown = report.generate_summary_markdown();

        assert!(markdown.contains("### Function \\[Removed\\]\\|Changed"));
        assert!(
            markdown.contains("target \\`name\\` has \\[brackets\\] \\| and a newline\\nnext line")
        );
        assert!(!markdown.contains("target `name` has [brackets] | and a newline\nnext line"));
    }

    #[test]
    fn markdown_code_spans_handle_backticks_without_breaking() {
        let rendered = markdown_code_span("value `with` backticks");

        assert!(rendered.starts_with("``"));
        assert!(rendered.ends_with("``"));
        assert!(rendered.contains("value `with` backticks"));
    }

    #[test]
    fn text_renders_targetless_finding_without_panic() {
        let diff = DiffReport {
            findings: vec![targetless_finding(
                Severity::Info,
                "Environment Changed",
                "Protocol version changed from 20 to 21",
            )],
        };
        let empty_spec = ContractSpec::default();
        let report = SafetyReport::new_with_specs(&diff, &empty_spec, &empty_spec);

        let text = report.generate_summary_text(false);

        // Should render the finding message without panic
        assert!(text.contains("Protocol version changed from 20 to 21"));
        assert!(text.contains("Environment Changed"));
        // Should not contain placeholder text like "unknown"
        assert!(!text.contains("unknown"));
    }

    #[test]
    fn markdown_renders_targetless_finding_without_panic() {
        let diff = DiffReport {
            findings: vec![targetless_finding(
                Severity::Info,
                "Environment Changed",
                "Protocol version changed from 20 to 21",
            )],
        };
        let empty_spec = ContractSpec::default();
        let report = SafetyReport::new_with_specs(&diff, &empty_spec, &empty_spec);

        let markdown = report.generate_summary_markdown();

        // Should render the finding message without panic
        assert!(markdown.contains("Protocol version changed from 20 to 21"));
        assert!(markdown.contains("Environment Changed"));
        // Should not contain placeholder text like "unknown"
        assert!(!markdown.contains("unknown"));
    }

    #[test]
    fn provenance_timestamp_suppressed_when_empty() {
        let live = sample_report();
        let mut renderable = live.to_renderable();
        renderable.provenance = Provenance {
            tool_version: "0.1.0".to_string(),
            timestamp: String::new(),
            inputs: vec![],
            ..Default::default()
        };

        let text = renderable.to_text(false);
        assert!(text.contains("Tool:"));
        assert!(!text.contains("Time:"));

        let markdown = renderable.to_markdown();
        assert!(markdown.contains("###### Provenance"));
        assert!(!markdown.contains("Timestamp"));
    }

    #[test]
    fn provenance_round_trips_through_json() {
        let live = sample_report();
        let mut renderable = live.to_renderable();
        renderable.provenance = Provenance {
            tool_version: "0.2.0".to_string(),
            timestamp: "2024-06-01T00:00:00Z".to_string(),
            inputs: vec!["old.wasm".to_string(), "new.wasm".to_string()],
            ..Default::default()
        };

        let json = serde_json::to_string(&renderable).unwrap();
        let restored = RenderableReport::from_json_str(&json).unwrap();

        assert_eq!(restored.provenance.tool_version, "0.2.0");
        assert_eq!(restored.provenance.timestamp, "2024-06-01T00:00:00Z");
        assert_eq!(restored.provenance.inputs.len(), 2);
        assert!(restored.provenance.inputs.contains(&"old.wasm".to_string()));
    }

    // -----------------------------------------------------------------
    // Width-aware text wrapping
    // -----------------------------------------------------------------

    fn wrapping_report(message: &str) -> SafetyReport {
        let diff = DiffReport {
            findings: vec![finding(Severity::Critical, "Wrap Test", message)],
        };
        let empty_spec = ContractSpec::default();
        SafetyReport::new_with_specs(&diff, &empty_spec, &empty_spec)
    }

    /// Twenty fixed-width (8 char) words. At MIN_TEXT_WIDTH (20) exactly two
    /// words fit per line, at DEFAULT_TEXT_WIDTH (80) exactly eight fit, and
    /// at 200 the whole message fits on one line — three genuinely different
    /// wrap outcomes from the same input, one per width tier this suite
    /// covers.
    fn wrap_test_message() -> String {
        vec!["abcdefgh"; 20].join(" ")
    }

    /// Lines belonging to the single wrapped finding, in order. Filtering by
    /// content (rather than position) is robust to unrelated header/summary
    /// lines around it.
    fn wrapped_finding_lines(text: &str) -> Vec<&str> {
        text.lines().filter(|l| l.contains("abcdefgh")).collect()
    }

    #[test]
    fn narrow_width_wraps_two_words_per_line_without_orphaning_the_marker() {
        let report = wrapping_report(&wrap_test_message());
        let text = report.generate_summary_text_with_width(false, Some(MIN_TEXT_WIDTH));
        let lines = wrapped_finding_lines(&text);

        let mut expected = vec!["🔴 abcdefgh abcdefgh".to_string()];
        expected.extend(std::iter::repeat_n("  abcdefgh abcdefgh".to_string(), 9));
        assert_eq!(lines, expected, "full text was:\n{text}");
    }

    #[test]
    fn standard_width_wraps_eight_words_per_line() {
        let report = wrapping_report(&wrap_test_message());
        let text = report.generate_summary_text_with_width(false, Some(DEFAULT_TEXT_WIDTH));
        let lines = wrapped_finding_lines(&text);

        let eight_words = ["abcdefgh"; 8].join(" ");
        let four_words = ["abcdefgh"; 4].join(" ");
        let expected = vec![
            format!("🔴 {eight_words}"),
            format!("  {eight_words}"),
            format!("  {four_words}"),
        ];
        assert_eq!(lines, expected, "full text was:\n{text}");
    }

    #[test]
    fn wide_width_keeps_the_whole_message_on_one_line() {
        let message = wrap_test_message();
        let report = wrapping_report(&message);
        let text = report.generate_summary_text_with_width(false, Some(200));
        let lines = wrapped_finding_lines(&text);

        assert_eq!(
            lines,
            vec![format!("🔴 {message}")],
            "full text was:\n{text}"
        );
    }

    #[test]
    fn no_width_leaves_the_message_unwrapped_on_one_line() {
        // `None` (the default `to_text`/`generate_summary_text` path) must
        // keep matching pre-width-awareness behavior exactly.
        let message = wrap_test_message();
        let report = wrapping_report(&message);
        let text = report.generate_summary_text(false);
        let lines = wrapped_finding_lines(&text);

        assert_eq!(
            lines,
            vec![format!("🔴 {message}")],
            "full text was:\n{text}"
        );
    }

    #[test]
    fn markdown_output_is_never_affected_by_width() {
        // generate_summary_markdown takes no width parameter at all, so this
        // documents *why* markdown can't wrap: the same long message must
        // still appear as a single unbroken line.
        let message = wrap_test_message();
        let report = wrapping_report(&message);
        let markdown = report.generate_summary_markdown();

        assert!(
            markdown.contains(&message),
            "markdown must contain the full, unwrapped message; got:\n{markdown}"
        );
    }

    #[test]
    fn json_output_is_never_affected_by_width() {
        // to_json takes no width parameter either: the serializable struct
        // carries the finding message verbatim, unbroken by any line width.
        let message = wrap_test_message();
        let report = wrapping_report(&message);
        let renderable = report.to_json();

        let findings = renderable
            .findings_by_category
            .get("Wrap Test")
            .expect("category must be present");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].finding.message, message);
    }
}
