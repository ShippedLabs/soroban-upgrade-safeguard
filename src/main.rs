// SPDX-License-Identifier: MIT

use anyhow::{Context, Result};
use clap::{Args as ClapArgs, CommandFactory, Parser, Subcommand, ValueEnum};
use colored::Colorize;
use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

mod timestamp;

use soroban_upgrade_safeguard::{
    attestation::{
        canonical_json_bytes, sign_statement, verify_artifacts, verify_signatures, ArtifactDigest,
        AttestedArtifact, AttestedVerdict, DsseEnvelope, Ed25519Signer, InTotoStatementV1,
        InTotoSubject, SafeguardPredicateV1, VerificationFailure, VerificationFailureKind,
        VerificationPolicy,
    },
    canonical, capability, category,
    color::{should_disable_color, ColorMode},
    diff,
    limits::ResourcePolicy,
    lint, loader, manifest, migration,
    oci::{self, OciArtifactKind, OciFetchConfig, OciReference},
    parser, preflight,
    remote::{self, RemoteFetchConfig, RemoteRef},
    render::{self, RenderableReport},
    report, report_schema,
    rpc::RpcClientConfig,
    spec,
    spec_json::{ExtractedSpec, InterfaceLockfile},
    storage_inference,
    storage_schema::{SchemaFormat, StorageSchema},
    suppression::{SuppressionConfig, DEFAULT_CONFIG_FILE},
};

#[cfg(feature = "watch")]
mod watch;

/// Environment variable providing a fallback suppression config path when
/// `--config` is not passed on the command line. See `--config`'s own help
/// text. CI systems can set this once instead of repeating `--config` on
/// every invocation; an explicit `--config` flag always takes precedence.
const CONFIG_PATH_ENV_VAR: &str = "SOROBAN_SAFEGUARD_CONFIG";

/// Keep narration separate from reports, and diagnostics on stderr.
#[derive(Clone, Copy)]
struct DiagnosticLog {
    quiet: bool,
    verbosity: u8,
    progress_to_stderr: bool,
    ascii: bool,
    plain: bool,
}

impl DiagnosticLog {
    fn new(args: &Args, progress_to_stderr: bool) -> Self {
        Self {
            quiet: args.quiet,
            verbosity: args.verbose,
            progress_to_stderr,
            ascii: args.ascii,
            plain: args.plain,
        }
    }

    fn progress(&self, line: impl std::fmt::Display) {
        if !self.quiet {
            let line = if self.ascii || self.plain {
                report::asciify_progress(&line.to_string())
            } else {
                line.to_string()
            };
            if self.progress_to_stderr {
                eprintln!("{line}");
            } else {
                println!("{line}");
            }
        }
    }

    fn diagnostic(&self, level: u8, message: impl std::fmt::Display) {
        if !self.quiet && self.verbosity >= level {
            eprintln!("[debug] {message}");
        }
    }

    fn timing(&self, stage: &str, start: std::time::Instant) {
        self.diagnostic(
            1,
            format_args!("{stage}: {:.3} ms", start.elapsed().as_secs_f64() * 1000.0),
        );
    }

    fn sections(&self, label: &str, bytes: &[u8]) {
        if self.quiet || self.verbosity < 2 {
            return;
        }
        for payload in wasmparser::Parser::new(0).parse_all(bytes) {
            match payload {
                Ok(payload) => {
                    if let Some((id, range)) = payload.as_section() {
                        self.diagnostic(
                            2,
                            format_args!("{label} section {id}: {} bytes", range.len()),
                        );
                    }
                }
                Err(error) => {
                    self.diagnostic(2, format_args!("{label} section scan: {error}"));
                    break;
                }
            }
        }
    }
}

/// Where a resolved suppression config path came from, for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigSource {
    /// Explicit `--config <PATH>`.
    Cli,
    /// The `SOROBAN_SAFEGUARD_CONFIG` environment variable.
    Env,
    /// Auto-discovered `.safeguard.toml` in the current directory.
    AutoDiscovered,
    /// Found in an ancestor directory via `--search-parent-config`.
    AncestorSearch,
}

impl std::fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigSource::Cli => write!(f, "--config"),
            ConfigSource::Env => write!(f, "{CONFIG_PATH_ENV_VAR} env var"),
            ConfigSource::AutoDiscovered => write!(f, "auto-discovered {DEFAULT_CONFIG_FILE}"),
            ConfigSource::AncestorSearch => write!(f, "--search-parent-config"),
        }
    }
}

/// Whether `dir` is the workspace boundary ancestor search must not go past:
/// a directory containing a `.git` entry. Checked with a plain path join
/// rather than `.is_dir()`/`.is_file()` specifically, since a git worktree
/// or submodule uses a `.git` *file* (a pointer to the real git dir)
/// where a normal checkout uses a directory — either one marks the same
/// boundary. Inclusive: this directory is itself still searched before the
/// walk stops.
fn is_workspace_boundary(dir: &Path) -> bool {
    dir.join(".git").exists()
}

/// Search `start`'s ancestors — not `start` itself, which the plain
/// auto-discovered-default tier already covers — for `.safeguard.toml`,
/// stopping at the workspace boundary ([`is_workspace_boundary`]) or the
/// filesystem root, whichever comes first. Returns every candidate found,
/// nearest to `start` first; purely lexical (`Path::parent`), so it cannot
/// loop even if a symlink appears in the chain.
fn find_ancestor_configs(start: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut dir = start.to_path_buf();
    loop {
        if dir != start {
            let candidate = dir.join(DEFAULT_CONFIG_FILE);
            if candidate.exists() {
                found.push(candidate);
            }
        }
        if is_workspace_boundary(&dir) {
            break;
        }
        match dir.parent() {
            Some(parent) => dir = parent.to_path_buf(),
            None => break,
        }
    }
    found
}

/// Resolve the `--search-parent-config` tier: `enabled` gates it entirely
/// (the search never runs otherwise), and it is only ever consulted by
/// [`load_suppressions`] after `--config`, the env var, and the current
/// directory have all come up empty.
///
/// More than one candidate along the ancestor chain is rejected outright —
/// silently picking the nearest would make the effective config depend on
/// exactly which subdirectory the tool happened to be run from, which is the
/// ambiguity this option exists to resolve, not reproduce one level up.
fn resolve_ancestor_config(enabled: bool) -> Result<Option<PathBuf>> {
    if !enabled {
        return Ok(None);
    }
    let cwd = std::env::current_dir().context("Failed to read the current directory")?;
    match find_ancestor_configs(&cwd).as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only.clone())),
        multiple => {
            let list = multiple
                .iter()
                .map(|p| {
                    format!(
                        "  - {}",
                        loader::normalize_path_display(&p.display().to_string())
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            anyhow::bail!(
                "Ambiguous --search-parent-config: found {} candidate suppression configs \
                 between '{}' and the workspace boundary:\n{list}\n\
                 Pass --config explicitly to choose one.",
                multiple.len(),
                loader::normalize_path_display(&cwd.display().to_string())
            );
        }
    }
}

/// Warn on stderr about config settings that are accepted but not applied.
fn warn_unapplied_settings(path: &Path) {
    for note in SuppressionConfig::unapplied_settings(path) {
        eprintln!("Warning: {}: {note}", path.display());
    }
}

/// Resolve and load the suppression config: `--config` wins, then the
/// `SOROBAN_SAFEGUARD_CONFIG` environment variable, then the auto-discovered
/// `.safeguard.toml` in the current directory, then (with
/// `search_parent_config`) an ancestor directory, else no suppressions are
/// applied. `no_config` bypasses all of it.
///
/// An explicit `--config`, env-var, or ancestor-search path that is missing
/// or malformed is an error; the current-directory default is silently
/// skipped when absent (existing behavior, unchanged).
fn load_suppressions(
    no_config: bool,
    cli_config: Option<&Path>,
    search_parent_config: bool,
) -> Result<(SuppressionConfig, Option<(PathBuf, ConfigSource)>)> {
    if no_config {
        return Ok((SuppressionConfig::default(), None));
    }
    if let Some(path) = cli_config {
        let config = SuppressionConfig::load_from_path(path)?;
        warn_unapplied_settings(path);
        return Ok((config, Some((path.to_path_buf(), ConfigSource::Cli))));
    }
    if let Some(env_path) = std::env::var_os(CONFIG_PATH_ENV_VAR) {
        let path = PathBuf::from(env_path);
        let config = SuppressionConfig::load_from_path(&path)?;
        warn_unapplied_settings(&path);
        return Ok((config, Some((path, ConfigSource::Env))));
    }
    if let Some(config) = SuppressionConfig::load_optional(Path::new(DEFAULT_CONFIG_FILE))? {
        warn_unapplied_settings(Path::new(DEFAULT_CONFIG_FILE));
        return Ok((
            config,
            Some((
                PathBuf::from(DEFAULT_CONFIG_FILE),
                ConfigSource::AutoDiscovered,
            )),
        ));
    }
    if let Some(path) = resolve_ancestor_config(search_parent_config)? {
        let config = SuppressionConfig::load_from_path(&path)?;
        warn_unapplied_settings(&path);
        return Ok((config, Some((path, ConfigSource::AncestorSearch))));
    }
    Ok((SuppressionConfig::default(), None))
}

/// Spec areas selectable with `--scope`.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum ScopeArg {
    /// Exported functions, parameters and return types.
    Functions,
    /// Structs, enums, unions and error enums.
    Types,
    /// Event definitions and schemas.
    Events,
    /// Environment metadata, host imports and the WASM runtime surface.
    Environment,
}

impl ScopeArg {
    fn area(self) -> diff::SpecArea {
        match self {
            Self::Functions => diff::SpecArea::Functions,
            Self::Types => diff::SpecArea::Types,
            Self::Events => diff::SpecArea::Events,
            Self::Environment => diff::SpecArea::Environment,
        }
    }
}

/// WASM section-layout check modes selectable with `--canonical`.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum CanonicalArg {
    /// Do not check the layout (default).
    #[default]
    Off,
    /// Report every anomaly; fail only on structural ones.
    Compat,
    /// Fail on any anomaly, including harmless compiler variation.
    Strict,
}

impl CanonicalArg {
    fn mode(self) -> canonical::CanonicalMode {
        match self {
            Self::Off => canonical::CanonicalMode::Off,
            Self::Compat => canonical::CanonicalMode::Compat,
            Self::Strict => canonical::CanonicalMode::Strict,
        }
    }
}

/// CLI values kept separate from the shared report severity type.
#[derive(ValueEnum, Clone, Copy, Debug)]
enum MinimumSeverity {
    Info,
    Warning,
    Critical,
}

impl MinimumSeverity {
    fn as_severity(&self) -> &diff::Severity {
        match self {
            Self::Info => &diff::Severity::Info,
            Self::Warning => &diff::Severity::Warning,
            Self::Critical => &diff::Severity::Critical,
        }
    }
}

/// Output format for the safety report.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum OutputFormat {
    /// Colored, human-readable report (default).
    #[default]
    Text,
    /// A single machine-readable JSON document for CI and dashboards.
    Json,
    /// Markdown document suitable for PR descriptions and comments.
    #[value(alias = "md")]
    Markdown,
    /// GitHub Actions workflow annotations.
    #[value(alias = "gha")]
    GithubActions,
}

/// Format names accepted wherever an output format is selected, in the order
/// they are listed back to the user on an argument error.
const SUPPORTED_OUTPUT_FORMATS: &str = "text, json, markdown, github-actions";

/// Explanation appended to every duplicate-destination diagnostic.
const UNIQUE_DESTINATIONS_HINT: &str = "every --output must write to a unique file path.";

/// Guidance for an output specification that names a format but no file, such
/// as `json:`.
const EMPTY_DESTINATION_HINT: &str =
    "Use FORMAT:PATH, for example 'json:report.json', or 'json' on its own for stdout.";

impl std::fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutputFormat::Text => write!(f, "text"),
            OutputFormat::Json => write!(f, "json"),
            OutputFormat::Markdown => write!(f, "markdown"),
            OutputFormat::GithubActions => write!(f, "github-actions"),
        }
    }
}

impl std::str::FromStr for OutputFormat {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "text" => Ok(OutputFormat::Text),
            "json" => Ok(OutputFormat::Json),
            "markdown" | "md" => Ok(OutputFormat::Markdown),
            "github-actions" | "gha" => Ok(OutputFormat::GithubActions),
            _ => Err(format!(
                "Unknown format '{s}'. Supported: {SUPPORTED_OUTPUT_FORMATS}"
            )),
        }
    }
}

impl OutputFormat {
    fn file_extension(&self) -> &'static str {
        match self {
            OutputFormat::Json => "json",
            OutputFormat::Markdown => "md",
            OutputFormat::Text => "txt",
            OutputFormat::GithubActions => "txt",
        }
    }
}

/// A single output specification: a format and an optional file path.
/// When `path` is `None`, output goes to stdout.
#[derive(Clone, Debug)]
struct OutputSpec {
    format: OutputFormat,
    path: Option<PathBuf>,
    inherit_format: bool,
}

impl std::str::FromStr for OutputSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if is_windows_absolute_path(s) {
            return Ok(OutputSpec {
                format: OutputFormat::Text,
                path: Some(PathBuf::from(s)),
                inherit_format: true,
            });
        }
        if let Some((fmt, path)) = s.split_once(':') {
            let _format: OutputFormat = fmt.parse().map_err(|_| {
                format!("Invalid format '{fmt}'. Supported: {SUPPORTED_OUTPUT_FORMATS}")
            })?;
            if path.trim().is_empty() {
                return Err(format!(
                    "Output specification '{s}' has no destination path. {EMPTY_DESTINATION_HINT}"
                ));
            }
            if path.contains(':') && !is_windows_absolute_path(path) {
                return Err(format!(
                    "Invalid output specification '{s}': contains multiple format separators. Expected FORMAT:PATH (e.g. json:report.json)"
                ));
            }
            let format: OutputFormat = fmt
                .parse()
                .map_err(|_| format!("Invalid format '{fmt}'. Supported: text, json, markdown"))?;
            // `FORMAT:-` writes to stdout rather than to a file named `-`.
            Ok(OutputSpec {
                format,
                path: (path != "-").then(|| PathBuf::from(path)),
                inherit_format: false,
            })
        } else if let Ok(format) = s.parse() {
            Ok(OutputSpec {
                format,
                path: None,
                inherit_format: false,
            })
        } else if s == "-" {
            // A bare `-` is stdout, in the format given by --format.
            Ok(OutputSpec {
                format: OutputFormat::Text,
                path: None,
                inherit_format: true,
            })
        } else if looks_like_output_path(s) {
            Ok(OutputSpec {
                format: OutputFormat::Text,
                path: Some(PathBuf::from(s)),
                inherit_format: true,
            })
        } else {
            Err(format!(
                "Invalid format '{s}'. Use a known format, FORMAT:PATH, or a file path"
            ))
        }
    }
}

fn output_format_for_path(path: &Path) -> Option<OutputFormat> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "json" => Some(OutputFormat::Json),
        "md" => Some(OutputFormat::Markdown),
        _ => None,
    }
}

fn resolved_output_format(
    output: &OutputSpec,
    explicit_format: Option<OutputFormat>,
) -> OutputFormat {
    if !output.inherit_format {
        return output.format;
    }
    explicit_format
        .or_else(|| output.path.as_deref().and_then(output_format_for_path))
        .unwrap_or(OutputFormat::Text)
}

/// Reject two output specifications that resolve to the same file. Both would
/// be written in turn and the last one silently replaces the earlier content,
/// so a CI job asking for a JSON and a Markdown report at one path would keep
/// only one of them. Stdout specifications are exempt: several formats can
/// legitimately share stdout.
fn validate_output_destinations(outputs: &[OutputSpec]) -> Result<()> {
    let mut seen: HashMap<Vec<String>, &Path> = HashMap::new();
    for output in outputs {
        let Some(path) = output.path.as_deref() else {
            continue;
        };
        if let Some(previous) = seen.insert(destination_key(path), path) {
            anyhow::bail!(
                "Duplicate output destination '{}' (already requested as '{}'): {}",
                path.display(),
                previous.display(),
                UNIQUE_DESTINATIONS_HINT
            );
        }
    }
    Ok(())
}

/// Comparison key for an output destination: the path's components with any
/// redundant `.` dropped, so `report.json` and `./report.json` are recognized
/// as the same file. Windows paths compare case-insensitively, matching how
/// the filesystem itself treats them.
fn destination_key(path: &Path) -> Vec<String> {
    path.components()
        .filter(|component| !matches!(component, Component::CurDir))
        .map(|component| {
            let text = component.as_os_str().to_string_lossy().into_owned();
            if cfg!(windows) {
                text.to_lowercase()
            } else {
                text
            }
        })
        .collect()
}

fn is_windows_absolute_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
}

fn looks_like_output_path(value: &str) -> bool {
    value.contains(['/', '\\']) || Path::new(value).extension().is_some()
}

/// Output format for a re-rendered report. JSON is excluded: re-rendering a
/// stored JSON document as JSON would be a no-op copy.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum RenderFormat {
    /// Colored, human-readable report (default).
    #[default]
    Text,
    /// Markdown document suitable for PR descriptions and comments.
    #[value(alias = "md")]
    Markdown,
    /// GitHub Actions workflow annotations (`::error::`, `::warning::`,
    /// `::notice::`). Reuses the same renderer as `--format github-actions`
    /// on the main comparison command.
    #[value(alias = "gha")]
    GithubActions,
    /// GitLab Code Quality report (a JSON array). See docs/gitlab-code-quality.md.
    #[value(name = "gitlab-code-quality", alias = "gitlab")]
    GitlabCodeQuality,
}

#[derive(Parser, Debug)]
#[command(
    author,
    version,
    about,
    long_about = None,
    override_usage = "soroban-upgrade-safeguard <OLD_WASM> <NEW_WASM> [OPTIONS]\n       \
                      soroban-upgrade-safeguard --contract-id <ID> --rpc-url <URL> <NEW_WASM> [OPTIONS]\n       \
                      soroban-upgrade-safeguard --manifest <MANIFEST_PATH> [OPTIONS]\n       \
                      soroban-upgrade-safeguard --old-dir <OLD_DIR> --new-dir <NEW_DIR> [OPTIONS]\n       \
                      soroban-upgrade-safeguard extract <WASM> [OPTIONS]\n       \
                      soroban-upgrade-safeguard lockfile <WASM> --output <PATH> [OPTIONS]\n       \
                      soroban-upgrade-safeguard render <REPORT_JSON> [OPTIONS]\n       \
                      soroban-upgrade-safeguard upgrade-report <REPORT_JSON> [OPTIONS]\n       \
                      soroban-upgrade-safeguard init [OPTIONS]\n       \
                      soroban-upgrade-safeguard attest <REPORT_JSON> --old-wasm <WASM> --new-wasm <WASM> --private-key <PKCS8_KEY> --key-id <IDENTITY> --output <DSSE_JSON> [OPTIONS]\n       \
                      soroban-upgrade-safeguard verify-attestation <DSSE_JSON> --trusted-key <ID=PATH> [OPTIONS]\n       \
                      soroban-upgrade-safeguard stream [OPTIONS]\n       \
                      soroban-upgrade-safeguard lint <WASM> [OPTIONS]\n       \
                      soroban-upgrade-safeguard preflight --rpc-url <URL> [OPTIONS]\n       \
                      soroban-upgrade-safeguard fuzz-minimize <INPUT> [OPTIONS]\n       \
                      soroban-upgrade-safeguard print-schema [OPTIONS]\n       \
                      soroban-upgrade-safeguard categories [OPTIONS]\n       \
                      soroban-upgrade-safeguard doctor [OPTIONS]",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true,
)]
struct Args {
    /// Subcommand, when not running a comparison
    #[command(subcommand)]
    command: Option<Command>,

    /// WASM paths: <OLD_WASM> <NEW_WASM> in local mode, or just <NEW_WASM> in RPC mode.
    /// Use - to read one WASM from stdin.
    #[arg(value_name = "WASM", num_args = 0..=2)]
    wasm_paths: Vec<PathBuf>,

    /// Output format for stdout. Omit or use --output for file output.
    #[arg(long, value_enum, ignore_case = true)]
    format: Option<OutputFormat>,

    /// Write comparison JSON on one line instead of pretty-printed JSON.
    #[arg(long)]
    compact: bool,

    /// Minimum severity of displayed text findings; counts and exit codes remain unchanged.
    #[arg(long, value_enum, default_value = "info")]
    min_severity: MinimumSeverity,

    /// Restrict the comparison to these spec areas (comma-separated:
    /// functions, types, events, environment). Defaults to all. Excluded
    /// areas produce no findings and the report states what was left out,
    /// so a green scoped run is not a full check. Applied before suppressions
    /// and --min-severity, which then act on the remaining findings only.
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        ignore_case = true,
        value_name = "AREAS"
    )]
    scope: Vec<ScopeArg>,

    /// Validate each build against a deployment target: a Soroban protocol
    /// number (e.g. 23) or a network alias (mainnet, testnet). Aliases resolve
    /// to a pinned offline snapshot recorded in the report provenance. The
    /// result is informational and does not change the verdict or exit code.
    #[arg(long, value_name = "PROTOCOL|NETWORK")]
    target: Option<String>,

    /// Check each module's WASM section layout before spec analysis: off
    /// (default), compat (fail only on structural anomalies such as
    /// out-of-order or repeated standard sections and conflicting duplicate
    /// metadata sections), or strict (fail on any anomaly, including identical
    /// duplicate custom sections). Results are reported in the analysis scope,
    /// separate from upgrade findings.
    #[arg(long, value_enum, default_value = "off")]
    canonical: CanonicalArg,

    /// Output specification(s) in FORMAT:PATH format (e.g. json:report.json),
    /// or a bare path whose format comes from --format. Can be repeated.
    #[arg(long, value_name = "FORMAT:PATH|PATH", num_args = 1)]
    output: Vec<OutputSpec>,

    /// Stellar/Soroban Contract ID to fetch from on-chain (e.g. C...)
    #[arg(long, value_name = "CONTRACT_ID", requires = "rpc_url")]
    contract_id: Option<String>,

    /// Stellar RPC URL (e.g. https://soroban-testnet.stellar.org)
    #[arg(long, value_name = "RPC_URL", requires = "contract_id")]
    rpc_url: Option<String>,

    /// RPC headers as NAME=ENV_VAR. The secret is read only from the environment.
    #[arg(long = "rpc-header", value_name = "NAME=ENV_VAR")]
    rpc_headers: Vec<String>,

    /// Accept a JSON-RPC response whose `id` is missing or does not match
    /// the request's `id`. Off by default; only use this for a provider
    /// known not to echo request IDs correctly.
    #[arg(long, requires = "rpc_url")]
    rpc_allow_id_mismatch: bool,

    /// Path to a suppression config acknowledging known, intentional breaking
    /// changes. When omitted, falls back to the SOROBAN_SAFEGUARD_CONFIG
    /// environment variable, then to `.safeguard.toml` in the current
    /// directory if present, then (with --search-parent-config) an ancestor
    /// directory; otherwise no suppressions are applied.
    #[arg(long, value_name = "CONFIG")]
    config: Option<PathBuf>,

    /// Do not load any suppression config, including SOROBAN_SAFEGUARD_CONFIG,
    /// the default .safeguard.toml, and --search-parent-config.
    #[arg(long, conflicts_with = "config")]
    no_config: bool,

    /// When no config resolved from --config, SOROBAN_SAFEGUARD_CONFIG, or
    /// the current directory, search ancestor directories for a
    /// .safeguard.toml, stopping at the workspace boundary (a directory
    /// containing .git) or the filesystem root. Off by default: without
    /// this flag, only the current directory is checked. More than one
    /// candidate along the way is a hard error — pass --config to
    /// disambiguate rather than have the tool guess.
    #[arg(long, conflicts_with = "no_config")]
    search_parent_config: bool,

    /// Validate a suppression config without analyzing WASM inputs.
    #[arg(long, value_name = "CONFIG")]
    validate_config: Option<PathBuf>,

    /// Apply a signed, centrally governed policy bundle: a local file path,
    /// or an `https://host/path#sha256=<hex>` reference (fetched and cached
    /// the same way `https://` WASM inputs are, via --remote-*). Opt-in:
    /// without this flag, nothing changes. Requires --trusted-bundle-key.
    /// Rejected entirely (before any WASM is loaded) if verification fails
    /// for any reason — wrong payload type, non-canonical payload,
    /// unsupported version, no trusted signature, or an expired bundle.
    /// See docs/policy-bundles.md. Not yet supported in batch mode.
    #[arg(long, value_name = "PATH_OR_URL")]
    policy_bundle: Option<String>,

    /// Trusted Ed25519 key for verifying a --policy-bundle, in ID=PATH
    /// form (PATH contains a raw 32-byte public key). Repeatable; a bundle
    /// verifies if any one signature matches a key given here. The same
    /// key material used for --trusted-key (report attestations) can be
    /// reused here, since both use the same Ed25519/DSSE mechanism.
    #[arg(long = "trusted-bundle-key", value_name = "ID=PATH")]
    trusted_bundle_key: Vec<String>,

    /// Print the fully resolved configuration (CLI flags, environment
    /// variables, and the suppression config file) with the origin of every
    /// value, then exit without analyzing any WASM inputs. Secrets (RPC
    /// header values) are never resolved or printed, only the name of the
    /// environment variable that supplies them. Honors --format json for
    /// machine-readable output; any other format prints a text listing.
    #[arg(long)]
    show_config: bool,

    /// Print a concise remediation explanation for each finding.
    #[arg(long)]
    explain: bool,

    /// Exit with a non-zero code if any Warnings or Critical findings are found
    #[arg(long)]
    strict: bool,

    /// Do not color output
    #[arg(long)]
    no_color: bool,

    /// Use ASCII-only markers instead of emoji ([CRITICAL], [WARN], [INFO],
    /// [PASS], [FAIL], [SUPPRESSED]) for terminals and log viewers that cannot
    /// render emoji. Applies to text and Markdown output, single and batch.
    #[arg(long)]
    ascii: bool,

    /// Fully plain output for log processors: implies --no-color and --ascii,
    /// and also strips the remaining decorative Unicode (guidance arrows,
    /// box-drawing separators) that --ascii alone leaves in place. Applies to
    /// text and Markdown output, single and batch. Report content (severity,
    /// targets, scope, remediation) is unchanged.
    #[arg(long)]
    plain: bool,

    /// Replace local filesystem paths in report provenance (currently:
    /// resolved symlink targets) with a stable, non-identifying label.
    /// Interface hashes, contract IDs, and RPC endpoints (already sanitized)
    /// are unaffected.
    #[arg(long)]
    redact_paths: bool,

    /// Word-wrap finding messages in text output to this many columns,
    /// overriding detection entirely. When omitted, width is detected only
    /// when stdout is a terminal: the COLUMNS environment variable if set
    /// and valid, else 80. Piped/redirected output is left unwrapped unless
    /// this flag is given. Never affects JSON or Markdown output, which have
    /// no line-width concept.
    #[arg(long, value_name = "COLUMNS")]
    width: Option<usize>,

    /// Suppress decorative and progress output; the report and exit code are unchanged.
    #[arg(short = 'q', long)]
    quiet: bool,

    /// Add diagnostic counts and stage timings; repeat for WASM section sizes.
    #[arg(short = 'v', long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Control when ANSI color is used (default: auto). --no-color overrides
    /// this option. Values are accepted in any case, like --format.
    #[arg(long, value_enum, ignore_case = true)]
    color: Option<ColorMode>,

    /// Allow HTTP connections for RPC when the host is a loopback address
    /// (`localhost`, `127.0.0.1`, or `::1`). Without this flag, and for
    /// any non-loopback host regardless of this flag, only HTTPS URLs
    /// are accepted. Applies to the main comparison's `--rpc-url`; the
    /// `preflight`, `extract`, `lint` and `init` subcommands take their own
    /// `--allow-http-local` for their `--rpc-url`.
    #[arg(long)]
    allow_http_local: bool,

    /// Reject a local WASM input path that is a symlink (or resolves through
    /// one) instead of following it. Off by default: a symlinked input is
    /// followed and the resolved target recorded in the report's provenance.
    /// For pipelines where an input must be a direct file.
    #[arg(long)]
    no_symlinks: bool,

    /// Expected SHA-256 hash (hex) of the on-chain WASM baseline.
    #[arg(long, value_name = "HEX_HASH")]
    expected_wasm_hash: Option<String>,

    /// Compare the candidate WASM against a committed interface lockfile.
    #[arg(long, value_name = "LOCKFILE")]
    interface_lockfile: Option<PathBuf>,

    /// Path to a manifest file (TOML or JSON) containing contract pairs to compare
    #[arg(long, value_name = "MANIFEST_PATH")]
    manifest: Option<PathBuf>,

    /// Resolve --manifest (including its `include` chain) and print how every
    /// setting was decided, then exit without comparing anything.
    #[arg(long, requires = "manifest")]
    explain_manifest: bool,

    /// Maximum number of pairs a composed manifest may contain. Rejected as a
    /// configuration error before any WASM is loaded. Not settable from
    /// within the manifest itself, so a runaway or malformed manifest cannot
    /// raise its own ceiling.
    #[arg(long, value_name = "N", default_value_t = manifest::DEFAULT_MAX_PAIRS)]
    max_pairs: usize,

    /// Directory containing the old versions of the contracts for directory comparison
    #[arg(long, value_name = "OLD_DIR", requires = "new_dir")]
    old_dir: Option<PathBuf>,

    /// Directory containing the new versions of the contracts for directory comparison
    #[arg(long, value_name = "NEW_DIR", requires = "old_dir")]
    new_dir: Option<PathBuf>,

    /// Glob pattern for `.wasm` artifacts to leave out of a directory scan
    /// (--old-dir/--new-dir), so vendored, example, or test builds sitting in
    /// the scanned tree are not compared. Matched against each artifact's path
    /// relative to the directory being scanned, where `*` stands for any run of
    /// characters, `?` for exactly one, and `**` for any run including `/`;
    /// every other character is literal. Can be repeated, and an artifact
    /// matching any one of the patterns is excluded. Exclusion applies to both
    /// scanned directories, and an excluded artifact is reported as skipped
    /// rather than silently dropped: it forms no pair, is never reported as
    /// old-only or new-only, and cannot move the verdict. Not accepted with
    /// --manifest, which already names both sides of every pair.
    #[arg(long, value_name = "GLOB", num_args = 1)]
    exclude: Vec<String>,

    /// Directory to write one report file per contract into, using the selected format
    #[arg(
        long = "per-contract-output-dir",
        alias = "report-dir",
        alias = "output-dir",
        alias = "per-contract-report-dir",
        alias = "per-contract-reports-dir",
        alias = "batch-output-dir",
        value_name = "DIR"
    )]
    per_contract_output_dir: Option<PathBuf>,

    /// Template for per-contract report filenames (e.g. "{name}_report.{ext}")
    /// Documented placeholders:
    ///   {name}  - Contract name
    ///   {id}    - Pair identity
    ///   {ext}   - Output extension for the format (e.g. "json", "md", "txt")
    #[arg(
        long = "per-contract-output-name-template",
        alias = "report-name-template",
        alias = "filename-template",
        value_name = "TEMPLATE",
        default_value = "{name}.{ext}",
        requires = "per_contract_output_dir"
    )]
    per_contract_output_name_template: String,

    /// Watch mode: re-run comparison when input files change. Works for a
    /// single pair, a `--manifest` batch, or `--old-dir`/`--new-dir` directory
    /// comparison. For batches, events are mapped to only the affected pairs
    /// while the full aggregate verdict is re-rendered.
    #[arg(long)]
    watch: bool,

    /// Debounce window, in milliseconds, for coalescing rapid filesystem
    /// events in --watch mode before re-running the comparison. Bounds:
    /// WATCH_DEBOUNCE_MIN_MS..=WATCH_DEBOUNCE_MAX_MS.
    #[arg(
        long,
        value_name = "MILLISECONDS",
        default_value_t = DEFAULT_WATCH_DEBOUNCE_MS,
        value_parser = parse_watch_debounce_ms,
        requires = "watch",
    )]
    watch_debounce_ms: u64,

    /// Path to a JSON status file that --watch mode updates atomically after
    /// every cycle transition (start, completion, error, shutdown). Contains
    /// only structured operational state (timestamps, cycle count, verdict),
    /// never findings, so external build systems or service managers can
    /// poll it cheaply to check liveness.
    #[arg(long, value_name = "PATH", requires = "watch")]
    watch_status_file: Option<PathBuf>,

    /// Suppress timestamps in report output for deterministic/snapshot testing
    #[arg(long)]
    no_timestamp: bool,

    /// Sample storage entries and perform empirical validation.
    #[arg(long)]
    empirical: bool,

    /// Path to a JSON file containing captured ledger/storage entries for offline validation.
    #[arg(long, value_name = "EMPIRICAL_FILE")]
    empirical_file: Option<PathBuf>,

    /// Export the upgrade's impact graph (functions, types, storage,
    /// events, findings, and policy decisions, with their dependency/
    /// cascade/reference edges) as part of the report. See
    /// docs/impact-graph.md. Adds `impact_graph` to `--format json`
    /// output; summarized only (node/edge counts) in text/markdown.
    #[arg(long)]
    impact_graph: bool,

    /// Maximum bytes accepted for any `https://` input download.
    #[arg(long, value_name = "BYTES", default_value_t = remote::DEFAULT_MAX_BYTES)]
    remote_max_bytes: usize,

    /// Timeout, in seconds, for any single `https://` input request.
    ///
    /// A value of 0 is a defined failure, not an unbounded wait: the
    /// deadline is computed from when the request starts, so a
    /// zero-second budget is already exhausted before the connection
    /// can complete, and every request fails immediately with a timeout
    /// error. There is no "0 means unlimited" special case.
    #[arg(long, value_name = "SECONDS", default_value_t = remote::DEFAULT_TIMEOUT_SECS)]
    remote_timeout_secs: u64,

    /// Maximum redirect hops followed when fetching an `https://` input.
    #[arg(long, value_name = "COUNT", default_value_t = remote::DEFAULT_MAX_REDIRECTS)]
    remote_max_redirects: u32,

    /// Directory used to cache verified `https://` input downloads by digest.
    /// Defaults to a directory under the OS temp dir; see
    /// `SOROBAN_SAFEGUARD_REMOTE_CACHE`.
    #[arg(long, value_name = "DIR")]
    remote_cache_dir: Option<PathBuf>,

    /// Do not read from or write to the remote-artifact cache for this run.
    #[arg(long)]
    no_remote_cache: bool,

    /// Delete every cached `https://` input artifact and exit.
    #[arg(long)]
    clear_remote_cache: bool,

    /// Maximum bytes accepted for any `oci://` manifest or layer download.
    #[arg(long, value_name = "BYTES", default_value_t = oci::DEFAULT_MAX_BYTES)]
    oci_max_bytes: usize,

    /// Timeout, in seconds, for any single `oci://` registry request.
    ///
    /// A value of 0 is a defined failure, not an unbounded wait: the
    /// deadline is computed from when the request starts, so a
    /// zero-second budget is already exhausted before the connection can
    /// complete, and every request fails immediately with a timeout
    /// error. There is no "0 means unlimited" special case.
    #[arg(long, value_name = "SECONDS", default_value_t = oci::DEFAULT_TIMEOUT_SECS)]
    oci_timeout_secs: u64,

    /// Directory used to cache verified `oci://` input layers by digest.
    /// Defaults to a directory under the OS temp dir; see
    /// `SOROBAN_SAFEGUARD_OCI_CACHE`.
    #[arg(long, value_name = "DIR")]
    oci_cache_dir: Option<PathBuf>,

    /// Do not read from or write to the OCI-artifact cache for this run.
    #[arg(long)]
    no_oci_cache: bool,

    /// Delete every cached `oci://` input artifact and exit.
    #[arg(long)]
    clear_oci_cache: bool,

    /// Allow an `oci://` input to reference a mutable tag instead of a
    /// pinned `@sha256:<hex>` digest. The resolved digest is printed so the
    /// reference can be pinned afterward. Off by default.
    #[arg(long)]
    allow_oci_tags: bool,

    /// Directory used to cache parsed WASM metadata (decoded XDR, interface
    /// hashes, normalized specs) keyed by the WASM content hash.  Shared
    /// across all input sources (local file, HTTPS, OCI, RPC).
    /// Defaults to `$TMPDIR/soroban-upgrade-safeguard/metadata-cache/` or the
    /// `SOROBAN_SAFEGUARD_METADATA_CACHE` environment variable if set.
    #[arg(long, value_name = "DIR")]
    metadata_cache_dir: Option<PathBuf>,

    /// Do not read from or write to the parsed-metadata cache for this run.
    /// The WASM is always re-decoded from scratch.
    #[arg(long)]
    no_metadata_cache: bool,

    /// Delete every entry in the parsed-metadata cache and exit.
    #[arg(long)]
    clear_metadata_cache: bool,

    /// Print hit, miss, and invalidation counts to stderr after the run.
    #[arg(long)]
    metadata_cache_stats: bool,

    /// List all entries currently in the parsed-metadata cache and exit.
    #[arg(long)]
    inspect_metadata_cache: bool,

    /// Path to a persistent lineage store (JSON/TOML) tracking historical versions.
    #[arg(long, value_name = "PATH")]
    lineage_store: Option<PathBuf>,

    /// List versions in --lineage-store and exit without analyzing WASM inputs.
    #[arg(long, requires = "lineage_store", conflicts_with_all = ["record_version", "retire_version"])]
    list_versions: bool,

    /// Record candidate build as a new version in the lineage store with this tag.
    #[arg(long, value_name = "VERSION_ID", requires = "lineage_store")]
    record_version: Option<String>,

    /// Mark an existing historical version as retired in the lineage store.
    #[arg(long, value_name = "VERSION_ID", requires = "lineage_store")]
    retire_version: Option<String>,

    /// Maximum live historical versions to validate candidate against.
    #[arg(long, value_name = "N", requires = "lineage_store", value_parser = clap::value_parser!(u32).range(1..))]
    max_live_versions: Option<u32>,

    /// Write an OpenMetrics-format metrics snapshot to this file after the
    /// run completes. The file is written atomically (rename from a temp
    /// file in the same directory). Metrics never include contract IDs,
    /// RPC URLs, file paths, or finding messages as label values.
    #[arg(long, value_name = "PATH")]
    metrics_file: Option<PathBuf>,
}

/// Build the remote-fetch policy for `https://` inputs from the top-level CLI flags.
fn remote_fetch_config(args: &Args) -> RemoteFetchConfig {
    RemoteFetchConfig {
        max_bytes: args.remote_max_bytes,
        timeout: Duration::from_secs(args.remote_timeout_secs),
        max_redirects: args.remote_max_redirects,
        cache_dir: args.remote_cache_dir.clone(),
        no_cache: args.no_remote_cache,
        https_only: true,
    }
}

/// Build the OCI-fetch policy for `oci://` inputs from the top-level CLI flags.
fn oci_fetch_config(args: &Args) -> OciFetchConfig {
    OciFetchConfig {
        max_bytes: args.oci_max_bytes,
        timeout: Duration::from_secs(args.oci_timeout_secs),
        cache_dir: args.oci_cache_dir.clone(),
        no_cache: args.no_oci_cache,
        https_only: true,
        allow_tags: args.allow_oci_tags,
    }
}

/// Build the metadata-cache configuration from the top-level CLI flags.
fn metadata_cache_config(
    args: &Args,
) -> soroban_upgrade_safeguard::metadata_cache::MetadataCacheConfig {
    soroban_upgrade_safeguard::metadata_cache::MetadataCacheConfig {
        no_cache: args.no_metadata_cache,
        cache_dir: args.metadata_cache_dir.clone(),
        print_stats: args.metadata_cache_stats,
    }
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate a shell completion script on stdout
    Completions {
        /// Shell to generate completions for
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Dump a single contract's decoded spec as JSON
    Extract(ExtractArgs),
    /// Generate or update a committed interface lockfile from one WASM build
    Lockfile(LockfileArgs),
    /// Re-render a previously saved JSON report in another format
    Render(RenderArgs),
    /// Migrate a saved JSON report to the latest schema version
    UpgradeReport(UpgradeReportArgs),
    /// Generate a suppression config from current findings
    Init(InitArgs),
    /// Create a signed DSSE in-toto attestation for a saved analysis report
    Attest(AttestArgs),
    /// Verify a safeguard DSSE attestation and all referenced artifacts offline
    VerifyAttestation(VerifyAttestationArgs),
    /// Streaming JSON Lines batch mode: one job per line on stdin, one result per line on stdout
    ///
    /// Reads one JSON job per line from stdin and writes one JSON result per line
    /// to stdout. Diagnostics go to stderr. All schema versions are `1`.
    ///
    /// # Job line (stdin)
    ///
    /// `{"schema_version":1,"id":"job-42","old":{"local":"/path/to/old.wasm"},"new":{"local":"/path/to/new.wasm"},"overrides":{"strict":true}}`
    ///
    /// Required fields: `schema_version`, `id`, `old`, `new`.
    ///
    /// Optional `overrides`: `strict`, `explain`, `ascii`, `empirical`, `suppression_config`.
    ///
    /// # Result line (stdout)
    ///
    /// `{"schema_version":1,"id":"job-42","status":"success","report":{...},"elapsed_ms":123}`
    ///
    /// `status` values: `success`, `failure`, `duplicate`, `malformed`.
    ///
    /// `report` is present on `success`; `error` is present on `failure`, `duplicate`, and `malformed`.
    ///
    /// # Input descriptors
    ///
    /// Every `old` / `new` field is a single-key object that names the source:
    ///
    /// - `local`: `{"local": "/path/to/file.wasm"}`
    ///
    /// - `rpc`: `{"rpc": {"url": "...", "contract_id": "C..."}}`
    ///
    /// - `hash`: `{"hash": {"path": "...", "sha256": "<hex>"}}`
    ///
    /// - `remote`: `{"remote": "https://example.com/file.wasm#sha256=<hex>"}`
    ///
    /// For full wire-format documentation see the module comment in `src/jsonl.rs`.
    Stream(StreamArgs),
    /// Validate one contract spec (and optional storage schema) in isolation
    Lint(LintArgs),
    /// Validate RPC connectivity and JSON-RPC protocol shape without fetching contract code
    Preflight(PreflightArgs),
    /// Minimize a failing fuzz input and promote it to a deterministic fixture
    FuzzMinimize(FuzzMinimizeArgs),
    /// Print the JSON Schema for the `--format json` report to stdout and exit
    PrintSchema(PrintSchemaArgs),
    /// List every finding category with its severity and remediation guidance
    Categories(CategoriesArgs),
    /// Report environment, version, enabled features, cache locations, and resolved configuration
    Doctor(DoctorArgs),
    /// Run a language server on stdio: diagnostics, hover and completion for
    /// safeguard configuration and batch manifest files
    Lsp,
}

/// `lint`: validate a single decoded contract spec (and optional storage
/// schema) for graph and schema integrity, independent of any comparison.
///
/// Exit codes are distinct from the comparison command's:
/// - `0`: clean, or only warning/info findings without `--strict`.
/// - `2`: at least one error-severity finding (the artifact is structurally invalid).
/// - `3`: only warning/info findings, but `--strict` was passed.
#[derive(ClapArgs, Debug)]
struct LintArgs {
    /// WASM file to decode, or `-` to read it from stdin. Omit when using
    /// --contract-id/--rpc-url.
    #[arg(value_name = "WASM")]
    wasm: Option<PathBuf>,

    /// Stellar/Soroban Contract ID to fetch from on-chain (e.g. C...)
    #[arg(long, value_name = "CONTRACT_ID", requires = "rpc_url")]
    contract_id: Option<String>,

    /// Stellar RPC URL (e.g. https://soroban-testnet.stellar.org)
    #[arg(long, value_name = "RPC_URL", requires = "contract_id")]
    rpc_url: Option<String>,

    /// RPC headers as NAME=ENV_VAR. The secret is read only from the environment.
    #[arg(long = "rpc-header", value_name = "NAME=ENV_VAR")]
    rpc_headers: Vec<String>,

    /// Allow plain HTTP for `--rpc-url` when the host is a loopback address
    /// (`localhost`, `127.0.0.1`, or `::1`). Without this flag only HTTPS URLs
    /// are accepted; a non-loopback host is rejected either way.
    #[arg(long)]
    allow_http_local: bool,

    /// Optional declared storage schema (JSON or TOML, inferred from extension).
    #[arg(long, value_name = "SCHEMA")]
    storage_schema: Option<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, ignore_case = true, default_value_t = LintOutputFormat::Text)]
    format: LintOutputFormat,

    /// Minimum severity shown in text output; summary counts stay unchanged.
    #[arg(long, value_enum, ignore_case = true, default_value_t = LintMinimumSeverity::Info)]
    min_severity: LintMinimumSeverity,

    /// Include remediation guidance for each finding.
    #[arg(long)]
    explain: bool,

    /// Exit non-zero even when only warning/info findings are present.
    #[arg(long)]
    strict: bool,

    /// Maximum recursive type-walk depth. Overrides the built-in default.
    #[arg(long, value_name = "N")]
    max_walk_depth: Option<usize>,

    /// Destination path for the lint output. Defaults to stdout.
    /// Written atomically (temp file + rename) and always overwrites an
    /// existing file at this path. The exit code is unchanged: only the
    /// destination of the rendered output changes.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Do not color output.
    #[arg(long)]
    no_color: bool,
}

/// Output format for the `lint` subcommand.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum LintOutputFormat {
    #[default]
    Text,
    Json,
    Markdown,
    GithubActions,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum LintMinimumSeverity {
    #[default]
    Info,
    Warning,
    Error,
}

impl From<LintMinimumSeverity> for lint::LintSeverity {
    fn from(value: LintMinimumSeverity) -> Self {
        match value {
            LintMinimumSeverity::Info => Self::Info,
            LintMinimumSeverity::Warning => Self::Warning,
            LintMinimumSeverity::Error => Self::Error,
        }
    }
}

#[derive(ClapArgs, Debug)]
struct AttestArgs {
    #[arg(value_name = "REPORT_JSON")]
    report: PathBuf,
    #[arg(long, value_name = "WASM")]
    old_wasm: PathBuf,
    #[arg(long, value_name = "WASM")]
    new_wasm: PathBuf,
    #[arg(long, value_name = "PKCS8_KEY")]
    private_key: PathBuf,
    #[arg(long, value_name = "IDENTITY")]
    key_id: String,
    #[arg(long, value_name = "DSSE_JSON")]
    output: PathBuf,
    /// JSON file containing the fully resolved policy/configuration.
    #[arg(long, value_name = "POLICY_JSON")]
    policy: Option<PathBuf>,
    #[arg(long, value_name = "SCHEMA", requires = "new_storage_schema")]
    old_storage_schema: Option<PathBuf>,
    #[arg(long, value_name = "SCHEMA", requires = "old_storage_schema")]
    new_storage_schema: Option<PathBuf>,
}

#[derive(ClapArgs, Debug)]
struct VerifyAttestationArgs {
    #[arg(value_name = "DSSE_JSON")]
    attestation: PathBuf,
    /// Verification output format.
    #[arg(long, value_enum, ignore_case = true, default_value_t = AttestationOutputFormat::Json)]
    format: AttestationOutputFormat,
    #[arg(long, value_name = "REPORT_JSON")]
    report: Option<PathBuf>,
    #[arg(long, value_name = "WASM")]
    old_wasm: Option<PathBuf>,
    #[arg(long, value_name = "WASM")]
    new_wasm: Option<PathBuf>,
    /// Trusted Ed25519 key in ID=PATH form. PATH contains a raw 32-byte public key.
    #[arg(long = "trusted-key", value_name = "ID=PATH", required = true)]
    trusted_keys: Vec<String>,
    #[arg(long, value_name = "SCHEMA")]
    old_storage_schema: Option<PathBuf>,
    #[arg(long, value_name = "SCHEMA")]
    new_storage_schema: Option<PathBuf>,
    /// Unix timestamp after which the verification policy is expired.
    #[arg(long, value_name = "UNIX_SECONDS")]
    policy_expires_at: Option<u64>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum AttestationOutputFormat {
    Json,
    Text,
}

/// `stream`: JSON Lines streaming batch mode.
///
/// The full wire-format documentation lives on the `stream` subcommand's
/// entry in [`Command`]; clap shows a subcommand's `about`/`long_about`
/// from the enum variant, so documenting only this struct would leave
/// `stream --help` without the job and result schemas.
#[derive(ClapArgs, Debug)]
struct StreamArgs {
    /// Maximum number of concurrent worker threads.
    #[arg(long, default_value_t = 4)]
    concurrency: usize,
    /// Preserve input order in output (slower; buffers results).
    #[arg(long)]
    input_order: bool,
    /// Treat warnings as errors globally (jobs may override).
    #[arg(long)]
    strict: bool,
    /// Do not load a suppression config automatically, including
    /// SOROBAN_SAFEGUARD_CONFIG, the default .safeguard.toml, and
    /// --search-parent-config.
    #[arg(long)]
    no_config: bool,
    /// Path to a suppression config. Falls back to SOROBAN_SAFEGUARD_CONFIG,
    /// then to `.safeguard.toml` in the current directory if present, then
    /// (with --search-parent-config) an ancestor directory.
    #[arg(long, value_name = "CONFIG")]
    config: Option<PathBuf>,
    /// Search ancestor directories for `.safeguard.toml` when nothing more
    /// specific resolved one. See the top-level flag of the same name.
    #[arg(long, conflicts_with = "no_config")]
    search_parent_config: bool,
    /// Exit non-zero if any job was unsafe, failed, a duplicate or malformed.
    /// Every result is still written first.
    #[arg(long)]
    fail_on_unsafe: bool,
}

/// `extract`: decode one build and emit its interface.
#[derive(ClapArgs, Debug)]
struct ExtractArgs {
    /// WASM file to decode. Omit when using --contract-id/--rpc-url.
    #[arg(value_name = "WASM")]
    wasm: Option<PathBuf>,

    /// Stellar/Soroban Contract ID to fetch from on-chain (e.g. C...)
    #[arg(long, value_name = "CONTRACT_ID", requires = "rpc_url")]
    contract_id: Option<String>,

    /// Stellar RPC URL (e.g. https://soroban-testnet.stellar.org)
    #[arg(long, value_name = "RPC_URL", requires = "contract_id")]
    rpc_url: Option<String>,

    /// RPC headers as NAME=ENV_VAR. The secret is read only from the environment.
    #[arg(long = "rpc-header", value_name = "NAME=ENV_VAR")]
    rpc_headers: Vec<String>,

    /// Allow plain HTTP for `--rpc-url` when the host is a loopback address
    /// (`localhost`, `127.0.0.1`, or `::1`). Without this flag only HTTPS URLs
    /// are accepted; a non-loopback host is rejected either way.
    #[arg(long)]
    allow_http_local: bool,

    /// Print only the interface hash, with no other output.
    #[arg(long, conflicts_with_all = ["compact", "no_env_meta", "no_duplicates", "no_scope"])]
    hash_only: bool,

    /// Destination path for the extracted output. Defaults to stdout; `-` also
    /// writes to stdout.
    /// Written atomically (temp file + rename) and always overwrites an
    /// existing file at this path, the same policy the comparison report's
    /// `--output` uses.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Replace a local `source` path with a stable, non-identifying label
    /// (keeping the file name and source kind). No-op for RPC/OCI/remote
    /// sources, which are identifiers rather than filesystem paths.
    #[arg(long)]
    redact_paths: bool,

    /// Omit decoded `contractenvmetav0` metadata (the `env_meta` field) from
    /// the output.
    #[arg(long)]
    no_env_meta: bool,

    /// Omit duplicate-declaration diagnostics (the `duplicates` field) from
    /// the output.
    #[arg(long)]
    no_duplicates: bool,

    /// Omit interface scope information (the `scope` field) from the output.
    #[arg(long)]
    no_scope: bool,

    /// Emit the JSON on a single line instead of pretty-printing it.
    /// Convenient for piping into other tools or archiving as a single-line
    /// entry.
    #[arg(long)]
    compact: bool,
}

/// `lockfile`: write a committed snapshot of one contract's exported interface.
#[derive(ClapArgs, Debug)]
struct LockfileArgs {
    /// WASM file whose exported interface should be recorded. Use - to read one
    /// WASM from stdin, or a digest-pinned `https://host/path#sha256=<hex>` or
    /// `oci://registry/repository@sha256:<hex>` reference.
    #[arg(value_name = "WASM")]
    wasm: PathBuf,

    /// Destination path for the interface lockfile.
    #[arg(long, value_name = "PATH", required = true)]
    output: PathBuf,

    /// Allow replacing an existing lockfile.
    #[arg(long)]
    force: bool,
}

/// `render`: turn a stored JSON report back into a human format.
#[derive(ClapArgs, Debug)]
struct RenderArgs {
    /// Path to a JSON report previously written with --format json, or `-` to
    /// read it from stdin.
    #[arg(value_name = "REPORT_JSON")]
    report: PathBuf,

    /// Output format
    #[arg(long, value_enum, ignore_case = true, default_value_t = RenderFormat::Text)]
    format: RenderFormat,

    /// Minimum severity shown in text output; counts and verdict stay unchanged.
    #[arg(long, value_enum, default_value = "info")]
    min_severity: MinimumSeverity,

    /// Write the rendered report atomically to this path instead of stdout.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Print the remediation guidance stored in the report, if it has any.
    #[arg(long)]
    explain: bool,

    /// Do not color output
    #[arg(long)]
    no_color: bool,

    /// Fully plain output for log processors: implies --no-color and strips
    /// Unicode markers and decorative separators. Report content is unchanged.
    #[arg(long)]
    plain: bool,

    /// Use ASCII-only markers instead of emoji ([CRITICAL], [WARN], [INFO],
    /// [PASS], [FAIL], [SUPPRESSED]). Applies to text and Markdown output;
    /// --plain takes precedence.
    #[arg(long)]
    ascii: bool,

    /// Redact absolute local paths in the report (symlink provenance) before
    /// rendering, so shared output does not expose usernames or workspace
    /// layout. Same behavior as --redact-paths on a live run.
    #[arg(long)]
    redact_paths: bool,

    /// Word-wrap finding messages in text output to this many columns,
    /// overriding detection entirely. When omitted, width is detected only
    /// when stdout is a terminal: the COLUMNS environment variable if set
    /// and valid, else 80. Piped/redirected output is left unwrapped unless
    /// this flag is given. Has no effect on --format markdown.
    #[arg(long, value_name = "COLUMNS")]
    width: Option<usize>,
}

/// `upgrade-report`: migrate a saved JSON report to the latest schema version.
#[derive(ClapArgs, Debug)]
struct UpgradeReportArgs {
    /// Path to a JSON report, or `-` to read it from stdin.
    #[arg(value_name = "REPORT_JSON")]
    report: PathBuf,

    /// Destination path for the upgraded report. Defaults to stdout.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

/// `init`: generate a suppression config from current findings.
#[derive(ClapArgs, Debug)]
struct InitArgs {
    /// Overwrite the selected config file if it exists
    #[arg(long)]
    force: bool,

    /// Destination path for the generated config.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_CONFIG_FILE)]
    output: PathBuf,

    /// Path to the old WASM file (or contract ID with --rpc-url). Use - to
    /// read one WASM from stdin.
    #[arg(value_name = "OLD")]
    old: Option<PathBuf>,

    /// Path to the new WASM file. Use - to read one WASM from stdin.
    #[arg(value_name = "NEW")]
    new: Option<PathBuf>,

    /// Stellar/Soroban Contract ID to fetch from on-chain (e.g. C...)
    #[arg(long, value_name = "CONTRACT_ID", requires = "rpc_url")]
    contract_id: Option<String>,

    /// Stellar RPC URL (e.g. https://soroban-testnet.stellar.org)
    #[arg(long, value_name = "RPC_URL", requires = "contract_id")]
    rpc_url: Option<String>,

    /// RPC headers as NAME=ENV_VAR. The secret is read only from the environment.
    #[arg(long = "rpc-header", value_name = "NAME=ENV_VAR")]
    rpc_headers: Vec<String>,

    /// Allow plain HTTP for `--rpc-url` when the host is a loopback address
    /// (`localhost`, `127.0.0.1`, or `::1`). Without this flag only HTTPS URLs
    /// are accepted; a non-loopback host is rejected either way.
    #[arg(long)]
    allow_http_local: bool,
}

/// `fuzz-minimize`: minimize a failing fuzz input and promote it to a fixture.
#[derive(ClapArgs, Debug)]
struct FuzzMinimizeArgs {
    /// Path to the failing input to minimize.
    #[arg(value_name = "INPUT")]
    input: PathBuf,

    /// The kind of input: parser, decoder, mapper, or report.
    #[arg(long, value_name = "KIND", default_value = "parser")]
    kind: String,

    /// Directory to write the promoted fixture into. Created if absent.
    #[arg(long, value_name = "DIR", default_value = "fuzz/fixtures")]
    output_dir: PathBuf,

    /// Maximum number of reduction iterations (default: 1 000).
    #[arg(long, value_name = "N", default_value_t = 1_000)]
    max_iterations: usize,

    /// Record every attempted reduction step in the metadata, not just
    /// accepted ones. Produces larger metadata files.
    #[arg(long)]
    verbose_history: bool,

    /// Print the minimization result as JSON instead of human-readable text.
    #[arg(long)]
    json: bool,

    /// Minimize only — do not promote to a fixture. Prints the minimized
    /// bytes to stdout (binary safe).
    #[arg(long, conflicts_with = "output_dir")]
    no_promote: bool,
}

/// Output format for the `preflight` subcommand.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum PreflightFormat {
    #[default]
    Text,
    Json,
}

/// `preflight`: validate RPC connectivity and protocol shape only.
#[derive(ClapArgs, Debug)]
struct PreflightArgs {
    /// Stellar RPC URL (e.g. https://soroban-testnet.stellar.org)
    #[arg(long, value_name = "RPC_URL", required = true)]
    rpc_url: String,

    /// RPC headers as NAME=ENV_VAR. The secret is read only from the environment.
    #[arg(long = "rpc-header", value_name = "NAME=ENV_VAR")]
    rpc_headers: Vec<String>,

    /// Allow plain HTTP for `--rpc-url` when the host is a loopback address
    /// (`localhost`, `127.0.0.1`, or `::1`), so a locally running RPC
    /// endpoint can be checked. Without this flag only HTTPS URLs are
    /// accepted; a non-loopback host is rejected either way.
    #[arg(long)]
    allow_http_local: bool,

    /// Timeout, in seconds, for the preflight request.
    #[arg(long, value_name = "SECONDS", default_value_t = preflight::DEFAULT_PREFLIGHT_TIMEOUT.as_secs(), value_parser = clap::value_parser!(u64).range(1..))]
    timeout_secs: u64,

    /// Output format
    #[arg(long, value_enum, ignore_case = true, default_value_t = PreflightFormat::Text)]
    format: PreflightFormat,

    /// Do not color output
    #[arg(long)]
    no_color: bool,

    /// Destination path for the preflight output. Defaults to stdout.
    /// Written atomically (temp file + rename) and always overwrites an
    /// existing file at this path.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

/// Output format for the `categories` listing.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum CategoriesFormat {
    /// Human-readable listing (default).
    #[default]
    Text,
    /// Machine-readable JSON array, one object per category.
    Json,
    /// Markdown table for documentation and pull requests.
    Markdown,
}

/// `categories`: list every finding category with its default severity,
/// what triggers it, and remediation guidance.
///
/// The listing is generated from [`category::FindingCategory::all()`] — the
/// exact same enum the analysis uses when classifying findings — so it can
/// never drift from the categories the tool actually emits.
#[derive(ClapArgs, Debug)]
struct CategoriesArgs {
    /// Output format.
    #[arg(long, value_enum, ignore_case = true, default_value_t = CategoriesFormat::Text)]
    format: CategoriesFormat,

    /// Look up a specific finding category by name. When given, only that
    /// category's details are printed. Exit code is non-zero if the category
    /// name is not recognized.
    #[arg(long, value_name = "NAME")]
    category: Option<String>,

    /// List only categories with this exact default severity.
    #[arg(
        long,
        value_enum,
        ignore_case = true,
        value_name = "SEVERITY",
        conflicts_with = "category"
    )]
    severity: Option<MinimumSeverity>,

    /// Do not color output.
    #[arg(long)]
    no_color: bool,

    /// Destination path for the output. Defaults to stdout.
    /// Written atomically (temp file + rename).
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

/// `doctor`: report environment, version, enabled features, cache locations,
/// and resolved configuration for diagnosing misbehaving runs and assembling
/// bug reports.
#[derive(ClapArgs, Debug)]
struct DoctorArgs {
    /// Output format for the diagnostic report.
    #[arg(long, value_enum, ignore_case = true, default_value_t = DoctorFormat::Text)]
    format: DoctorFormat,

    /// Path to a suppression config. Falls back to SOROBAN_SAFEGUARD_CONFIG,
    /// then to `.safeguard.toml` in the current directory if present, then
    /// (with --search-parent-config) an ancestor directory.
    #[arg(long, value_name = "CONFIG")]
    config: Option<PathBuf>,

    /// Do not load a suppression config automatically.
    #[arg(long, conflicts_with = "config")]
    no_config: bool,

    /// Search ancestor directories for `.safeguard.toml` when nothing more
    /// specific resolved one.
    #[arg(long, conflicts_with = "no_config")]
    search_parent_config: bool,

    /// Do not color output.
    #[arg(long)]
    no_color: bool,

    /// Destination path for the output. Defaults to stdout.
    /// Written atomically (temp file + rename).
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

/// Output format for the `doctor` subcommand.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
enum DoctorFormat {
    #[default]
    Text,
    Json,
}

/// `print-schema`: emit the JSON Schema describing the report shape the
/// running binary produces to stdout, then exit.
///
/// Target schema to print.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[value(rename_all = "kebab-case")]
enum SchemaTarget {
    #[default]
    Report,
    Config,
    Manifest,
    ImpactGraph,
}

/// Output format for schema or metadata.
#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[value(rename_all = "kebab-case")]
enum PrintSchemaFormat {
    #[default]
    JsonSchema,
    Completion,
    Markdown,
}

/// Requires no WASM inputs and no network access: the schema is generated
/// from the canonical schemas, so the document a consumer fetches with this command
/// is identical to what the same build would validate against.
///
/// Exit code is `0` on success.
#[derive(ClapArgs, Debug)]
struct PrintSchemaArgs {
    /// Pretty-print the schema with two-space indentation (default). Use
    /// `--compact` for single-line output suitable for piping into a
    /// one-line tool.
    #[arg(long)]
    compact: bool,

    /// Target schema to print: report (default), config, manifest, or impact-graph.
    #[arg(long, value_enum, default_value_t = SchemaTarget::Report)]
    target: SchemaTarget,

    /// Shorthand to print the safeguard configuration schema (`--target config`).
    #[arg(long, conflicts_with = "manifest")]
    config: bool,

    /// Shorthand to print the batch manifest schema (`--target manifest`).
    #[arg(long)]
    manifest: bool,

    /// Output format: json-schema (default), completion, or markdown.
    #[arg(long, value_enum, default_value_t = PrintSchemaFormat::JsonSchema)]
    format: PrintSchemaFormat,

    /// Shorthand to output editor completion and hover catalog (`--format completion`).
    #[arg(long, conflicts_with = "markdown")]
    completion: bool,

    /// Shorthand to output Markdown documentation (`--format markdown`).
    #[arg(long)]
    markdown: bool,

    /// Destination path for the schema output. Defaults to stdout.
    /// Written atomically (temp file + rename) and always overwrites an
    /// existing file at this path.
    #[arg(long, value_name = "PATH")]
    output: Option<PathBuf>,
}

/// `allow_http_local` is `true` only at call sites that expose
/// `--allow-http-local` as a flag: the top-level `Args` (the main
/// comparison flow) and the `preflight` subcommand. `extract`, `lint`,
/// and `init` each have their own `Args`-like struct without it, so they
/// pass `false` and always require HTTPS.
fn rpc_config(url: &str, headers: &[String], allow_http_local: bool) -> Result<RpcClientConfig> {
    soroban_upgrade_safeguard::rpc::enforce_rpc_url_scheme_policy(url, allow_http_local)
        .map_err(|e| anyhow::anyhow!(e))?;
    let mut config = RpcClientConfig::new(url.to_string()).map_err(|e| anyhow::anyhow!(e))?;
    for spec in headers {
        let (name, env_var) = spec.split_once('=').ok_or_else(|| {
            anyhow::anyhow!("Invalid --rpc-header '{}'; expected NAME=ENV_VAR", spec)
        })?;
        config = config
            .with_env_header(name.to_string(), env_var.to_string())
            .map_err(|e| anyhow::anyhow!(e))?;
    }
    Ok(config)
}

/// Decode one build and emit its interface as JSON, or just its hash.
fn run_extract(args: &ExtractArgs) -> Result<()> {
    if let (Some(input), Some(output)) = (&args.wasm, &args.output) {
        ensure_output_is_not_input(output, input)?;
    }
    let build = match (&args.wasm, &args.contract_id) {
        (Some(path), None) => load_wasm_input(
            path,
            &RemoteFetchConfig::default(),
            &OciFetchConfig::default(),
            false,
            &|line| {
                eprintln!("{line}");
            },
        )?,
        (None, Some(contract_id)) => {
            let rpc_url = args
                .rpc_url
                .as_ref()
                .expect("clap requires --rpc-url alongside --contract-id");
            loader::fetch_wasm_from_rpc_with_config(
                contract_id,
                &rpc_config(rpc_url, &args.rpc_headers, args.allow_http_local)?,
            )?
        }
        (Some(_), Some(_)) => anyhow::bail!(
            "Provide either a WASM path or --contract-id, not both.\n\n\
             Usage: soroban-upgrade-safeguard extract <WASM>\n       \
             soroban-upgrade-safeguard extract --contract-id <ID> --rpc-url <URL>"
        ),
        (None, None) => anyhow::bail!(
            "Missing WASM path.\n\n\
             Usage: soroban-upgrade-safeguard extract <WASM>\n       \
             soroban-upgrade-safeguard extract --contract-id <ID> --rpc-url <URL>"
        ),
    };

    let metadata = parser::extract_metadata(&build.bytes)?;
    let contract_spec = spec::ContractSpec::from_entries(&metadata.spec);

    if args.hash_only {
        return write_extract_output(
            args.output.as_deref(),
            &contract_spec.interface_hash().to_string(),
        );
    }

    let mut extracted = ExtractedSpec::new(&build.path, &metadata, &contract_spec);
    if args.redact_paths {
        extracted.redact_source();
    }

    let mut value = serde_json::to_value(&extracted)?;
    if let Some(object) = value.as_object_mut() {
        if args.no_env_meta {
            object.remove("env_meta");
        }
        if args.no_duplicates {
            object.remove("duplicates");
        }
        if args.no_scope {
            object.remove("scope");
        }
    }
    let json = if args.compact {
        serde_json::to_string(&value)?
    } else {
        serde_json::to_string_pretty(&value)?
    };
    write_extract_output(args.output.as_deref(), &json)
}

/// Print `content` to stdout, or write it atomically to `path` when given —
/// the same atomic-write (temp file + rename) and unconditional-overwrite
/// policy the comparison report's `--output` uses. `content` gets exactly
/// one trailing newline either way.
fn write_extract_output(path: Option<&Path>, content: &str) -> Result<()> {
    // `--output -` means stdout, as `-` does for inputs.
    let path = path.filter(|path| *path != Path::new("-"));
    match path {
        Some(path) => {
            let mut formatted = content.trim_end_matches('\n').to_string();
            formatted.push('\n');
            write_atomically(path, formatted.as_bytes())
                .with_context(|| format!("Failed to write output file '{}'.", path.display()))
        }
        None => {
            println!("{content}");
            Ok(())
        }
    }
}

/// Print `content` to stdout, or write it atomically to `path` when given.
/// Uses the same atomic-write (temp file + rename) pattern as extract and
/// comparison report output. `content` gets exactly one trailing newline.
fn write_categories_output(path: Option<&Path>, content: &str) -> Result<()> {
    match path {
        Some(path) => {
            let mut formatted = content.trim_end_matches('\n').to_string();
            formatted.push('\n');
            write_atomically(path, formatted.as_bytes())
                .with_context(|| format!("Failed to write output file '{}'.", path.display()))
        }
        None => {
            println!("{}", content.trim_end_matches('\n'));
            Ok(())
        }
    }
}

/// Validate RPC connectivity and JSON-RPC protocol shape without fetching
/// any contract code. See [`preflight::run_preflight_with_timeout`] for the
/// exact checks performed.
fn run_preflight(args: &PreflightArgs) -> Result<()> {
    if should_disable_color(
        args.no_color,
        ColorMode::Auto,
        std::env::var_os("NO_COLOR").is_some(),
        std::io::stdout().is_terminal(),
    ) {
        colored::control::set_override(false);
    }

    let config = rpc_config(&args.rpc_url, &args.rpc_headers, args.allow_http_local)?;
    let report =
        preflight::run_preflight_with_timeout(&config, Duration::from_secs(args.timeout_secs));

    let content = if args.format == PreflightFormat::Json {
        serde_json::to_string_pretty(&report)?
    } else {
        render_preflight_text(&report)
    };

    write_preflight_output(args.output.as_deref(), &content)?;

    if !report.all_passed() {
        std::process::exit(1);
    }
    Ok(())
}

fn severity_colored(severity: diff::Severity) -> colored::ColoredString {
    let plain = match severity {
        diff::Severity::Critical => "Critical",
        diff::Severity::Warning => "Warning",
        diff::Severity::Info => "Info",
    };
    let line = format!("  Severity:   {plain:>9}");
    match severity {
        diff::Severity::Critical => line.red(),
        diff::Severity::Warning => line.yellow(),
        diff::Severity::Info => line.blue(),
    }
}

/// Wrap `text` so the first line starts with `prefix` and every continuation
/// line is indented to align under it, never exceeding `width` columns.
fn wrap_with_prefix(prefix: &str, text: &str, width: usize) -> String {
    let indent_width = prefix.chars().count();
    let indent = " ".repeat(indent_width);
    let available = width.saturating_sub(indent_width);

    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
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

    let mut out = String::with_capacity(prefix.len() + text.len());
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

/// The recognized category closest to `input`, ignoring case, spaces and
/// punctuation, or `None` when nothing is near enough to suggest.
fn closest_category_name(input: &str) -> Option<String> {
    fn normalize(s: &str) -> Vec<char> {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect()
    }
    fn distance(a: &[char], b: &[char]) -> usize {
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        for (i, ca) in a.iter().enumerate() {
            let mut cur = vec![i + 1];
            for (j, cb) in b.iter().enumerate() {
                let cost = usize::from(ca != cb);
                cur.push((prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1));
            }
            prev = cur;
        }
        prev[b.len()]
    }
    let wanted = normalize(input);
    category::FindingCategory::all()
        .iter()
        .map(|cat| (distance(&wanted, &normalize(cat.as_str())), cat.as_str()))
        .min_by_key(|&(d, _)| d)
        .filter(|&(d, _)| d <= (wanted.len() / 3).max(1))
        .map(|(_, name)| name.to_string())
}

/// `categories`: list every finding category with its default severity and
/// remediation guidance, in `--format` `text`, `json`, or `markdown`. All formats are
/// generated from [`category::FindingCategory::all()`] — the single source of
/// truth the analysis uses to classify findings — so the listing cannot drift
/// from the categories the tool actually emits.
fn run_categories(args: &CategoriesArgs) -> Result<()> {
    if should_disable_color(
        args.no_color,
        ColorMode::Auto,
        std::env::var_os("NO_COLOR").is_some(),
        std::io::stdout().is_terminal(),
    ) {
        colored::control::set_override(false);
    }

    // If --category is specified, look up that specific category
    if let Some(ref category_name) = args.category {
        let all_categories = category::FindingCategory::all();
        let found = all_categories
            .iter()
            .find(|cat| cat.as_str().eq_ignore_ascii_case(category_name));

        match found {
            Some(cat) => {
                let content = match args.format {
                    CategoriesFormat::Json => {
                        let entry = serde_json::json!({
                            "category": cat.as_str(),
                            "severity": cat.severity(),
                            "trigger_description": cat.trigger_description(),
                            "remediation": cat.remediation(),
                        });
                        serde_json::to_string_pretty(&entry)?
                    }
                    CategoriesFormat::Text => render_categories_text(&[*cat]),
                    CategoriesFormat::Markdown => render_categories_markdown(&[*cat]),
                };
                return write_categories_output(args.output.as_deref(), &content);
            }
            None => {
                let hint = match closest_category_name(category_name) {
                    Some(name) => format!("Did you mean '{name}'?\n"),
                    None => String::new(),
                };
                anyhow::bail!(
                    "Unknown category: '{}'\n{}\
                     Run `categories` without --category to see the full list of recognized categories.",
                    category_name,
                    hint
                );
            }
        }
    }

    let categories: Vec<_> = category::FindingCategory::all()
        .iter()
        .copied()
        .filter(|cat| {
            args.severity
                .as_ref()
                .is_none_or(|severity| &cat.severity() == severity.as_severity())
        })
        .collect();

    let content = match args.format {
        CategoriesFormat::Json => {
            let entries: Vec<serde_json::Value> = categories
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "category": c.as_str(),
                        "severity": c.severity(),
                        "trigger_description": c.trigger_description(),
                        "remediation": c.remediation(),
                    })
                })
                .collect();
            serde_json::to_string_pretty(&entries)?
        }
        CategoriesFormat::Text => render_categories_text(&categories),
        CategoriesFormat::Markdown => render_categories_markdown(&categories),
    };

    write_categories_output(args.output.as_deref(), &content)
}

/// `doctor`: report environment, version, enabled features, cache locations,
/// and resolved configuration for debugging and assembling bug reports.
fn run_doctor(args: &DoctorArgs) -> Result<()> {
    if should_disable_color(
        args.no_color,
        ColorMode::Auto,
        std::env::var_os("NO_COLOR").is_some(),
        std::io::stdout().is_terminal(),
    ) {
        colored::control::set_override(false);
    }

    // doctor exists to diagnose a broken setup, so a config that fails to load
    // is reported in the output instead of aborting the command.
    let (suppressions, config_source, config_error) = match load_suppressions(
        args.no_config,
        args.config.as_deref(),
        args.search_parent_config,
    ) {
        Ok((suppressions, source)) => (suppressions, source, None),
        Err(err) => {
            let source = if let Some(path) = args.config.as_deref() {
                Some((path.to_path_buf(), ConfigSource::Cli))
            } else if let Some(env_path) = std::env::var_os(CONFIG_PATH_ENV_VAR) {
                Some((PathBuf::from(env_path), ConfigSource::Env))
            } else if Path::new(DEFAULT_CONFIG_FILE).exists() {
                Some((
                    PathBuf::from(DEFAULT_CONFIG_FILE),
                    ConfigSource::AutoDiscovered,
                ))
            } else {
                resolve_ancestor_config(args.search_parent_config)
                    .ok()
                    .flatten()
                    .map(|path| (path, ConfigSource::AncestorSearch))
            };
            (
                SuppressionConfig::default(),
                source,
                Some(format!("{err:#}")),
            )
        }
    };

    let version = env!("CARGO_PKG_VERSION");

    let enabled_features = {
        let mut features = Vec::new();
        if cfg!(feature = "unstable") {
            features.push("unstable");
        }
        if cfg!(feature = "watch") {
            features.push("watch");
        }
        features
    };

    let remote_cache_dir = remote::default_cache_dir();
    let oci_cache_dir = oci::default_cache_dir();
    let metadata_cache_dir = soroban_upgrade_safeguard::metadata_cache::default_cache_dir();

    let content = match args.format {
        DoctorFormat::Json => {
            let mut root = serde_json::Map::new();

            root.insert("version".to_string(), serde_json::json!(version));
            root.insert(
                "enabled_features".to_string(),
                serde_json::json!(enabled_features),
            );

            let mut cache = serde_json::Map::new();
            cache.insert(
                "remote_cache_dir".to_string(),
                serde_json::json!(remote_cache_dir.display().to_string()),
            );
            cache.insert(
                "oci_cache_dir".to_string(),
                serde_json::json!(oci_cache_dir.display().to_string()),
            );
            cache.insert(
                "metadata_cache_dir".to_string(),
                serde_json::json!(metadata_cache_dir.display().to_string()),
            );
            root.insert("cache".to_string(), serde_json::Value::Object(cache));

            let mut config = serde_json::Map::new();
            config.insert(
                "config_file".to_string(),
                match &config_source {
                    Some((path, source)) => {
                        serde_json::json!({
                            "path": path.display().to_string(),
                            "source": source.to_string()
                        })
                    }
                    None => serde_json::json!({
                        "path": null,
                        "source": "default (none found)"
                    }),
                },
            );
            config.insert("load_error".to_string(), serde_json::json!(config_error));
            config.insert(
                "suppression_count".to_string(),
                serde_json::json!(suppressions.rules().len()),
            );
            root.insert(
                "configuration".to_string(),
                serde_json::Value::Object(config),
            );

            let mut environment = serde_json::Map::new();
            for name in [
                CONFIG_PATH_ENV_VAR,
                remote::CACHE_DIR_ENV_VAR,
                oci::CACHE_DIR_ENV_VAR,
                soroban_upgrade_safeguard::metadata_cache::CACHE_DIR_ENV_VAR,
                "NO_COLOR",
            ] {
                if let Some(val) = std::env::var_os(name) {
                    environment.insert(
                        name.to_string(),
                        serde_json::json!(val.to_string_lossy().to_string()),
                    );
                }
            }
            root.insert(
                "environment".to_string(),
                serde_json::Value::Object(environment),
            );

            serde_json::to_string_pretty(&root)?
        }
        DoctorFormat::Text => render_doctor_text(
            version,
            &enabled_features,
            &remote_cache_dir,
            &oci_cache_dir,
            &metadata_cache_dir,
            &config_source,
            config_error.as_deref(),
            &suppressions,
        ),
    };

    write_doctor_output(args.output.as_deref(), &content)
}

/// Render the doctor diagnostic report as human-readable text.
fn render_doctor_text(
    version: &str,
    enabled_features: &[&str],
    remote_cache_dir: &Path,
    oci_cache_dir: &Path,
    metadata_cache_dir: &Path,
    config_source: &Option<(PathBuf, ConfigSource)>,
    config_error: Option<&str>,
    suppressions: &SuppressionConfig,
) -> String {
    let mut out = String::new();

    out.push_str(&format!(
        "{}\n",
        "Soroban Upgrade Safeguard - Environment Report".bold()
    ));
    out.push('\n');

    out.push_str(&format!("{}\n", "Version:".bold()));
    out.push_str(&format!("  {}\n", version));
    out.push('\n');

    out.push_str(&format!("{}\n", "Enabled Features:".bold()));
    if enabled_features.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for feature in enabled_features {
            out.push_str(&format!("  {}\n", feature));
        }
    }
    out.push('\n');

    out.push_str(&format!("{}\n", "Cache Directories:".bold()));
    out.push_str(&format!(
        "  Remote (https://): {}\n",
        remote_cache_dir.display()
    ));
    out.push_str(&format!(
        "  OCI (oci://):      {}\n",
        oci_cache_dir.display()
    ));
    out.push_str(&format!(
        "  Metadata:          {}\n",
        metadata_cache_dir.display()
    ));
    out.push('\n');

    out.push_str(&format!("{}\n", "Configuration:".bold()));
    match config_source {
        Some((path, source)) => {
            out.push_str(&format!("  Config file: {}\n", path.display()));
            out.push_str(&format!("  Source:      {}\n", source));
        }
        None => {
            out.push_str("  Config file: (none found)\n");
            out.push_str("  Source:      default\n");
        }
    }
    if let Some(error) = config_error {
        out.push_str(&format!("  Load error:  {}\n", error));
    }
    out.push_str(&format!(
        "  Suppressions loaded: {}\n",
        suppressions.rules().len()
    ));
    out.push('\n');

    out.push_str(&format!("{}\n", "Environment:".bold()));
    if let Some(val) = std::env::var_os(CONFIG_PATH_ENV_VAR) {
        out.push_str(&format!(
            "  {}={}\n",
            CONFIG_PATH_ENV_VAR,
            val.to_string_lossy()
        ));
    } else {
        out.push_str(&format!("  {} (not set)\n", CONFIG_PATH_ENV_VAR));
    }
    if let Some(val) = std::env::var_os(remote::CACHE_DIR_ENV_VAR) {
        out.push_str(&format!(
            "  {}={}\n",
            remote::CACHE_DIR_ENV_VAR,
            val.to_string_lossy()
        ));
    }
    if let Some(val) = std::env::var_os(oci::CACHE_DIR_ENV_VAR) {
        out.push_str(&format!(
            "  {}={}\n",
            oci::CACHE_DIR_ENV_VAR,
            val.to_string_lossy()
        ));
    }
    if let Some(val) =
        std::env::var_os(soroban_upgrade_safeguard::metadata_cache::CACHE_DIR_ENV_VAR)
    {
        out.push_str(&format!(
            "  {}={}\n",
            soroban_upgrade_safeguard::metadata_cache::CACHE_DIR_ENV_VAR,
            val.to_string_lossy()
        ));
    }
    if let Some(val) = std::env::var_os("NO_COLOR") {
        out.push_str(&format!("  NO_COLOR={}\n", val.to_string_lossy()));
    }

    out
}

/// Print `content` to stdout, or write it atomically to `path` when given.
/// Uses the same atomic-write (temp file + rename) pattern as extract,
/// categories, and preflight output. `content` gets exactly one trailing newline.
fn write_doctor_output(path: Option<&Path>, content: &str) -> Result<()> {
    match path {
        Some(path) => {
            let mut formatted = content.trim_end_matches('\n').to_string();
            formatted.push('\n');
            write_atomically(path, formatted.as_bytes())
                .with_context(|| format!("Failed to write output file '{}'.", path.display()))
        }
        None => {
            print!("{content}");
            Ok(())
        }
    }
}

fn markdown_table_cell(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "&#92;")
        .replace('`', "&#96;")
        .replace('|', "&#124;")
        .replace('\r', "")
        .replace('\n', "<br>")
}

fn render_categories_markdown(categories: &[category::FindingCategory]) -> String {
    let mut out = String::from(
        "| Category | Severity | Trigger | Remediation |\n\
         | --- | --- | --- | --- |\n",
    );
    for cat in categories {
        out.push_str(&format!(
            "| {} | {:?} | {} | {} |\n",
            markdown_table_cell(cat.as_str()),
            cat.severity(),
            markdown_table_cell(cat.trigger_description()),
            markdown_table_cell(cat.remediation()),
        ));
    }
    out
}

fn render_categories_text(categories: &[category::FindingCategory]) -> String {
    const WIDTH: usize = 80;
    let mut out = String::new();
    out.push_str("Finding categories, with their default severity, what triggers them, and\n");
    out.push_str("remediation guidance. See docs/finding-categories.md for the full reference.\n");

    let mut first = true;
    for cat in categories {
        if !first {
            out.push('\n');
        }
        first = false;
        out.push_str(&format!(
            "{}\n{}\n{}\n{}\n",
            cat.as_str(),
            severity_colored(cat.severity()),
            wrap_with_prefix("  Trigger:    ", cat.trigger_description(), WIDTH),
            wrap_with_prefix("  Remediation: ", cat.remediation(), WIDTH),
        ));
    }

    out.push('\n');
    out.push_str(
        "Note: the `Environment` category may be promoted to `Warning` at runtime when the\n",
    );
    out.push_str("protocol version changes; `Info` is its default severity.\n");
    out
}

/// Render the preflight report as human-readable text.
fn render_preflight_text(report: &preflight::PreflightReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Preflight check: {}\n", report.rpc_endpoint));
    out.push('\n');

    let transport_detail = if report.transport.success {
        Some(format!(
            "HTTP {}",
            report.transport.status_code.unwrap_or_default()
        ))
    } else {
        report.transport.error.clone()
    };
    append_preflight_line(
        &mut out,
        "Transport",
        report.transport.success,
        transport_detail,
    );

    let protocol_detail = if report.protocol.success {
        Some(format!(
            "jsonrpc {}, id matches",
            report.protocol.jsonrpc_version.as_deref().unwrap_or("?")
        ))
    } else {
        report.protocol.error.clone()
    };
    append_preflight_line(
        &mut out,
        "Protocol",
        report.protocol.success,
        protocol_detail,
    );

    let capability_detail = if report.capability.success {
        Some(match report.capability.latest_ledger {
            Some(seq) => format!(
                "{} succeeded (latestLedger {seq})",
                report.capability.method
            ),
            None => format!("{} succeeded", report.capability.method),
        })
    } else {
        report.capability.error.clone()
    };
    append_preflight_line(
        &mut out,
        "Capability",
        report.capability.success,
        capability_detail,
    );

    out.push('\n');
    out.push_str(&format!(
        "Overall: {}\n",
        if report.all_passed() {
            "PASS".green().bold()
        } else {
            "FAIL".red().bold()
        }
    ));
    out.push('\n');
    out.push_str(
        "Note: a passing preflight check confirms endpoint connectivity only. \
         It does not verify that any specific contract or network is compatible.\n",
    );
    out
}

/// Append a preflight check line to a string buffer.
fn append_preflight_line(out: &mut String, label: &str, success: bool, detail: Option<String>) {
    let status = if success {
        "PASS".green()
    } else {
        "FAIL".red()
    };
    match detail {
        Some(detail) => out.push_str(&format!("{label:<12}{status}  {detail}\n")),
        None => out.push_str(&format!("{label:<12}{status}\n")),
    }
}

/// Print `content` to stdout, or write it atomically to `path` when given.
/// Uses the same atomic-write (temp file + rename) pattern as extract and
/// categories output. `content` gets exactly one trailing newline.
fn write_preflight_output(path: Option<&Path>, content: &str) -> Result<()> {
    match path {
        Some(path) => {
            let mut formatted = content.trim_end_matches('\n').to_string();
            formatted.push('\n');
            write_atomically(path, formatted.as_bytes())
                .with_context(|| format!("Failed to write output file '{}'.", path.display()))
        }
        None => {
            print!("{content}");
            std::io::stdout().flush().ok();
            Ok(())
        }
    }
}

/// Print the JSON Schema describing the JSON-report document the running
/// binary produces. Pure function over the in-process `RenderableReport`
/// type, so the output is exactly the schema this build validates
/// against — a tool that wants to validate a report it just produced can
/// fetch the schema from the same binary that produced it.
fn run_print_schema(args: &PrintSchemaArgs) -> Result<()> {
    let target = if args.config {
        SchemaTarget::Config
    } else if args.manifest {
        SchemaTarget::Manifest
    } else {
        args.target
    };

    let format = if args.completion {
        PrintSchemaFormat::Completion
    } else if args.markdown {
        PrintSchemaFormat::Markdown
    } else {
        args.format
    };

    if format == PrintSchemaFormat::Completion
        && matches!(target, SchemaTarget::Report | SchemaTarget::ImpactGraph)
    {
        anyhow::bail!(
            "--completion is only available with --config or --manifest; the report and impact-graph targets have no completion catalog."
        );
    }

    let content = match (target, format) {
        (SchemaTarget::Report, PrintSchemaFormat::Markdown) => {
            "# Report JSON Schema\n\nRun `print-schema` without flags to print the Draft-07 JSON Schema.\n".to_string()
        }
        (SchemaTarget::Report, _) => {
            let value = report_schema::report_schema_value();
            if args.compact {
                serde_json::to_string(&value).context("serializing report schema to JSON")?
            } else {
                serde_json::to_string_pretty(&value)
                    .context("serializing report schema to JSON")?
            }
        }
        (SchemaTarget::Config, PrintSchemaFormat::JsonSchema) => {
            let schema = soroban_upgrade_safeguard::config_schema::config_schema();
            if args.compact {
                serde_json::to_string(&schema).context("serializing config schema to JSON")?
            } else {
                serde_json::to_string_pretty(&schema)
                    .context("serializing config schema to JSON")?
            }
        }
        (SchemaTarget::Config, PrintSchemaFormat::Completion) => {
            let catalog = soroban_upgrade_safeguard::config_schema::generate_config_completion();
            if args.compact {
                serde_json::to_string(&catalog)
                    .context("serializing config completion to JSON")?
            } else {
                serde_json::to_string_pretty(&catalog)
                    .context("serializing config completion to JSON")?
            }
        }
        (SchemaTarget::Config, PrintSchemaFormat::Markdown) => {
            soroban_upgrade_safeguard::config_schema::generate_config_markdown()
        }
        (SchemaTarget::Manifest, PrintSchemaFormat::JsonSchema) => {
            let schema = soroban_upgrade_safeguard::config_schema::manifest_schema();
            if args.compact {
                serde_json::to_string(&schema).context("serializing manifest schema to JSON")?
            } else {
                serde_json::to_string_pretty(&schema)
                    .context("serializing manifest schema to JSON")?
            }
        }
        (SchemaTarget::Manifest, PrintSchemaFormat::Completion) => {
            let catalog = soroban_upgrade_safeguard::config_schema::generate_manifest_completion();
            if args.compact {
                serde_json::to_string(&catalog)
                    .context("serializing manifest completion to JSON")?
            } else {
                serde_json::to_string_pretty(&catalog)
                    .context("serializing manifest completion to JSON")?
            }
        }
        (SchemaTarget::Manifest, PrintSchemaFormat::Markdown) => {
            soroban_upgrade_safeguard::config_schema::generate_manifest_markdown()
        }
        (SchemaTarget::ImpactGraph, PrintSchemaFormat::Markdown) => {
            "# Impact Graph JSON Schema\n\nRun `print-schema --target impact-graph` without `--markdown` to print the Draft-07 JSON Schema. See docs/impact-graph.md for the node/edge kind reference.\n".to_string()
        }
        (SchemaTarget::ImpactGraph, _) => {
            let value = report_schema::impact_graph_schema_value();
            if args.compact {
                serde_json::to_string(&value)
                    .context("serializing impact graph schema to JSON")?
            } else {
                serde_json::to_string_pretty(&value)
                    .context("serializing impact graph schema to JSON")?
            }
        }
    };

    write_print_schema_output(args.output.as_deref(), &content)
}

/// Write print-schema output to stdout or to a file atomically.
fn write_print_schema_output(path: Option<&Path>, content: &str) -> Result<()> {
    match path {
        Some(path) => {
            let mut formatted = content.trim_end_matches('\n').to_string();
            formatted.push('\n');
            write_atomically(path, formatted.as_bytes())
                .with_context(|| format!("Failed to write output file '{}'.", path.display()))
        }
        None => {
            print!("{content}");
            if !content.ends_with('\n') {
                println!();
            }
            Ok(())
        }
    }
}

/// Extract one build and write its exported interface as a lockfile.
fn run_lockfile(args: &LockfileArgs) -> Result<()> {
    // Never replace the input build, even with --force.
    ensure_output_is_not_input(&args.output, &args.wasm)?;

    // Check if the output path is a directory first, regardless of --force.
    if args.output.is_dir() {
        anyhow::bail!(
            "Output path '{}' is a directory. Provide a file path instead, for example '{}'.",
            args.output.display(),
            args.output.join("interface.lock.json").display()
        );
    }

    if args.output.exists() && !args.force {
        anyhow::bail!(
            "{} already exists. Use --force to update it.",
            args.output.display()
        );
    }

    let build = load_wasm_input(
        &args.wasm,
        &RemoteFetchConfig::default(),
        &OciFetchConfig::default(),
        false,
        &|line| {
            eprintln!("{line}");
        },
    )
    .map_err(|error| anyhow::anyhow!("Failed to load '{}': {error}", args.wasm.display()))?;
    let metadata = parser::extract_metadata(&build.bytes)
        .context("Failed to extract metadata from the lockfile source WASM")?;
    let contract_spec = spec::ContractSpec::from_entries(&metadata.spec);
    let extracted = ExtractedSpec::new(&build.path, &metadata, &contract_spec);
    let lockfile = InterfaceLockfile::from_extracted(&extracted);
    let mut contents = serde_json::to_vec_pretty(&lockfile)?;
    contents.push(b'\n');

    if let Some(parent) = args
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "Failed to create lockfile directory '{}'.",
                parent.display()
            )
        })?;
    }
    let existed = args.output.exists();
    write_atomically(&args.output, &contents)
        .with_context(|| format!("Failed to write lockfile '{}'.", args.output.display()))?;
    println!(
        "{} {} ({})",
        if existed { "Updated" } else { "Generated" },
        args.output.display(),
        contract_spec.interface_hash()
    );
    Ok(())
}

/// Reads bytes for an artifact reference that may be a local path, an
/// `https://…#sha256=<hex>` remote reference, or an
/// `oci://registry/repository@sha256:<hex>` reference (used for
/// storage-schema references in `attest`/`verify-attestation`).
fn read_artifact_bytes(path: &Path) -> Result<Vec<u8>> {
    if let Some(remote) =
        RemoteRef::parse(&path.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))?
    {
        let artifact = remote::fetch_verified(&remote, &RemoteFetchConfig::default())?;
        eprintln!(
            "🌐 Remote input: {} (sha256:{}, cache {}{})",
            artifact.final_url,
            artifact.sha256,
            artifact.cache_status,
            artifact
                .media_type
                .as_deref()
                .map(|m| format!(", {m}"))
                .unwrap_or_default()
        );
        Ok(artifact.bytes)
    } else if let Some(reference) =
        OciReference::parse(&path.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))?
    {
        let artifact = oci::resolve_oci_artifact(
            &reference,
            OciArtifactKind::ExtractedSpec,
            &OciFetchConfig::default(),
        )?;
        print_oci_provenance(&artifact);
        Ok(artifact.bytes)
    } else {
        std::fs::read(path)
            .with_context(|| format!("Failed to read artifact '{}'.", path.display()))
    }
}

/// Prints a provenance line for a resolved OCI artifact naming exactly which
/// registry, repository, manifest, and layer were analyzed.
fn print_oci_provenance(artifact: &oci::OciArtifact) {
    eprintln!(
        "📦 OCI input: {}/{}@{} (manifest {}{}, cache {}, {})",
        artifact.registry,
        artifact.repository,
        artifact.layer_digest,
        artifact.manifest_digest,
        artifact
            .resolved_tag
            .as_deref()
            .map(|t| format!(", resolved from tag '{t}'"))
            .unwrap_or_default(),
        artifact.cache_status,
        artifact.media_type
    );
}

/// Exit code when the lint run found at least one error-severity finding.
const LINT_EXIT_ERROR: i32 = 2;
/// Exit code when only warning/info findings were found but `--strict` was passed.
const LINT_EXIT_STRICT_WARNINGS: i32 = 3;

/// Validate one decoded contract spec (and optional storage schema) in isolation.
fn run_lsp() -> Result<()> {
    let stdin = std::io::stdin();
    let code = soroban_upgrade_safeguard::lsp::serve(stdin.lock(), std::io::stdout().lock())?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

fn run_lint(args: &LintArgs) -> Result<()> {
    if args.no_color || std::env::var_os("NO_COLOR").is_some() {
        colored::control::set_override(false);
    }

    if let (Some(input), Some(output)) = (&args.wasm, &args.output) {
        ensure_output_is_not_input(output, input)?;
    }

    let build = match (&args.wasm, &args.contract_id) {
        (Some(path), None) => load_wasm_input(
            path,
            &RemoteFetchConfig::default(),
            &OciFetchConfig::default(),
            false,
            &|line| {
                eprintln!("{line}");
            },
        )?,
        (None, Some(contract_id)) => {
            let rpc_url = args
                .rpc_url
                .as_ref()
                .expect("clap requires --rpc-url alongside --contract-id");
            loader::fetch_wasm_from_rpc_with_config(
                contract_id,
                &rpc_config(rpc_url, &args.rpc_headers, args.allow_http_local)?,
            )?
        }
        (Some(_), Some(_)) => anyhow::bail!(
            "Provide either a WASM path or --contract-id, not both.\n\n\
             Usage: soroban-upgrade-safeguard lint <WASM>\n       \
             soroban-upgrade-safeguard lint --contract-id <ID> --rpc-url <URL>"
        ),
        (None, None) => anyhow::bail!(
            "Missing WASM path.\n\n\
             Usage: soroban-upgrade-safeguard lint <WASM>\n       \
             soroban-upgrade-safeguard lint --contract-id <ID> --rpc-url <URL>"
        ),
    };

    let metadata = parser::extract_metadata(&build.bytes)?;

    let schema = match &args.storage_schema {
        Some(path) => {
            let content = std::fs::read_to_string(path)
                .with_context(|| format!("Failed to read storage schema '{}'", path.display()))?;
            let format = match path.extension().and_then(|e| e.to_str()) {
                Some("toml") => SchemaFormat::Toml,
                _ => SchemaFormat::Json,
            };
            // Parse without eagerly validating here: an invalid schema should
            // surface as a lint finding, not a hard CLI error.
            let parsed = match format {
                SchemaFormat::Json => StorageSchema::from_json(&content),
                SchemaFormat::Toml => StorageSchema::from_toml(&content),
            };
            match parsed {
                Ok(schema) => Some(schema),
                Err(err) => {
                    anyhow::bail!("Failed to parse storage schema '{}': {err}", path.display())
                }
            }
        }
        None => None,
    };

    let inferred = if schema.is_some() {
        Some(storage_inference::infer_storage(&build.bytes).map_err(|e| anyhow::anyhow!(e))?)
    } else {
        None
    };

    let mut policy = ResourcePolicy::default();
    if let Some(v) = args.max_walk_depth {
        policy.max_walk_depth = v;
    }

    let options = lint::LintOptions {
        schema: schema.as_ref(),
        inferred_storage: inferred.as_ref(),
        policy,
    };

    let report = lint::lint(&metadata.spec, &options);

    let output_text = match args.format {
        LintOutputFormat::Text => report.render_text(args.explain),
        LintOutputFormat::Markdown => report.render_markdown(args.explain),
        LintOutputFormat::GithubActions => report.render_github_actions(args.explain),
        LintOutputFormat::Json => {
            format!(
                "{}\n",
                serde_json::to_string_pretty(&report.to_json_value())?
            )
        }
    };

    match &args.output {
        Some(path) => {
            write_atomically(path, output_text.as_bytes())
                .with_context(|| format!("Failed to write lint output to '{}'.", path.display()))?;
        }
        None => print!("{output_text}"),
    }

    if report.has_errors() {
        std::process::exit(LINT_EXIT_ERROR);
    }
    if args.strict && report.has_warnings() {
        std::process::exit(LINT_EXIT_STRICT_WARNINGS);
    }

    Ok(())
}

fn file_artifact(path: &Path) -> Result<AttestedArtifact> {
    let bytes = read_artifact_bytes(path)?;
    Ok(AttestedArtifact {
        name: path.to_string_lossy().to_string(),
        digest: ArtifactDigest::from_bytes(&bytes),
    })
}

fn extracted_spec_bytes(path: &Path) -> Result<Vec<u8>> {
    let build = loader::load_wasm(path)?;
    let metadata = parser::extract_metadata(&build.bytes)?;
    let contract_spec = spec::ContractSpec::from_entries(&metadata.spec);
    let extracted = ExtractedSpec::new(&build.path, &metadata, &contract_spec);
    canonical_json_bytes(&extracted).map_err(|e| anyhow::anyhow!(e))
}

fn extracted_spec_artifact(path: &Path) -> Result<AttestedArtifact> {
    let bytes = extracted_spec_bytes(path)?;
    Ok(AttestedArtifact {
        name: format!("{}.spec.json", path.display()),
        digest: ArtifactDigest::from_bytes(&bytes),
    })
}

fn run_attest(args: &AttestArgs) -> Result<()> {
    let report_bytes = std::fs::read(&args.report)
        .with_context(|| format!("Failed to read report '{}'.", args.report.display()))?;
    let old_bytes = std::fs::read(&args.old_wasm)?;
    let new_bytes = std::fs::read(&args.new_wasm)?;
    let report: RenderableReport = RenderableReport::from_json_str(
        std::str::from_utf8(&report_bytes).context("Report is not UTF-8")?,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    let old_spec = extracted_spec_artifact(&args.old_wasm)?;
    let new_spec = extracted_spec_artifact(&args.new_wasm)?;
    let mut storage_schemas = Vec::new();
    for path in [&args.old_storage_schema, &args.new_storage_schema]
        .into_iter()
        .flatten()
    {
        storage_schemas.push(file_artifact(path)?);
    }
    let resolved_policy = if let Some(path) = &args.policy {
        let bytes = std::fs::read(path)
            .with_context(|| format!("Failed to read policy '{}'.", path.display()))?;
        serde_json::from_slice(&bytes)
            .with_context(|| format!("Policy '{}' is not valid JSON.", path.display()))?
    } else {
        serde_json::json!({
            "strict": report.strict,
            "gated_axes": report.gated_axes,
            "axis_verdicts": report.axis_verdicts,
            "report_schema_version": report.report_schema_version,
        })
    };
    let predicate = SafeguardPredicateV1::new(
        vec![
            AttestedArtifact {
                name: args.old_wasm.to_string_lossy().to_string(),
                digest: ArtifactDigest::from_bytes(&old_bytes),
            },
            AttestedArtifact {
                name: args.new_wasm.to_string_lossy().to_string(),
                digest: ArtifactDigest::from_bytes(&new_bytes),
            },
        ],
        vec![old_spec, new_spec],
        storage_schemas,
        resolved_policy,
        AttestedArtifact {
            name: args.report.to_string_lossy().to_string(),
            digest: ArtifactDigest::from_bytes(&report_bytes),
        },
        AttestedVerdict {
            is_safe: report.is_safe,
            recommended_bump: report.recommended_bump.clone(),
            old_client_to_new_contract: report.call_abi.old_client_to_new_contract.compatible,
            new_client_to_old_contract: report.call_abi.new_client_to_old_contract.compatible,
        },
    );
    let statement = InTotoStatementV1::new(
        vec![
            InTotoSubject {
                name: args.old_wasm.to_string_lossy().to_string(),
                digest: ArtifactDigest::from_bytes(&old_bytes),
            },
            InTotoSubject {
                name: args.new_wasm.to_string_lossy().to_string(),
                digest: ArtifactDigest::from_bytes(&new_bytes),
            },
        ],
        predicate,
    );
    let key = std::fs::read(&args.private_key).with_context(|| {
        format!(
            "Failed to read private key '{}'.",
            args.private_key.display()
        )
    })?;
    let signer = Ed25519Signer::from_pkcs8(&args.key_id, &key).map_err(|e| anyhow::anyhow!(e))?;
    let envelope = sign_statement(&statement, &signer).map_err(|e| anyhow::anyhow!(e))?;
    write_atomically(&args.output, &serde_json::to_vec_pretty(&envelope)?)?;
    eprintln!(
        "Attestation written to {} (key id: {})",
        args.output.display(),
        args.key_id
    );
    Ok(())
}

fn run_verify_attestation(args: &VerifyAttestationArgs) -> Result<()> {
    let attestation_bytes = std::fs::read(&args.attestation).with_context(|| {
        format!(
            "Failed to read attestation '{}'.",
            args.attestation.display()
        )
    })?;
    let envelope: DsseEnvelope = serde_json::from_slice(&attestation_bytes).with_context(|| {
        format!(
            "Failed to parse attestation '{}' as JSON.",
            args.attestation.display()
        )
    })?;
    let statement = match envelope.statement() {
        Ok(statement) => statement,
        Err(error) => {
            let result = serde_json::json!({
                "verified": false,
                "signer_identities": [],
                "failures": [VerificationFailure {
                    kind: VerificationFailureKind::InvalidStatement,
                    subject: None,
                    message: error.to_string(),
                }],
            });
            println!("{}", render_attestation_verification(&result, args.format)?);
            std::io::stdout().flush().ok();
            std::process::exit(1);
        }
    };
    let mut trusted = std::collections::BTreeMap::new();
    for item in &args.trusted_keys {
        let (id, path) = item
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--trusted-key must use ID=PATH"))?;
        if trusted.contains_key(id) {
            anyhow::bail!("--trusted-key identity '{id}' was given more than once.");
        }
        trusted.insert(
            id.to_string(),
            std::fs::read(path).with_context(|| format!("Failed to read trusted key '{id}'."))?,
        );
    }
    let signatures = verify_signatures(&envelope, &trusted);
    let mut artifacts = std::collections::BTreeMap::new();
    if let Some(path) = &args.report {
        artifacts.insert(
            statement.predicate.report.name.clone(),
            std::fs::read(path)?,
        );
    }
    for (path, artifact) in [&args.old_wasm, &args.new_wasm]
        .into_iter()
        .zip(&statement.predicate.inputs)
    {
        if let Some(path) = path {
            artifacts.insert(artifact.name.clone(), std::fs::read(path)?);
        }
    }
    for (path, artifact) in [&args.old_wasm, &args.new_wasm]
        .into_iter()
        .zip(&statement.predicate.extracted_specs)
    {
        if let Some(path) = path {
            artifacts.insert(artifact.name.clone(), extracted_spec_bytes(path)?);
        }
    }
    for (path, artifact) in [&args.old_storage_schema, &args.new_storage_schema]
        .into_iter()
        .zip(&statement.predicate.storage_schemas)
    {
        if let Some(path) = path {
            artifacts.insert(artifact.name.clone(), read_artifact_bytes(path)?);
        }
    }
    let mut failures = signatures.failures;
    failures.extend(verify_artifacts(
        &statement,
        &artifacts,
        &VerificationPolicy {
            expires_at: args.policy_expires_at,
        },
    ));
    let result = serde_json::json!({
        "verified": signatures.verified && failures.is_empty(),
        "signer_identities": signatures.signer_identities,
        "failures": failures,
    });
    println!("{}", render_attestation_verification(&result, args.format)?);
    if result["verified"] != true {
        std::io::stdout().flush().ok();
        std::process::exit(1);
    }
    Ok(())
}

fn render_attestation_verification(
    result: &serde_json::Value,
    format: AttestationOutputFormat,
) -> Result<String> {
    if format == AttestationOutputFormat::Json {
        return Ok(serde_json::to_string_pretty(result)?);
    }

    let verified = result["verified"] == true;
    let identities = result["signer_identities"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let mut lines = vec![
        format!("Verified: {}", if verified { "yes" } else { "no" }),
        format!(
            "Signer identities: {}",
            if identities.is_empty() {
                "none"
            } else {
                &identities
            }
        ),
    ];
    if let Some(failures) = result["failures"].as_array() {
        for failure in failures {
            let message = failure["message"].as_str().unwrap_or("unknown failure");
            lines.push(match failure["subject"].as_str() {
                Some(subject) => format!("Failure: {message} (subject: {subject})"),
                None => format!("Failure: {message}"),
            });
        }
    }
    Ok(lines.join("\n"))
}

#[cfg(test)]
mod attestation_format_tests {
    use super::*;

    #[test]
    fn renders_json_and_text() {
        let result = serde_json::json!({
            "verified": false,
            "signer_identities": ["build-key"],
            "failures": [{"message": "signature mismatch"}],
        });
        let json = render_attestation_verification(&result, AttestationOutputFormat::Json).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&json).unwrap(),
            result
        );
        let text = render_attestation_verification(&result, AttestationOutputFormat::Text).unwrap();
        assert!(text.contains("Verified: no"));
        assert!(text.contains("Signer identities: build-key"));
        assert!(text.contains("Failure: signature mismatch"));
    }
}

/// Run the streaming JSONL batch protocol.
///
/// Reads versioned JSON jobs from stdin, processes them concurrently,
/// and writes versioned JSON results to stdout. All diagnostics go to stderr.
fn run_stream(args: &StreamArgs) -> Result<()> {
    use soroban_upgrade_safeguard::jsonl::{self, OutputOrder, StreamConfig};

    if args.concurrency == 0 {
        Args::command()
            .error(
                clap::error::ErrorKind::InvalidValue,
                "--concurrency must be at least 1",
            )
            .exit();
    }

    let (suppressions, config_source) = load_suppressions(
        args.no_config,
        args.config.as_deref(),
        args.search_parent_config,
    )?;
    if let Some((path, source)) = &config_source {
        eprintln!("Suppression config: {} (source: {source})", path.display());
    }

    let output_order = if args.input_order {
        OutputOrder::InputOrder
    } else {
        OutputOrder::CompletionOrder
    };

    let config = StreamConfig {
        concurrency: args.concurrency,
        output_order,
        strict: args.strict,
        suppressions,
        no_config: args.no_config,
        ..StreamConfig::default()
    };

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let unhealthy = jsonl::run_streaming_counted(stdin.lock(), stdout.lock(), &config)?;
    if args.fail_on_unsafe && unhealthy > 0 {
        anyhow::bail!("{unhealthy} stream job(s) were unsafe, failed, duplicate or malformed");
    }
    Ok(())
}

/// Re-render a stored JSON report as text or Markdown.
fn run_render(args: &RenderArgs) -> Result<()> {
    if args.report != Path::new("-") {
        let metadata = std::fs::metadata(&args.report)
            .with_context(|| format!("Failed to inspect report path: {}", args.report.display()))?;

        if metadata.is_dir() {
            anyhow::bail!(
                "Input '{}' is a directory; expected a saved JSON report file.",
                args.report.display()
            );
        }
    }

    let raw = if args.report == Path::new("-") {
        std::io::read_to_string(std::io::stdin()).context("Failed to read report from stdin")?
    } else {
        std::fs::read_to_string(&args.report)
            .with_context(|| format!("Failed to read report file: {}", args.report.display()))?
    };

    if should_disable_color(
        args.no_color || args.plain,
        ColorMode::Auto,
        std::env::var_os("NO_COLOR").is_some(),
        std::io::stdout().is_terminal(),
    ) {
        colored::control::set_override(false);
    }

    let mut report = RenderableReport::from_json_str(&raw).with_context(|| {
        format!(
            "Failed to read the saved report at '{}'",
            args.report.display()
        )
    })?;
    if args.redact_paths {
        report.redact_local_paths();
    }

    let rendered = match args.format {
        RenderFormat::Text => {
            let width = resolve_text_width(args.width, std::io::stdout().is_terminal());
            let text = report.to_text_with_min_severity(
                args.explain,
                width,
                args.min_severity.as_severity(),
            );
            let text = destyle_text(text, args.ascii, args.plain);
            format!("{text}\n")
        }
        RenderFormat::Markdown => {
            let markdown =
                report.to_markdown_explained(args.min_severity.as_severity(), args.explain);
            let markdown = destyle_text(markdown, args.ascii, args.plain);
            format!("{markdown}\n")
        }
        RenderFormat::GithubActions => {
            // Disable color: annotations must not contain ANSI escape codes.
            colored::control::set_override(false);
            // The trailing newline matches what the live comparison prints,
            // so a re-rendered report is byte-identical to the original run.
            format!(
                "{}\n",
                report.to_github_actions_with_min_severity(args.min_severity.as_severity())
            )
        }
        RenderFormat::GitlabCodeQuality => format!(
            "{}\n",
            report.to_gitlab_code_quality_with_min_severity(args.min_severity.as_severity())
        ),
    };

    match &args.output {
        Some(path) => write_atomically(path, rendered.as_bytes())
            .with_context(|| format!("Failed to write rendered report to '{}'", path.display()))?,
        None => print!("{rendered}"),
    }

    if !report.is_safe {
        std::process::exit(1);
    }

    Ok(())
}

/// Migrate a saved JSON report to [`crate::render::REPORT_SCHEMA_VERSION`] and
/// write it back out as canonical JSON.
///
/// Deterministic and idempotent (see [`crate::migration::upgrade_to_latest`]):
/// a document already at the latest version is re-emitted unchanged, steps
/// and all, so running this in a pipeline on every stored report is safe
/// regardless of which reports actually need upgrading.
fn run_upgrade_report(args: &UpgradeReportArgs) -> Result<()> {
    if args.report != Path::new("-") && args.report.is_dir() {
        anyhow::bail!(
            "Input '{}' is a directory; expected a saved JSON report file.",
            args.report.display()
        );
    }

    let raw = if args.report == Path::new("-") {
        std::io::read_to_string(std::io::stdin()).context("Failed to read report from stdin")?
    } else {
        std::fs::read_to_string(&args.report)
            .with_context(|| format!("Failed to read report file: {}", args.report.display()))?
    };

    let (report, record) = migration::upgrade_to_latest(&raw).with_context(|| {
        format!(
            "Failed to upgrade the saved report at '{}'",
            args.report.display()
        )
    })?;

    let json = serde_json::to_string_pretty(&report)?;

    match &args.output {
        Some(path) => {
            let mut bytes = json.clone().into_bytes();
            bytes.push(b'\n');
            write_atomically(path, &bytes).with_context(|| {
                format!("Failed to write upgraded report to '{}'", path.display())
            })?;
        }
        None => println!("{json}"),
    }

    if record.steps.is_empty() {
        eprintln!(
            "Already at schema version {}; nothing to migrate.",
            record.migrated_to
        );
    } else {
        eprintln!(
            "Migrated from schema version {} to {} ({} step{}).",
            record.original_schema_version,
            record.migrated_to,
            record.steps.len(),
            if record.steps.len() == 1 { "" } else { "s" }
        );
    }

    Ok(())
}

/// Generate a suppression config from current findings.
fn run_init(args: &InitArgs) -> Result<()> {
    let config_path = &args.output;

    // Never replace an input build, even with --force.
    for input in [&args.old, &args.new].into_iter().flatten() {
        ensure_output_is_not_input(config_path, input)?;
    }

    // Check if config already exists
    if config_path.exists() && !args.force {
        anyhow::bail!(
            "{} already exists. Use --force to overwrite.",
            config_path.display()
        );
    }

    // Determine old and new sources
    let (old_source, new_source) = match (&args.old, &args.new, &args.contract_id) {
        (Some(old), Some(new), None) => {
            if is_stdin_wasm_path(old) && is_stdin_wasm_path(new) {
                anyhow::bail!(
                    "Cannot use '-' for both OLD_WASM and NEW_WASM because stdin can only be read once. \
                     Provide one side as a file path."
                );
            }
            (Ok(load_init_wasm(old)?), Ok(load_init_wasm(new)?))
        }
        (None, Some(new), Some(contract_id)) => {
            let rpc_url = args
                .rpc_url
                .as_ref()
                .expect("clap requires --rpc-url alongside --contract-id");
            (
                loader::fetch_wasm_from_rpc_with_config(
                    contract_id,
                    &rpc_config(rpc_url, &args.rpc_headers, args.allow_http_local)?,
                ),
                load_init_wasm(new),
            )
        }
        (Some(_), Some(_), Some(_)) => anyhow::bail!(
            "Provide either WASM paths or --contract-id, not both.\n\n\
             Usage: soroban-upgrade-safeguard init <OLD_WASM> <NEW_WASM>\n       \
             soroban-upgrade-safeguard init --contract-id <ID> --rpc-url <URL> <NEW_WASM>"
        ),
        _ => anyhow::bail!(
            "Missing WASM paths.\n\n\
             Usage: soroban-upgrade-safeguard init <OLD_WASM> <NEW_WASM>\n       \
             soroban-upgrade-safeguard init --contract-id <ID> --rpc-url <URL> <NEW_WASM>"
        ),
    };

    let old = old_source?;
    let new = new_source?;

    // Extract metadata and compare
    let old_meta = parser::extract_metadata(&old.bytes)?;
    let old_spec = spec::ContractSpec::from_entries(&old_meta.spec);

    let new_meta = parser::extract_metadata(&new.bytes)?;
    let new_spec = spec::ContractSpec::from_entries(&new_meta.spec);

    // Generate diff
    let mut diff_report = diff::compare(&old_spec, &new_spec);
    diff::compare_env_metadata(
        old_meta.env_meta.as_ref(),
        new_meta.env_meta.as_ref(),
        &mut diff_report,
    );
    diff::compare_host_imports(
        &old_meta.host_imports,
        &new_meta.host_imports,
        old_meta.env_meta.as_ref(),
        new_meta.env_meta.as_ref(),
        &mut diff_report,
    );
    diff::compare_runtime_surfaces(
        &old_meta.runtime_surface,
        &new_meta.runtime_surface,
        &mut diff_report,
    );

    // Collect unsuppressed findings (with empty suppression config)
    let empty_suppressions = SuppressionConfig::default();
    let safety_report = report::SafetyReport::with_suppressions_with_specs(
        &diff_report,
        &empty_suppressions,
        false,
        false,
        &old_spec,
        &new_spec,
        None,
    );

    // Extract findings from the report
    let mut findings: Vec<(String, String)> = Vec::new();

    // Extract from findings_by_category
    for (category, reported_findings) in safety_report.findings_by_category.iter() {
        for finding in reported_findings {
            // Skip suppressed findings (none will be suppressed with empty config)
            if !finding.suppressed {
                let target = finding
                    .finding
                    .target
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());
                findings.push((category.clone(), target));
            }
        }
    }

    // Sort findings by stable category and target fields for deterministic output
    findings.sort_by(|(cat1, target1), (cat2, target2)| {
        cat1.cmp(cat2).then_with(|| target1.cmp(target2))
    });

    // Generate config content
    let mut content = String::new();
    content.push_str("# Auto-generated suppression config\n");
    content.push_str("# This file was generated by `soroban-upgrade-safeguard init`.\n");
    content.push_str("# Each suppression entry requires a reason to be filled in.\n");
    content.push_str("# Remove the '#' to uncomment and activate each suppression.\n\n");

    if findings.is_empty() {
        content.push_str("# No findings found. Your contracts are compatible!\n");
        content.push_str("# No suppression entries needed.\n");
    } else {
        content.push_str("# Suppressions are commented out by default. Edit this file and\n");
        content.push_str("# remove the '#' before each [[suppress]] block you want to apply.\n\n");

        for (category, target) in &findings {
            content.push_str(&format!(
                "# [[suppress]]\n\
                 # category = \"{}\"\n\
                 # target = \"{}\"\n\
                 # reason = \"TODO: Add justification for suppressing this rule.\"\n\n",
                category, target
            ));
        }
    }

    // Write the file
    write_atomically(config_path, content.as_bytes())
        .with_context(|| format!("Failed to write config '{}'.", config_path.display()))?;

    println!("✅ Generated {}", config_path.display());
    println!("📝 Found {} finding(s) requiring attention", findings.len());
    if findings.is_empty() {
        println!("🎉 No compatibility issues detected. No suppressions needed.");
    } else {
        println!(
            "📝 Please edit {} and add a valid reason for each suppression entry you want to apply.",
            config_path.display()
        );
        println!("   Remove the '#' before each [[suppress]] block to activate it.");
    }

    Ok(())
}

/// Minimize a failing fuzz input and optionally promote it to a fixture.
fn run_fuzz_minimize(args: &FuzzMinimizeArgs) -> Result<()> {
    use soroban_upgrade_safeguard::fuzz_minimize::{minimize, promote, InputKind, MinimizeConfig};

    let kind = match args.kind.as_str() {
        "parser" => InputKind::Parser,
        "decoder" => InputKind::Decoder,
        "mapper" => InputKind::Mapper,
        "report" => InputKind::Report,
        other => anyhow::bail!(
            "Unknown input kind '{}'. Supported: parser, decoder, mapper, report.",
            other
        ),
    };

    let input = std::fs::read(&args.input)
        .with_context(|| format!("Failed to read input file '{}'", args.input.display()))?;

    let config = MinimizeConfig {
        input_kind: kind,
        max_iterations: args.max_iterations,
        verbose_history: args.verbose_history,
        ..MinimizeConfig::default()
    };

    eprintln!(
        "Minimizing {} byte {} input (max {} iterations)…",
        input.len(),
        kind,
        args.max_iterations
    );

    let result = minimize(&input, &config).with_context(|| {
        format!(
            "Minimization failed for '{}'. The input may not trigger a failure.",
            args.input.display()
        )
    })?;

    // --json only changes the output format: stdout stays one JSON document
    // and the fixture is still promoted below unless --no-promote is set.
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        eprintln!(
            "✅ Minimized {} → {} bytes in {} steps ({} accepted).",
            result.original_len,
            result.minimized_len,
            result.steps_attempted,
            result.steps_accepted
        );
        eprintln!("   Failure class : {}", result.failure_class);
        eprintln!("   SHA-256 digest: {}", result.digest);
    }

    if args.no_promote {
        if !args.json {
            use std::io::Write;
            std::io::stdout()
                .write_all(&result.minimized_bytes)
                .context("Failed to write minimized bytes to stdout")?;
        }
        return Ok(());
    }

    let fixture = promote(result, &args.output_dir).with_context(|| {
        format!(
            "Failed to promote fixture to '{}'",
            args.output_dir.display()
        )
    })?;

    eprintln!("📦 Promoted fixture: {}", fixture.name);
    for note in &fixture.validation_notes {
        eprintln!("   {note}");
    }
    eprintln!("   {}/{}.bin", args.output_dir.display(), fixture.name);
    eprintln!(
        "   {}/{}.meta.json",
        args.output_dir.display(),
        fixture.name
    );

    Ok(())
}

fn main() -> Result<()> {
    let metrics = soroban_upgrade_safeguard::metrics::MetricsRegistry::new();
    let run_start = std::time::Instant::now();
    let args = Args::parse();
    let log = DiagnosticLog::new(&args, false);

    if args.clear_remote_cache || args.clear_oci_cache || args.clear_metadata_cache {
        let mut failed = false;
        let mut report_clear = |label: &str, dir: &Path, result: std::io::Result<()>| match result {
            Ok(()) => log.progress(format_args!("Cleared {label} at '{}'", dir.display())),
            Err(err) => {
                eprintln!(
                    "error: Failed to clear {label} at '{}': {err}",
                    dir.display()
                );
                failed = true;
            }
        };

        if args.clear_remote_cache {
            let dir = args
                .remote_cache_dir
                .clone()
                .unwrap_or_else(remote::default_cache_dir);
            report_clear("remote artifact cache", &dir, remote::clear_cache(&dir));
        }
        if args.clear_oci_cache {
            let dir = args
                .oci_cache_dir
                .clone()
                .unwrap_or_else(oci::default_cache_dir);
            report_clear("OCI artifact cache", &dir, oci::clear_cache(&dir));
        }
        if args.clear_metadata_cache {
            let dir = args
                .metadata_cache_dir
                .clone()
                .unwrap_or_else(soroban_upgrade_safeguard::metadata_cache::default_cache_dir);
            report_clear(
                "parsed-metadata cache",
                &dir,
                soroban_upgrade_safeguard::metadata_cache::clear_cache(&dir),
            );
        }

        if failed {
            anyhow::bail!("One or more requested caches could not be cleared");
        }
        return Ok(());
    }

    if args.inspect_metadata_cache {
        let dir = args
            .metadata_cache_dir
            .clone()
            .unwrap_or_else(soroban_upgrade_safeguard::metadata_cache::default_cache_dir);
        soroban_upgrade_safeguard::metadata_cache::print_cache_inspect(&dir);
        return Ok(());
    }

    match &args.command {
        Some(Command::Completions { shell }) => {
            let mut command = Args::command();
            clap_complete::generate(
                *shell,
                &mut command,
                "soroban-upgrade-safeguard",
                &mut std::io::stdout(),
            );
            return Ok(());
        }
        Some(Command::Extract(extract_args)) => return run_extract(extract_args),
        Some(Command::Lockfile(lockfile_args)) => return run_lockfile(lockfile_args),
        Some(Command::Render(render_args)) => return run_render(render_args),
        Some(Command::UpgradeReport(upgrade_args)) => return run_upgrade_report(upgrade_args),
        Some(Command::Init(init_args)) => return run_init(init_args),
        Some(Command::Attest(attest_args)) => return run_attest(attest_args),
        Some(Command::VerifyAttestation(verify_args)) => {
            return run_verify_attestation(verify_args)
        }
        Some(Command::Stream(stream_args)) => return run_stream(stream_args),
        Some(Command::Lint(lint_args)) => return run_lint(lint_args),
        Some(Command::Preflight(preflight_args)) => return run_preflight(preflight_args),
        Some(Command::FuzzMinimize(fuzz_args)) => return run_fuzz_minimize(fuzz_args),
        Some(Command::PrintSchema(print_schema_args)) => {
            return run_print_schema(print_schema_args)
        }
        Some(Command::Categories(categories_args)) => return run_categories(categories_args),
        Some(Command::Doctor(doctor_args)) => return run_doctor(doctor_args),
        Some(Command::Lsp) => return run_lsp(),
        None => {}
    }

    if should_disable_color(
        args.no_color || args.plain,
        args.color.unwrap_or_default(),
        std::env::var_os("NO_COLOR").is_some(),
        std::io::stdout().is_terminal(),
    ) {
        colored::control::set_override(false);
    } else if args.color == Some(ColorMode::Always) {
        colored::control::set_override(true);
    }

    // Config-validation mode: check a suppression config on its own and exit,
    // before any WASM inputs are required.
    if let Some(path) = &args.validate_config {
        return validate_suppression_config(path);
    }

    // Config-inspection mode: resolve and print configuration, then exit,
    // before any WASM inputs are required.
    if args.show_config {
        return run_show_config(&args);
    }

    if args.list_versions {
        let path = args
            .lineage_store
            .as_ref()
            .expect("--list-versions requires --lineage-store (enforced by clap)");
        let store = soroban_upgrade_safeguard::lineage::LineageStore::load_from_path(path)?;
        match args.format.unwrap_or(OutputFormat::Text) {
            OutputFormat::Text => {}
            OutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&store.records)?);
                return Ok(());
            }
            other => anyhow::bail!(
                "--list-versions does not support --format {other}; use text or json"
            ),
        }
        println!("VERSION_ID\tORDER\tSTATUS\tINTERFACE_HASH");
        for record in &store.records {
            let status = match record.status {
                soroban_upgrade_safeguard::lineage::LiveStatus::Live => "Live",
                soroban_upgrade_safeguard::lineage::LiveStatus::Retired => "Retired",
            };
            println!(
                "{}\t{}\t{}\t{}",
                record.version_id, record.order, status, record.interface_hash
            );
        }
        return Ok(());
    }

    let is_batch = args.manifest.is_some() || (args.old_dir.is_some() && args.new_dir.is_some());

    if args.per_contract_output_dir.is_some() && !is_batch {
        Args::command()
            .error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "--per-contract-output-dir requires --manifest or --old-dir/--new-dir batch input",
            )
            .exit();
    }

    if args.manifest.is_some() && (args.old_dir.is_some() || args.new_dir.is_some()) {
        anyhow::bail!("Cannot specify both --manifest and --old-dir/--new-dir at the same time");
    }

    if is_batch && !args.wasm_paths.is_empty() {
        anyhow::bail!("Cannot specify positional WASM paths when using batch mode (--manifest or --old-dir/--new-dir)");
    }

    if is_batch && (args.contract_id.is_some() || args.rpc_url.is_some()) {
        anyhow::bail!(
            "Cannot use --contract-id or --rpc-url with batch mode (--manifest or --old-dir/--new-dir); batch mode compares local files only"
        );
    }

    if args.interface_lockfile.is_some() && is_batch {
        anyhow::bail!("Cannot use --interface-lockfile with batch mode");
    }
    if is_batch
        && (args.lineage_store.is_some()
            || args.record_version.is_some()
            || args.retire_version.is_some())
    {
        anyhow::bail!(
            "Cannot use --lineage-store, --record-version or --retire-version with batch mode (--manifest or --old-dir/--new-dir)"
        );
    }
    if args.interface_lockfile.is_some() && args.contract_id.is_some() {
        anyhow::bail!("Cannot use --interface-lockfile with --contract-id; the lockfile supplies the baseline");
    }
    if args.interface_lockfile.is_some() && (args.empirical || args.empirical_file.is_some()) {
        anyhow::bail!("Cannot use empirical validation with --interface-lockfile");
    }
    if args.interface_lockfile.is_some() && args.impact_graph {
        anyhow::bail!(
            "Cannot use --impact-graph with --interface-lockfile; compare two WASM files to get the graph"
        );
    }

    // --exclude narrows a directory sweep. Outside directory mode there is no
    // sweep to narrow, and silently ignoring the flag would leave a user
    // believing vendored artifacts had been skipped when they were compared.
    if !args.exclude.is_empty() && !is_directory_mode(&args) {
        anyhow::bail!(
            "Cannot use --exclude outside directory mode. It excludes artifacts from a \
             --old-dir/--new-dir scan; a --manifest already names both sides of every pair, \
             and a single-pair comparison takes its two WASM paths positionally."
        );
    }

    // Manifest-resolution mode: show how the composition resolved and exit,
    // before any WASM is required. Makes a manifest reviewable on its own.
    if args.explain_manifest {
        let manifest_path = args
            .manifest
            .as_ref()
            .expect("--explain-manifest requires --manifest (enforced by clap)");
        let resolved = manifest::resolve(manifest_path, &cli_settings(&args)?)?;
        print!("{}", resolved.explain_text());
        return Ok(());
    }

    // Determine stdout format: use --format if given, or "text" as default
    // (only used when no --output flags target stdout).
    let stdout_format = args.format.unwrap_or(OutputFormat::Text);

    // Build the list of outputs:
    // - If --format is given and no --output targets stdout, add stdout output for --format.
    // - If no --output at all, fallback to --format (or Text) to stdout.
    let outputs: Vec<OutputSpec> = if !args.output.is_empty() {
        // User specified explicit outputs; --format still controls stdout if not
        // already covered by an --output spec.
        let has_stdout = args.output.iter().any(|o| o.path.is_none());
        let has_inherited_file = args.output.iter().any(|o| o.inherit_format);
        let mut outputs = args.output.clone();
        for output in &mut outputs {
            if output.inherit_format {
                output.format = resolved_output_format(output, args.format);
            }
        }
        if args.format.is_some() && !has_stdout && !has_inherited_file {
            // Add --format (or text) as stdout output
            outputs.push(OutputSpec {
                format: stdout_format,
                path: None,
                inherit_format: false,
            });
        }
        outputs
    } else {
        vec![OutputSpec {
            format: stdout_format,
            path: None,
            inherit_format: false,
        }]
    };

    // Fail before any WASM or config is loaded: a CI job that would silently
    // lose one of its reports should not first spend time on the comparison.
    validate_output_destinations(&outputs)?;

    let has_non_stdout = outputs.iter().any(|o| o.path.is_some());
    // Decorative progress goes to stderr when stdout is clean (JSON/Markdown to file
    // or when stdout format would produce a clean document), or when any file output
    // is requested alongside stdout in a clean format.
    let stdout_is_clean = outputs.iter().any(|o| {
        o.path.is_none()
            && matches!(
                o.format,
                OutputFormat::Json | OutputFormat::Markdown | OutputFormat::GithubActions
            )
    });
    let clean_stdout = stdout_is_clean || has_non_stdout;
    let log = DiagnosticLog::new(&args, clean_stdout);
    let progress = |line: String| log.progress(line);

    let (suppressions, config_source) = load_suppressions(
        args.no_config,
        args.config.as_deref(),
        args.search_parent_config,
    )?;
    if let Some((path, source)) = &config_source {
        progress(format!(
            "Suppression config: {} (source: {source})",
            path.display()
        ));
    }

    if is_batch {
        // Batch mode resolves its suppression config per pair; the eager load
        // above still runs so an unreadable --config fails before any analysis.
        let result = run_batch(&args, &outputs, &progress, &metrics);
        metrics.duration_total_seconds.record(run_start.elapsed());
        if let Some(ref path) = args.metrics_file {
            if let Err(e) = soroban_upgrade_safeguard::metrics::write_metrics_file(&metrics, path) {
                eprintln!("Warning: failed to write metrics file: {e}");
            }
        }
        return exit_if_unsafe(result);
    }

    let result = run_single(&args, &outputs, &suppressions, &progress);
    metrics.record_verdict(match &result {
        Ok(true) => soroban_upgrade_safeguard::metrics::VerdictLabel::Safe,
        Ok(false) => soroban_upgrade_safeguard::metrics::VerdictLabel::Unsafe,
        Err(_) => soroban_upgrade_safeguard::metrics::VerdictLabel::Error,
    });
    metrics.duration_total_seconds.record(run_start.elapsed());
    if let Some(ref path) = args.metrics_file {
        if let Err(e) = soroban_upgrade_safeguard::metrics::write_metrics_file(&metrics, path) {
            eprintln!("Warning: failed to write metrics file: {e}");
        }
    }
    exit_if_unsafe(result)
}

/// Turn an unsafe verdict into exit code 1.
///
/// Kept out of `run_single`/`run_batch` so that anything that must survive an
/// unsafe run (the `--metrics-file` snapshot, which is most useful on exactly
/// those runs) is written before the process exits.
fn exit_if_unsafe(result: Result<bool>) -> Result<()> {
    if !result? {
        std::process::exit(1);
    }
    Ok(())
}

/// The result of resolving a batch mode run out of its inputs: the composed
/// manifest (if any), the pairs, and the directory-mode gap/new-only/skipped
/// lists.
struct BuiltBatch {
    resolved_manifest: Option<manifest::ResolvedManifest>,
    pairs: Vec<BatchPair>,
    gaps: Vec<GapContract>,
    new_only: Vec<NewOnlyContract>,
    /// Directory-mode artifacts held back by `--exclude`. Empty in manifest
    /// mode, which names both sides of every pair and has nothing to exclude.
    skipped: Vec<SkippedFile>,
}

/// Resolve a batch run into its ready-to-execute form, shared by the single-pass
/// batch loop and the incremental watch loop.
///
/// Manifest mode resolves includes, defaults and per-pair overrides up front —
/// including duplicate-identity detection, so a collision fails before any pair
/// runs rather than mid-loop with earlier reports already on disk. Directory
/// mode sweeps both trees for shared relative-path `.wasm` artifacts, leaving out
/// anything an `--exclude` pattern matches.
fn build_batch(args: &Args) -> Result<BuiltBatch> {
    let cli = cli_settings(args)?;
    let (resolved_manifest, scanned) = if let Some(manifest_path) = &args.manifest {
        let resolved = manifest::resolve(manifest_path, &cli)?;
        let pairs: Vec<BatchPair> = resolved
            .pairs
            .iter()
            .cloned()
            .map(BatchPair::from)
            .collect();
        // A manifest names both sides of every pair explicitly, so there is no
        // directory to sweep and no such thing as an unmatched artifact.
        (
            Some(resolved),
            ScannedArtifacts {
                pairs,
                gaps: Vec::new(),
                new_only: Vec::new(),
                skipped: Vec::new(),
            },
        )
    } else {
        let settings = manifest::cli_only_settings(&cli);
        let scanned = scan_directories(
            args.old_dir.as_ref().unwrap(),
            args.new_dir.as_ref().unwrap(),
            &settings,
            &args.exclude,
        )?;
        (None, scanned)
    };
    Ok(BuiltBatch {
        resolved_manifest,
        pairs: scanned.pairs,
        gaps: scanned.gaps,
        new_only: scanned.new_only,
        skipped: scanned.skipped,
    })
}

/// Run a batch comparison. Returns `Ok(true)` when every pair is safe, and
/// `Ok(false)` for an unsafe verdict, which the caller turns into exit code 1
/// *after* it has written `--metrics-file`; exiting here would skip that write.
fn run_batch(
    args: &Args,
    outputs: &[OutputSpec],
    progress: &dyn Fn(String),
    metrics: &soroban_upgrade_safeguard::metrics::MetricsRegistry,
) -> Result<bool> {
    if args.watch && args.policy_bundle.is_some() {
        anyhow::bail!("--policy-bundle cannot be combined with --watch in batch mode");
    }
    // Watch mode for a whole batch re-runs only the pairs whose inputs
    // changed, rather than recomputing every pair on every file event.
    if args.watch {
        #[cfg(feature = "watch")]
        {
            return crate::watch::run_batch_watch(args, outputs, progress).map(|()| true);
        }
        #[cfg(not(feature = "watch"))]
        {
            eprintln!("Warning: --watch is not available in this build. Rebuild with the 'watch' feature enabled.");
            return Ok(true);
        }
    }

    // Manifest mode resolves includes, defaults and per-pair overrides up front —
    // including duplicate-identity detection, so a collision fails before any
    // pair runs rather than mid-loop with earlier reports already on disk.
    // Reject an unverified bundle before any batch WASM is loaded.
    let verified_bundle = verify_policy_bundle(args, progress)?;
    let built = build_batch(args)?;
    let (resolved_manifest, pairs, mut gaps, new_only, skipped) = (
        built.resolved_manifest,
        built.pairs,
        built.gaps,
        built.new_only,
        built.skipped,
    );

    if args.per_contract_output_dir.is_some() {
        validate_template(&args.per_contract_output_name_template)?;

        let format = args.format.unwrap_or(OutputFormat::Text);
        let ext = match format {
            OutputFormat::Json => "json",
            OutputFormat::Markdown => "md",
            OutputFormat::Text => "txt",
            OutputFormat::GithubActions => "txt",
        };

        let mut seen = std::collections::HashMap::new();
        for pair in &pairs {
            let filename = evaluate_template(
                &args.per_contract_output_name_template,
                &pair.name,
                &pair.id,
                ext,
            )?;
            if let Some(other) = seen.insert(filename.clone(), format!("pair '{}'", pair.name)) {
                anyhow::bail!(
                    "Output filename collision: both pair '{}' and {} resolve to the same filename '{}'",
                    pair.name, other, filename
                );
            }
        }
        for gap in &gaps {
            let filename = evaluate_template(
                &args.per_contract_output_name_template,
                &gap.name,
                &gap.name,
                ext,
            )?;
            if let Some(other) = seen.insert(filename.clone(), format!("gap '{}'", gap.name)) {
                anyhow::bail!(
                    "Output filename collision: both gap '{}' and {} resolve to the same filename '{}'",
                    gap.name, other, filename
                );
            }
        }
    }
    let remote_config = remote_fetch_config(args);
    let oci_config = oci_fetch_config(args);
    let width = resolve_text_width(args.width, std::io::stdout().is_terminal());

    // Suppression configs are shared across pairs far more often than not.
    let mut config_cache: std::collections::HashMap<PathBuf, SuppressionConfig> =
        std::collections::HashMap::new();

    progress("🔍 Soroban Upgrade Safeguard (Batch Mode)".to_string());
    progress("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string());
    progress(format!(
        "Loaded {} pair(s) for comparison. {} old-only contract(s) will be flagged.\n",
        pairs.len(),
        gaps.len()
    ));

    // Artifacts an --exclude pattern held back are named here. They are
    // reported rather than dropped because a file the user chose to skip and a
    // file the scan never saw are otherwise indistinguishable: one is a
    // decision someone made, the other is a hole in what was checked. The line
    // goes through `progress` rather than straight to stderr, unlike the
    // new-only warning below, because unlike that warning nobody is being
    // told off — the user asked for exactly this, and the run still accounts
    // for every artifact it found.
    if !skipped.is_empty() {
        progress(format!(
            "⏭️  Skipped {} .wasm artifact(s) matching --exclude:",
            skipped.len()
        ));
        for file in &skipped {
            progress(format!(
                "  - {} [{} dir] matched '{}' ({})",
                file.relative_path,
                file.side.label(),
                file.pattern,
                file.path.display()
            ));
        }
        progress(
            "  These were not compared and did not affect the verdict. Narrow or drop \
             --exclude to include them."
                .to_string(),
        );
    }

    // New-only artifacts are reported here and nowhere else. They are not
    // comparison pairs: they never enter `results`, never claim a slot in the
    // `[n/total]` counter, and never move the verdict — there is no old build to
    // judge them against. This goes to stderr rather than through `progress`
    // because it is a diagnostic, not narration, and `--quiet` exists to silence
    // the latter; a likely naming mistake should still reach a quiet CI log.
    if !new_only.is_empty() {
        eprintln!(
            "Warning: {} .wasm file(s) in the new directory have no counterpart in \
             the old directory and were not compared:",
            new_only.len()
        );
        for contract in &new_only {
            eprintln!("  - {} ({})", contract.name, contract.new_path.display());
        }
        eprintln!(
            "  A new contract is expected here; a renamed one is not. If any of these \
             is a rename, the old-side file must share its name for the upgrade to be \
             checked."
        );
    }

    let mut results = Vec::new();
    let mut overall_safe = true;
    let mut seen_names = std::collections::BTreeSet::new();
    let gap_count = gaps.len();
    let total = pairs.len() + gap_count;

    // Process each gap (old contract missing from new directory) as a Critical failure
    for gap in gaps.drain(..) {
        if !seen_names.insert(gap.name.clone()) {
            anyhow::bail!(
                "Duplicate contract name '{}' found in batch input; names must be unique",
                gap.name
            );
        }
        progress(format!(
            "📦 [{}/{}] Gap: '{}' exists in old directory but NOT in new directory",
            results.len() + 1,
            total,
            gap.name.bold().red()
        ));

        let gap_result = gap_to_result(&gap, args);
        record_batch_verdict(metrics, &gap_result);
        render_gap_outputs(
            &gap_result,
            gap_result.name(),
            args,
            outputs,
            width,
            progress,
        )?;

        if let Some(output_dir) = args.per_contract_output_dir.as_deref() {
            let content = render_single(
                gap_result.report(),
                args.format.unwrap_or(OutputFormat::Text),
                args.explain,
                args.ascii,
                args.plain,
                width,
                args.redact_paths,
                args.compact,
                args.min_severity.as_severity(),
            )?;
            write_report_file(
                output_dir,
                &gap.name,
                &gap.name,
                &args.per_contract_output_name_template,
                args.format.unwrap_or(OutputFormat::Text),
                &content,
            )?;
        }

        overall_safe = false;
        results.push(gap_result);
    }

    // Process each regular pair with error-handling (per-pair failures do not abort the batch)
    for (i, pair) in pairs.iter().enumerate() {
        let contract_name = pair.name.clone();

        if !seen_names.insert(contract_name.clone()) {
            anyhow::bail!(
                "Duplicate contract name '{}' found in batch input; names must be unique",
                contract_name
            );
        }

        progress(format!(
            "📦 [{}/{}] Comparing contract pair: {}",
            i + 1 + gap_count,
            total,
            contract_name.bold()
        ));

        let result = compare_batch_pair(
            pair,
            args,
            &remote_config,
            &oci_config,
            verified_bundle.as_ref(),
            &mut config_cache,
            progress,
        );
        record_batch_verdict(metrics, &result);

        render_pair_outputs(&result, pair, args, outputs, width, progress)?;

        if !result.report().is_safe() {
            overall_safe = false;
        }
        results.push(result);
        progress("\n----------------------------------------\n".to_string());
    }

    render_batch_summary(
        &BatchSummary {
            results: &results,
            overall_safe,
            total_pairs: total,
            strict: args.strict,
            ascii: args.ascii,
            plain: args.plain,
            width,
            resolved_manifest: resolved_manifest.as_ref(),
            new_only: &new_only,
            redact_paths: args.redact_paths,
        },
        outputs,
        progress,
        args.min_severity.as_severity(),
        args.compact,
    )?;

    Ok(overall_safe)
}

fn synthesize_error_report(
    name: &str,
    error_message: &str,
    strict: bool,
    no_timestamp: bool,
) -> report::SafetyReport {
    report::SafetyReport {
        call_abi: soroban_upgrade_safeguard::CallAbiCompatibility::default(),
        critical_count: 1,
        warning_count: 0,
        info_count: 0,
        suppressed_count: 0,
        suppressed_critical_count: 0,
        suppressed_warning_count: 0,
        suppressed_info_count: 0,
        total_findings: 1,
        is_safe: false,
        strict,
        critical_root_count: 1,
        cascade_critical_count: 0,
        rpc_provenance: None,
        target_validation: None,
        old_symlink: None,
        new_symlink: None,
        old_interface_hash: None,
        new_interface_hash: None,
        no_timestamp,
        old_spec_summary: None,
        new_spec_summary: Some("(analysis failed)".to_string()),
        scope: report::AnalysisScope::default(),
        metrics: None,
        axis_verdicts: {
            let mut verdicts = std::collections::HashMap::new();
            verdicts.insert(diff::CompatibilityAxis::CallAbi, report::AxisStatus::Failed);
            verdicts.insert(
                diff::CompatibilityAxis::StorageLayout,
                report::AxisStatus::Passed,
            );
            verdicts.insert(
                diff::CompatibilityAxis::EventIndexer,
                report::AxisStatus::Passed,
            );
            verdicts.insert(
                diff::CompatibilityAxis::SourceLevel,
                report::AxisStatus::Passed,
            );
            verdicts.insert(
                diff::CompatibilityAxis::RuntimeSurface,
                report::AxisStatus::Passed,
            );
            verdicts
        },
        gated_axes: {
            let mut gated = std::collections::HashSet::new();
            gated.insert(diff::CompatibilityAxis::CallAbi);
            gated.insert(diff::CompatibilityAxis::StorageLayout);
            gated.insert(diff::CompatibilityAxis::RuntimeSurface);
            gated
        },
        findings_by_category: {
            let mut map = std::collections::HashMap::new();
            map.insert(
                "analysis-error".to_string(),
                vec![report::ReportedFinding {
                    rule_id: "analysis_error".to_string(),
                    finding: diff::Finding {
                        severity: diff::Severity::Critical,
                        axes: vec![diff::CompatibilityAxis::CallAbi],
                        category: "analysis-error".to_string(),
                        message: format!(
                            "Analysis of '{}' failed: {}", name, error_message
                        ),
                        type_name: None,
                        target: Some(name.to_string()),
                        root_target: None,
                        change: None,
                    },
                    axes: vec![diff::CompatibilityAxis::CallAbi],
                    suppressed: false,
                    suppression_reason: None,
                    remediation: Some(
                        "Check the contract paths and ensure both WASM files exist and are valid Soroban contracts.".to_string()
                    ),
                    migrated_by: None,
                }],
            );
            map
        },
        migrated_count: 0,
        migration_status:
            soroban_upgrade_safeguard::contract_migration::MigrationStatus::NotApplicable,
        migration_diagnostics: Vec::new(),
        empirical: false,
        empirical_findings: Vec::new(),
        snapshot_integrity: None,
        impact_graph: None,
        lineage_versions_checked: None,
        policy_bundle: None,
        budget_violations: Vec::new(),
        settings: report::ReportSettings::default(),
        complexity_old: None,
        complexity_new: None,
        complexity_delta: None,
        complexity_violations: Vec::new(),
        manifest_verification: None,
        manifest_gates_safety: false,
    }
}

/// Everything the batch summary renders from.
///
/// Grouped into a struct rather than passed positionally, following
/// [`ContractComparison`] — the batch verdict, the per-contract reports, and the
/// manifest provenance are three different things and reading them by name at
/// the call site is worth more than the brevity.
enum BatchResult {
    Success {
        name: String,
        /// Stable identifier for CI annotations and reruns. See
        /// [`manifest::ResolvedPair::id`].
        id: String,
        /// Free-form grouping tags. See [`manifest::ResolvedPair::labels`].
        labels: Vec<String>,
        old_path: PathBuf,
        new_path: PathBuf,
        old_storage_schema: Option<PathBuf>,
        new_storage_schema: Option<PathBuf>,
        report: report::SafetyReport,
    },
    Error {
        name: String,
        id: String,
        labels: Vec<String>,
        old_path: PathBuf,
        new_path: Option<PathBuf>,
        old_storage_schema: Option<PathBuf>,
        new_storage_schema: Option<PathBuf>,
        error: String,
        report: report::SafetyReport,
    },
}

impl BatchResult {
    fn name(&self) -> &str {
        match self {
            Self::Success { name, .. } | Self::Error { name, .. } => name,
        }
    }

    fn labels(&self) -> &[String] {
        match self {
            Self::Success { labels, .. } | Self::Error { labels, .. } => labels,
        }
    }

    fn id(&self) -> &str {
        match self {
            Self::Success { id, .. } | Self::Error { id, .. } => id,
        }
    }

    fn report(&self) -> &report::SafetyReport {
        match self {
            Self::Success { report, .. } | Self::Error { report, .. } => report,
        }
    }

    fn coverage(&self) -> &str {
        match self {
            Self::Error { .. } => "error",
            Self::Success { .. } => {
                if self.report().scope().storage_analyzed() {
                    "schema-backed"
                } else {
                    "interface-only"
                }
            }
        }
    }

    /// This result's stable verdict category for the batch summary. Every
    /// result maps to exactly one, checked in priority order: a pair-level
    /// failure is always `Errored` regardless of what its synthesized report
    /// says; otherwise breaking changes make it `Unsafe` regardless of
    /// coverage; otherwise a report produced without a storage schema
    /// (interface-only) is `Incomplete` — safe as far as it could check, but
    /// not fully verified; anything else is `Safe`.
    fn verdict(&self) -> BatchVerdict {
        match self {
            Self::Error { .. } => BatchVerdict::Errored,
            Self::Success { report, .. } => {
                if !report.is_safe() {
                    BatchVerdict::Unsafe
                } else if !report.scope().storage_analyzed() {
                    BatchVerdict::Incomplete
                } else {
                    BatchVerdict::Safe
                }
            }
        }
    }
}

/// Count one batch result in the `--metrics-file` pair counters, using the same
/// verdict the batch summary reports for it.
fn record_batch_verdict(
    metrics: &soroban_upgrade_safeguard::metrics::MetricsRegistry,
    result: &BatchResult,
) {
    use soroban_upgrade_safeguard::metrics::VerdictLabel;

    metrics.record_verdict(match result.verdict() {
        BatchVerdict::Safe | BatchVerdict::Incomplete => VerdictLabel::Safe,
        BatchVerdict::Unsafe => VerdictLabel::Unsafe,
        BatchVerdict::Errored => VerdictLabel::Error,
    });
}

/// Run one batch pair end to end, isolating every failure into a
/// `BatchResult::Error` rather than aborting the enclosing run.
///
/// This is the single compute path shared by the one-shot batch loop and the
/// incremental watch loop, so a pair-level error (a missing WASM, an
/// unparseable schema, a broken suppression config, a comparison failure)
/// degrades exactly one pair's result and leaves every other pair untouched.
fn compare_batch_pair(
    pair: &BatchPair,
    args: &Args,
    remote_config: &RemoteFetchConfig,
    oci_config: &OciFetchConfig,
    verified_bundle: Option<&VerifiedPolicyBundle>,
    config_cache: &mut HashMap<PathBuf, SuppressionConfig>,
    progress: &dyn Fn(String),
) -> BatchResult {
    let log = DiagnosticLog::new(args, true);
    let pair_start = std::time::Instant::now();
    let contract_name = pair.name.clone();
    let contract_id = pair.id.clone();
    let contract_labels = pair.labels.clone();
    let settings = &pair.settings;
    let explain = settings.explain.value;

    let mut pair_suppressions = match suppressions_for_pair(settings, config_cache) {
        Ok(suppressions) => suppressions,
        Err(e) => {
            let enriched_error = format!("pair '{}' (id: {}): {}", contract_name, contract_id, e);
            progress(format!(
                "  ⚠️  Failed to load suppression config for '{}': {}",
                contract_name,
                e.to_string().red()
            ));
            let report = synthesize_error_report(
                &contract_name,
                &enriched_error,
                settings.strict.value,
                settings.no_timestamp.value,
            );
            return BatchResult::Error {
                name: contract_name,
                id: contract_id,
                labels: contract_labels,
                old_path: pair.old.clone(),
                new_path: Some(pair.new.clone()),
                old_storage_schema: pair.old_storage_schema.clone(),
                new_storage_schema: pair.new_storage_schema.clone(),
                error: enriched_error,
                report,
            };
        }
    };

    if let Some(verified) = verified_bundle {
        soroban_upgrade_safeguard::policy_bundle::apply_bundle_policy(
            &mut pair_suppressions,
            &verified.policy,
        );
    }

    let mut pair_error = None;
    let report = match (
        load_wasm_input(
            &pair.old,
            remote_config,
            oci_config,
            args.no_symlinks,
            progress,
        ),
        load_wasm_input(
            &pair.new,
            remote_config,
            oci_config,
            args.no_symlinks,
            progress,
        ),
    ) {
        (Ok(old_wasm), Ok(new_wasm)) => {
            log.timing("Loading batch pair inputs", pair_start);
            let compare_start = std::time::Instant::now();
            let policy = settings.resource_policy();
            let limited_inputs = parser::enforce_limits(&old_wasm.bytes, &policy)
                .context("Old WASM exceeded the manifest resource limits")
                .and_then(|_| {
                    parser::enforce_limits(&new_wasm.bytes, &policy)
                        .context("New WASM exceeded the manifest resource limits")
                });
            let comparison = limited_inputs.and_then(|_| load_pair_storage_schemas(pair));
            match comparison.and_then(|storage_schemas| {
                if let Some(storage_schemas) = storage_schemas.as_ref() {
                    log.sections("Old", &old_wasm.bytes);
                    log.sections("New", &new_wasm.bytes);
                    let mut report = soroban_upgrade_safeguard::compare_wasm_bytes_with_options(
                        &old_wasm.bytes,
                        &new_wasm.bytes,
                        &soroban_upgrade_safeguard::CompareOptions {
                            suppressions: Some(&pair_suppressions),
                            explain,
                            strict: settings.strict.value,
                            storage_schemas: Some((&storage_schemas.old, &storage_schemas.new)),
                            lineage_store: None,
                            contract: Some(contract_name.as_str()),
                            complexity_budget: None,
                        },
                    )?;
                    report.set_no_timestamp(settings.no_timestamp.value);
                    Ok(report)
                } else {
                    compare_contracts(
                        &ContractComparison {
                            old_bytes: &old_wasm.bytes,
                            old_path: &old_wasm.path,
                            new_bytes: &new_wasm.bytes,
                            new_path: &new_wasm.path,
                            suppressions: &pair_suppressions,
                            explain,
                            strict: settings.strict.value,
                            no_timestamp: settings.no_timestamp.value,
                            empirical: args.empirical || args.empirical_file.is_some(),
                            empirical_file: args.empirical_file.as_deref(),
                            impact_graph: args.impact_graph,
                            contract_id: None,
                            rpc_url: None,
                            rpc_headers: &args.rpc_headers,
                            rpc_allow_id_mismatch: args.rpc_allow_id_mismatch,
                            allow_http_local: args.allow_http_local,
                            policy_bundle: None,
                            lineage_store: None,
                            contract: Some(contract_name.as_str()),
                            scope: diff::SpecScope::all(),
                            target: None,
                            canonical: canonical::CanonicalMode::Off,
                            complexity_budget: None,
                        },
                        progress,
                        &log,
                    )
                }
            }) {
                Ok(report) => {
                    log.timing("Batch pair comparison", compare_start);
                    report
                        .with_policy_bundle(
                            verified_bundle.map(|verified| verified.provenance.clone()),
                        )
                        .with_symlinks(old_wasm.symlink.clone(), new_wasm.symlink.clone())
                }
                Err(e) => {
                    let enriched_error =
                        format!("pair '{}' (id: {}): {e:#}", contract_name, contract_id);
                    pair_error = Some(enriched_error.clone());
                    progress(format!(
                        "  ⚠️  Comparison failed for '{}': {}",
                        contract_name,
                        e.to_string().red()
                    ));
                    synthesize_error_report(
                        &contract_name,
                        &enriched_error,
                        settings.strict.value,
                        settings.no_timestamp.value,
                    )
                    .with_symlinks(old_wasm.symlink.clone(), new_wasm.symlink.clone())
                }
            }
        }
        (Err(e), _) | (_, Err(e)) => {
            let enriched_error = format!("pair '{}' (id: {}): {}", contract_name, contract_id, e);
            pair_error = Some(enriched_error.clone());
            progress(format!(
                "  ⚠️  Failed to load contract files for '{}': {}",
                contract_name,
                e.to_string().red()
            ));
            synthesize_error_report(
                &contract_name,
                &enriched_error,
                settings.strict.value,
                settings.no_timestamp.value,
            )
        }
    };

    if let Some(error) = pair_error {
        return BatchResult::Error {
            name: contract_name,
            id: contract_id,
            labels: contract_labels,
            old_path: pair.old.clone(),
            new_path: Some(pair.new.clone()),
            old_storage_schema: pair.old_storage_schema.clone(),
            new_storage_schema: pair.new_storage_schema.clone(),
            error,
            report,
        };
    }
    BatchResult::Success {
        name: contract_name,
        id: contract_id,
        labels: contract_labels,
        old_path: pair.old.clone(),
        new_path: pair.new.clone(),
        old_storage_schema: pair.old_storage_schema.clone(),
        new_storage_schema: pair.new_storage_schema.clone(),
        report,
    }
}

/// Render a single pair's report to the file-backed outputs (and the
/// per-contract output directory, when requested). Mirrors the in-loop
/// rendering of the one-shot batch loop so incremental runs re-emit only the
/// pair they actually recomputed.
fn render_pair_outputs(
    result: &BatchResult,
    pair: &BatchPair,
    args: &Args,
    outputs: &[OutputSpec],
    width: Option<usize>,
    progress: &dyn Fn(String),
) -> Result<()> {
    let report = result.report();
    let explain = pair.settings.explain.value;
    let ascii = pair.settings.ascii.value || args.ascii;
    let plain = args.plain;

    let file_outputs: Vec<OutputSpec> = outputs
        .iter()
        .filter(|output| output.path.is_some())
        .cloned()
        .collect();
    render_to_outputs(
        report,
        &file_outputs,
        explain,
        ascii,
        plain,
        width,
        args.redact_paths,
        args.compact,
        Some(&pair.name),
        progress,
        args.min_severity.as_severity(),
    )?;

    if let Some(output_dir) = args.per_contract_output_dir.as_deref() {
        let content = render_single(
            report,
            args.format.unwrap_or(OutputFormat::Text),
            explain,
            ascii,
            plain,
            width,
            args.redact_paths,
            args.compact,
            args.min_severity.as_severity(),
        )?;
        write_report_file(
            output_dir,
            &pair.name,
            &pair.id,
            &args.per_contract_output_name_template,
            args.format.unwrap_or(OutputFormat::Text),
            &content,
        )?;
    }
    Ok(())
}

/// Build the `BatchResult::Error` a gap contract (present in the old directory,
/// absent from the new one) produces. A gap is always Critical: removing a
/// deployed contract breaks every client that depends on it. `args` supplies
/// the run-level `strict`/`no_timestamp` toggles that apply to every pair.
fn gap_to_result(gap: &GapContract, args: &Args) -> BatchResult {
    let name = gap.name.clone();
    let old_path = gap.old_path.clone();
    let gap_report = report::SafetyReport {
        call_abi: soroban_upgrade_safeguard::CallAbiCompatibility::default(),
        critical_count: 1,
        warning_count: 0,
        info_count: 0,
        suppressed_count: 0,
        suppressed_critical_count: 0,
        suppressed_warning_count: 0,
        suppressed_info_count: 0,
        total_findings: 1,
        is_safe: false,
        strict: args.strict,
        critical_root_count: 1,
        cascade_critical_count: 0,
        rpc_provenance: None,
        target_validation: None,
        old_symlink: None,
        new_symlink: None,
        old_interface_hash: None,
        new_interface_hash: None,
        no_timestamp: args.no_timestamp,
        old_spec_summary: None,
        new_spec_summary: Some("(contract missing from new deployment)".to_string()),
        scope: report::AnalysisScope::default(),
        metrics: None,
        axis_verdicts: {
            let mut verdicts = std::collections::HashMap::new();
            verdicts.insert(diff::CompatibilityAxis::CallAbi, report::AxisStatus::Failed);
            verdicts.insert(
                diff::CompatibilityAxis::StorageLayout,
                report::AxisStatus::Passed,
            );
            verdicts.insert(
                diff::CompatibilityAxis::EventIndexer,
                report::AxisStatus::Passed,
            );
            verdicts.insert(
                diff::CompatibilityAxis::SourceLevel,
                report::AxisStatus::Passed,
            );
            verdicts.insert(
                diff::CompatibilityAxis::RuntimeSurface,
                report::AxisStatus::Passed,
            );
            verdicts
        },
        gated_axes: {
            let mut gated = std::collections::HashSet::new();
            gated.insert(diff::CompatibilityAxis::CallAbi);
            gated.insert(diff::CompatibilityAxis::StorageLayout);
            gated.insert(diff::CompatibilityAxis::RuntimeSurface);
            gated
        },
        findings_by_category: {
            let mut map = std::collections::HashMap::new();
            map.insert(
                "contract-missing-from-new".to_string(),
                vec![report::ReportedFinding {
                    rule_id: "contract_missing_from_new".to_string(),
                    finding: diff::Finding {
                        severity: diff::Severity::Critical,
                        axes: vec![diff::CompatibilityAxis::CallAbi],
                        category: "contract-missing-from-new".to_string(),
                        message: format!(
                            "'{}' exists in the old directory but was not found in the new directory. \
                             This contract would be removed from the deployment, breaking all clients \
                             that depend on it.",
                            name
                        ),
                        type_name: None,
                        target: Some(name.clone()),
                        root_target: None,
                        change: None,
                    },
                    axes: vec![diff::CompatibilityAxis::CallAbi],
                    suppressed: false,
                    suppression_reason: None,
                    remediation: Some(format!(
                        "Ensure the .wasm for '{}' is present in the new directory, or add it to \
                         the --suppressions file if removal is intentional.",
                        name
                    )),
                    migrated_by: None,
                }],
            );
            map
        },
        migrated_count: 0,
        migration_status:
            soroban_upgrade_safeguard::contract_migration::MigrationStatus::NotApplicable,
        migration_diagnostics: Vec::new(),
        empirical: false,
        empirical_findings: Vec::new(),
        snapshot_integrity: None,
        impact_graph: None,
        lineage_versions_checked: None,
        policy_bundle: None,
        budget_violations: Vec::new(),
        settings: report::ReportSettings::default(),
        complexity_old: None,
        complexity_new: None,
        complexity_delta: None,
        complexity_violations: Vec::new(),
        manifest_verification: None,
        manifest_gates_safety: false,
    };
    BatchResult::Error {
        id: name.clone(),
        name,
        labels: Vec::new(),
        old_path,
        new_path: None,
        old_storage_schema: None,
        new_storage_schema: None,
        error: "contract is missing from the new deployment".to_string(),
        report: gap_report,
    }
}

/// Render one gap contract's report to the file-backed outputs and the
/// per-contract output directory, mirroring the one-shot batch loop.
fn render_gap_outputs(
    result: &BatchResult,
    gap_name: &str,
    args: &Args,
    outputs: &[OutputSpec],
    width: Option<usize>,
    progress: &dyn Fn(String),
) -> Result<()> {
    let report = result.report();
    let file_outputs: Vec<OutputSpec> = outputs
        .iter()
        .filter(|output| output.path.is_some())
        .cloned()
        .collect();
    render_to_outputs(
        report,
        &file_outputs,
        args.explain,
        args.ascii,
        args.plain,
        width,
        args.redact_paths,
        args.compact,
        Some(gap_name),
        progress,
        args.min_severity.as_severity(),
    )?;

    if let Some(output_dir) = args.per_contract_output_dir.as_deref() {
        let content = render_single(
            report,
            args.format.unwrap_or(OutputFormat::Text),
            args.explain,
            args.ascii,
            args.plain,
            width,
            args.redact_paths,
            args.compact,
            args.min_severity.as_severity(),
        )?;
        write_report_file(
            output_dir,
            gap_name,
            gap_name,
            &args.per_contract_output_name_template,
            args.format.unwrap_or(OutputFormat::Text),
            &content,
        )?;
    }
    Ok(())
}

/// Stable, machine-readable batch-verdict categories. `as_str()` values are
/// part of the JSON output's public shape — do not rename without treating it
/// as a breaking change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchVerdict {
    /// No breaking changes, and storage layout was fully verified against a
    /// declared schema.
    Safe,
    /// Breaking changes were found (the report itself reports unsafe).
    Unsafe,
    /// The pair itself failed to produce a report (e.g. a load or schema
    /// error) — no verdict on compatibility was reached at all.
    Errored,
    /// No breaking changes were found, but coverage was reduced: no storage
    /// schema was declared, so storage-layout compatibility is interface-only
    /// rather than fully verified.
    Incomplete,
}

impl BatchVerdict {
    fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Unsafe => "unsafe",
            Self::Errored => "errored",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Compact counts of pair outcomes, grouped by [`BatchVerdict`]. Rendered as
/// a summary section before the detailed per-pair results in every aggregate
/// output format (text, Markdown, JSON). Purely a tally over existing
/// [`BatchResult`]s — it does not alter any per-pair finding or report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BatchVerdictSummary {
    safe: usize,
    unsafe_count: usize,
    errored: usize,
    incomplete: usize,
}

impl BatchVerdictSummary {
    fn from_results(results: &[BatchResult]) -> Self {
        let mut summary = Self::default();
        for result in results {
            match result.verdict() {
                BatchVerdict::Safe => summary.safe += 1,
                BatchVerdict::Unsafe => summary.unsafe_count += 1,
                BatchVerdict::Errored => summary.errored += 1,
                BatchVerdict::Incomplete => summary.incomplete += 1,
            }
        }
        summary
    }

    fn total(&self) -> usize {
        self.safe + self.unsafe_count + self.errored + self.incomplete
    }

    fn to_json(self) -> serde_json::Value {
        // Keys are written as literals (rather than through `BatchVerdict::as_str()`)
        // so they stay simple, direct `json!` object keys; `verdict_key_matches_as_str`
        // guards the two from silently drifting apart.
        serde_json::json!({
            "safe": self.safe,
            "unsafe": self.unsafe_count,
            "errored": self.errored,
            "incomplete": self.incomplete,
            "total": self.total(),
        })
    }

    /// One-line rendering shared by the text and Markdown renderers:
    /// `2 safe, 1 unsafe, 1 errored, 1 incomplete (5 total)`.
    fn to_line(self) -> String {
        format!(
            "{} {}, {} {}, {} {}, {} {} ({} total)",
            self.safe,
            BatchVerdict::Safe.as_str(),
            self.unsafe_count,
            BatchVerdict::Unsafe.as_str(),
            self.errored,
            BatchVerdict::Errored.as_str(),
            self.incomplete,
            BatchVerdict::Incomplete.as_str(),
            self.total()
        )
    }
}

struct BatchSummary<'a> {
    results: &'a [BatchResult],
    overall_safe: bool,
    total_pairs: usize,
    /// The run-level `--strict` flag. Per-pair strictness lives in the manifest
    /// provenance; this is the CLI's own setting.
    strict: bool,
    ascii: bool,
    plain: bool,
    /// Resolved wrap width for text-format finding messages; see
    /// [`resolve_text_width`]. Has no effect on JSON or Markdown output.
    width: Option<usize>,
    /// `None` for directory-scan runs, which have no composition to describe.
    resolved_manifest: Option<&'a manifest::ResolvedManifest>,
    /// Contracts present only in the new directory. They are not compared and
    /// do not affect the verdict; they are listed so reports show the gap.
    new_only: &'a [NewOnlyContract],
    /// The run-level `--redact-paths` flag: directories are replaced with
    /// `<redacted>` in the JSON path fields.
    redact_paths: bool,
}

fn render_batch_summary(
    summary: &BatchSummary<'_>,
    outputs: &[OutputSpec],
    progress: &dyn Fn(String),
    min_severity: &diff::Severity,
    compact: bool,
) -> Result<()> {
    let BatchSummary {
        results,
        overall_safe,
        total_pairs,
        strict,
        ascii,
        plain,
        width,
        resolved_manifest,
        new_only,
        redact_paths,
    } = *summary;

    let verdict_summary = BatchVerdictSummary::from_results(results);

    for output in outputs {
        let content = match output.format {
            OutputFormat::Json => {
                let mut results_json = Vec::new();
                for result in results {
                    let mut entry = serde_json::json!({
                        "name": result.name(),
                        "id": result.id(),
                        "labels": result.labels(),
                        "coverage": result.coverage(),
                        "report": result.report().to_json(),
                    });
                    let object = entry
                        .as_object_mut()
                        .expect("batch result entry is an object");
                    match result {
                        BatchResult::Success {
                            old_path,
                            new_path,
                            old_storage_schema,
                            new_storage_schema,
                            ..
                        } => {
                            object.insert("old".to_string(), json_path(old_path, redact_paths));
                            object.insert("new".to_string(), json_path(new_path, redact_paths));
                            object.insert(
                                "old_storage_schema".to_string(),
                                json_path_opt(old_storage_schema.as_deref(), redact_paths),
                            );
                            object.insert(
                                "new_storage_schema".to_string(),
                                json_path_opt(new_storage_schema.as_deref(), redact_paths),
                            );
                        }
                        BatchResult::Error {
                            old_path,
                            new_path,
                            old_storage_schema,
                            new_storage_schema,
                            error,
                            ..
                        } => {
                            object.insert("error".to_string(), serde_json::json!(error));
                            object.insert("old".to_string(), json_path(old_path, redact_paths));
                            object.insert(
                                "new".to_string(),
                                json_path_opt(new_path.as_deref(), redact_paths),
                            );
                            object.insert(
                                "old_storage_schema".to_string(),
                                json_path_opt(old_storage_schema.as_deref(), redact_paths),
                            );
                            object.insert(
                                "new_storage_schema".to_string(),
                                json_path_opt(new_storage_schema.as_deref(), redact_paths),
                            );
                        }
                    }
                    results_json.push(entry);
                }
                let mut batch_json = serde_json::json!({
                    "is_safe": overall_safe,
                    "strict": strict,
                    "total_pairs": total_pairs,
                    "summary": verdict_summary.to_json(),
                    "results": results_json,
                });
                // Only manifest runs have a composition to describe; directory
                // scans leave the key absent rather than emitting an empty one.
                if let Some(resolved) = resolved_manifest {
                    batch_json
                        .as_object_mut()
                        .expect("batch_json is constructed as an object")
                        .insert("manifest".to_string(), resolved.to_json());
                }
                if !new_only.is_empty() {
                    let listed: Vec<serde_json::Value> = new_only
                        .iter()
                        .map(|c| serde_json::json!({"name": c.name, "new_path": json_path(&c.new_path, redact_paths)}))
                        .collect();
                    batch_json
                        .as_object_mut()
                        .expect("batch_json is constructed as an object")
                        .insert("new_only".to_string(), serde_json::Value::Array(listed));
                }
                if compact {
                    serde_json::to_string(&batch_json)?
                } else {
                    serde_json::to_string_pretty(&batch_json)?
                }
            }
            OutputFormat::Markdown => {
                let mut markdown = String::new();
                markdown.push_str("# Soroban Upgrade Safety Report (Batch Mode)\n\n");

                let status = if overall_safe {
                    "✅ PASSED (All contracts safe)"
                } else {
                    "❌ FAILED (Some contracts have breaking changes)"
                };
                markdown.push_str(&format!("## Status: {}\n\n", status));

                markdown.push_str("### Verdict Summary\n\n");
                markdown.push_str("| Safe | Unsafe | Errored | Incomplete | Total |\n");
                markdown.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
                markdown.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n\n",
                    verdict_summary.safe,
                    verdict_summary.unsafe_count,
                    verdict_summary.errored,
                    verdict_summary.incomplete,
                    verdict_summary.total()
                ));

                if !new_only.is_empty() {
                    markdown.push_str("### New-only contracts (not compared)\n\n");
                    for c in new_only {
                        markdown.push_str(&format!("- `{}` ({})\n", c.name, c.new_path.display()));
                    }
                    markdown.push('\n');
                }

                markdown.push_str("### Summary\n\n");
                markdown.push_str(
                    "| Contract | Status | Scope | Coverage | Critical | Warning | Info | Migrated | Suppressed | Labels |\n",
                );
                markdown.push_str(
                    "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n",
                );

                for result in results {
                    let report = result.report();
                    let status_str = if report.is_safe() {
                        "✅ PASSED"
                    } else {
                        "❌ FAILED"
                    };
                    markdown.push_str(&format!(
                        "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                        result.name(),
                        status_str,
                        report.scope().summary_line(),
                        result.coverage(),
                        report.critical_count(),
                        report.warning_count(),
                        report.info_count(),
                        report.migrated_count(),
                        report.suppressed_count(),
                        format_labels(result.labels(), "-")
                    ));
                }

                markdown.push_str("\n---\n\n");

                for result in results {
                    markdown.push_str(&format!("## Details: {}\n\n", result.name()));
                    if !result.labels().is_empty() {
                        markdown.push_str(&format!(
                            "**Labels**: {}\n\n",
                            format_labels(result.labels(), "")
                        ));
                    }
                    let report = result.report();
                    if let BatchResult::Error { error, .. } = result {
                        markdown.push_str(&format!("**Pair error**: `{}`\n\n", error));
                    }
                    let report_md = report
                        .to_renderable()
                        .to_markdown_with_min_severity(min_severity);
                    let stripped_md = report_md.replace("# Soroban Upgrade Safety Report\n\n", "");
                    markdown.push_str(&stripped_md);
                    markdown.push_str("\n---\n\n");
                }

                // Convert the summary status markers this arm added directly
                // (the inner detail sections were already rendered ASCII above).
                markdown = destyle_text(markdown, ascii, plain);
                markdown
            }
            OutputFormat::Text => {
                let mut text = String::new();
                text.push_str("========================================\n");
                text.push_str("    SOROBAN BATCH SAFETY REPORT\n");
                text.push_str("========================================\n");
                let status = if overall_safe {
                    "✅ PASSED (All contracts safe)".green().bold().to_string()
                } else {
                    "❌ FAILED (Some contracts have breaking changes)"
                        .red()
                        .bold()
                        .to_string()
                };
                text.push_str(&format!("Overall Status: {}\n\n", status));
                text.push_str(&format!(
                    "Verdict Summary: {}\n\n",
                    verdict_summary.to_line()
                ));
                if !new_only.is_empty() {
                    text.push_str("New-only contracts (not compared):\n");
                    for c in new_only {
                        text.push_str(&format!("  - {} ({})\n", c.name, c.new_path.display()));
                    }
                    text.push('\n');
                }
                text.push_str("Summary of Contracts:\n");
                for result in results {
                    let report = result.report();
                    let status_str = if report.is_safe() {
                        "✅ PASSED".green().to_string()
                    } else {
                        "❌ FAILED".red().bold().to_string()
                    };
                    let labels_suffix = if result.labels().is_empty() {
                        String::new()
                    } else {
                        format!(" {{{}}}", format_labels(result.labels(), ""))
                    };

                    let critical_count = report.critical_count();
                    let warning_count = report.warning_count();
                    let info_count = report.info_count();
                    let migrated_count = report.migrated_count();
                    let suppressed_count = report.suppressed_count();
                    let warning_word = if warning_count == 1 {
                        "warning"
                    } else {
                        "warnings"
                    };

                    text.push_str(&format!(
                        "  - {}: {} [{}; {}] ({} critical, {} {}, {} info, {} migrated, {} suppressed){}\n",
                        result.name().bold(),
                        status_str,
                        report.scope().summary_line(),
                        result.coverage(),
                        critical_count,
                        warning_count,
                        warning_word,
                        info_count,
                        migrated_count,
                        suppressed_count,
                        labels_suffix
                    ));
                }

                text.push_str("\n========================================\n\n");

                for result in results {
                    let report = result.report();
                    text.push_str(&format!(
                        "=== Contract: {} ===\n",
                        result.name().bold().magenta()
                    ));
                    if !result.labels().is_empty() {
                        text.push_str(&format!("Labels: {}\n", format_labels(result.labels(), "")));
                    }
                    if let BatchResult::Error { error, .. } = result {
                        text.push_str(&format!("Pair error: {}\n", error));
                    }
                    let detail =
                        report.generate_summary_text_with_min_severity(false, width, min_severity);
                    text.push_str(&destyle_text(detail, ascii, plain));
                    text.push_str("========================================\n\n");
                }
                destyle_text(text, ascii, plain)
            }
            OutputFormat::GithubActions => {
                let mut output = String::new();
                for result in results {
                    output.push_str(&format!("::group::{}\n", result.name()));
                    let report = result.report();
                    output.push_str(
                        &report
                            .to_renderable()
                            .to_github_actions_with_min_severity(min_severity),
                    );
                    output.push_str("::endgroup::\n");
                }
                output.push_str(&format!(
                    "Soroban Upgrade Safeguard: {}\n",
                    if overall_safe { "PASSED" } else { "FAILED" }
                ));
                output
            }
        };

        emit_output(output, &content)?;
        if output.path.is_none() && output.format != OutputFormat::Text {
            progress(format!(
                "  {} batch report written to stdout",
                output.format.to_string().to_lowercase()
            ));
        } else if let Some(path) = &output.path {
            progress(format!(
                "  {} batch report written to {}",
                output.format,
                path.display()
            ));
        }
    }

    Ok(())
}

/// Load a `--policy-bundle` source's raw bytes: a local file path, or an
/// `https://...#sha256=<hex>` reference, fetched the same way `https://`
/// WASM inputs are — reusing `remote::fetch_verified`, including its
/// digest verification and content-addressed offline cache. Returns the
/// bytes and a label for provenance (the path as given, or the redacted
/// final URL after following any redirect).
fn load_policy_bundle_bytes(source: &str, args: &Args) -> Result<(Vec<u8>, String)> {
    match RemoteRef::parse(source).map_err(|e| anyhow::anyhow!(e))? {
        Some(remote_ref) => {
            let config = remote_fetch_config(args);
            let fetched = remote::fetch_verified(&remote_ref, &config)
                .map_err(|e| anyhow::anyhow!(e))
                .with_context(|| format!("Failed to fetch policy bundle '{source}'."))?;
            Ok((fetched.bytes, fetched.final_url))
        }
        None => {
            let bytes = std::fs::read(source)
                .with_context(|| format!("Failed to read policy bundle '{source}'."))?;
            Ok((bytes, source.to_string()))
        }
    }
}

struct VerifiedPolicyBundle {
    policy: soroban_upgrade_safeguard::policy_bundle::PolicyBundle,
    provenance: soroban_upgrade_safeguard::policy_bundle::BundleProvenance,
}

fn verify_policy_bundle(
    args: &Args,
    progress: &dyn Fn(String),
) -> Result<Option<VerifiedPolicyBundle>> {
    let Some(source) = args.policy_bundle.as_deref() else {
        return Ok(None);
    };
    let (bytes, source_label) = load_policy_bundle_bytes(source, args)?;
    let mut trusted = std::collections::BTreeMap::new();
    for item in &args.trusted_bundle_key {
        let (id, path) = item.split_once('=').ok_or_else(|| {
            anyhow::anyhow!("Invalid --trusted-bundle-key '{}'; expected ID=PATH", item)
        })?;
        trusted.insert(
            id.to_string(),
            std::fs::read(path)
                .with_context(|| format!("Failed to read trusted bundle key '{id}'."))?,
        );
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (policy, provenance) = soroban_upgrade_safeguard::policy_bundle::verify_bundle_envelope(
        &bytes,
        &trusted,
        now,
        &source_label,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    progress(format!(
        "Policy bundle '{}' verified (signer(s): {})",
        provenance.bundle_id,
        provenance.signer_identities.join(", ")
    ));
    Ok(Some(VerifiedPolicyBundle { policy, provenance }))
}

/// Reject an `--output` path that resolves to one of the input WASM files, so
/// a report never replaces the build that was just compared.
fn ensure_output_not_input(outputs: &[OutputSpec], inputs: &[PathBuf]) -> Result<()> {
    for path in outputs.iter().filter_map(|spec| spec.path.as_ref()) {
        let Ok(output) = std::fs::canonicalize(path) else {
            continue;
        };
        for input in inputs.iter().filter(|p| !is_stdin_wasm_path(p)) {
            if std::fs::canonicalize(input).is_ok_and(|resolved| resolved == output) {
                anyhow::bail!(
                    "Output path '{}' is the same file as input '{}'. Choose a different --output path.",
                    path.display(),
                    input.display()
                );
            }
        }
    }
    Ok(())
}

/// Explain a positional path that is really a subcommand name, which happens
/// when a flag is placed before the subcommand.
fn ensure_not_subcommand_name(paths: &[PathBuf]) -> Result<()> {
    let command = Args::command();
    for path in paths {
        let Some(name) = path.to_str() else {
            continue;
        };
        if command.find_subcommand(name).is_none() {
            continue;
        }
        let mut rest: Vec<String> = std::env::args_os()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        if let Some(pos) = rest.iter().position(|arg| arg == name) {
            rest.remove(pos);
        }
        anyhow::bail!(
            "'{name}' is a subcommand name, not a WASM path. Flags must come after the subcommand, \
             for example:\n       soroban-upgrade-safeguard {name} {}\n\
             If you meant a file named '{name}', pass it as './{name}'.",
            rest.join(" ")
        );
    }
    Ok(())
}

/// Run a single-pair comparison. Returns `Ok(true)` for a safe verdict and
/// `Ok(false)` for an unsafe one, which the caller turns into exit code 1
/// *after* it has written `--metrics-file`; exiting here would skip that write.
fn run_single(
    args: &Args,
    outputs: &[OutputSpec],
    suppressions: &SuppressionConfig,
    progress: &dyn Fn(String),
) -> Result<bool> {
    ensure_not_subcommand_name(&args.wasm_paths)?;
    ensure_output_not_input(outputs, &args.wasm_paths)?;
    let target_selection = args
        .target
        .as_deref()
        .map(capability::resolve_target)
        .transpose()
        .map_err(|e| anyhow::anyhow!(e))?;
    if args.interface_lockfile.is_some() && args.wasm_paths.len() != 1 {
        anyhow::bail!("--interface-lockfile requires exactly one candidate WASM path");
    }

    let (old_source, new_wasm_path) = match (args.wasm_paths.len(), &args.contract_id) {
        (1, None) if args.interface_lockfile.is_some() => (None, &args.wasm_paths[0]),
        (2, None) => (None, &args.wasm_paths[1]),
        (1, Some(_)) => (args.contract_id.as_deref(), &args.wasm_paths[0]),
        (2, Some(_)) => {
            anyhow::bail!(
                "When using --contract-id, provide only the NEW_WASM path as a positional argument"
            );
        }
        (1, None) => {
            anyhow::bail!(
                "Missing OLD_WASM path. Provide two WASM files, or use --contract-id and --rpc-url \
                 to fetch the old contract from chain.\n\n\
                 Usage: soroban-upgrade-safeguard <OLD_WASM> <NEW_WASM>\n       \
                 soroban-upgrade-safeguard --contract-id <ID> --rpc-url <URL> <NEW_WASM>\n\n\
                 Or use batch mode:\n       \
                 soroban-upgrade-safeguard --manifest <MANIFEST_PATH>\n       \
                 soroban-upgrade-safeguard --old-dir <OLD_DIR> --new-dir <NEW_DIR>"
            );
        }
        _ => {
            anyhow::bail!(
                "Expected 1 or 2 WASM path arguments.\n\n\
                 Usage: soroban-upgrade-safeguard <OLD_WASM> <NEW_WASM>\n       \
                 soroban-upgrade-safeguard --contract-id <ID> --rpc-url <URL> <NEW_WASM>\n\n\
                 Or use batch mode:\n       \
                 soroban-upgrade-safeguard --manifest <MANIFEST_PATH>\n       \
                 soroban-upgrade-safeguard --old-dir <OLD_DIR> --new-dir <NEW_DIR>"
            );
        }
    };

    if old_source.is_none()
        && is_stdin_wasm_path(&args.wasm_paths[0])
        && is_stdin_wasm_path(new_wasm_path)
    {
        anyhow::bail!(
            "Cannot use '-' for both OLD_WASM and NEW_WASM because stdin can only be read once. \
             Provide one side as a file path."
        );
    }

    // Collect the actual file paths for watch mode
    let watch_paths: Vec<PathBuf> = if args.watch {
        let mut paths = Vec::new();
        if !is_batch_mode(args) {
            if old_source.is_none() && !args.wasm_paths.is_empty() {
                let p = args.wasm_paths[0].clone();
                if !is_stdin_wasm_path(&p) {
                    paths.push(p);
                }
            }
            let p = new_wasm_path.clone();
            if !is_stdin_wasm_path(&p) {
                paths.push(p);
            }
        }
        paths
    } else {
        Vec::new()
    };

    // Name the contract by the new build's file stem so a config shared across
    // contracts can scope a migration with `contracts = [..]`.
    let contract_name = Path::new(new_wasm_path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(String::from);

    // Verify the bundle before either WASM input is loaded.
    let verified_bundle = verify_policy_bundle(args, progress)?;
    let owned_suppressions = verified_bundle.as_ref().map(|verified| {
        let mut merged = suppressions.clone();
        soroban_upgrade_safeguard::policy_bundle::apply_bundle_policy(
            &mut merged,
            &verified.policy,
        );
        merged
    });
    let suppressions: &SuppressionConfig = owned_suppressions.as_ref().unwrap_or(suppressions);
    let policy_bundle_provenance = verified_bundle
        .as_ref()
        .map(|verified| &verified.provenance);

    let run_comparison = |progress: &dyn Fn(String)| -> Result<bool> {
        let log = DiagnosticLog::new(args, true);
        let cycle_start = std::time::Instant::now();
        let load_start = std::time::Instant::now();
        progress("🔍 Soroban Upgrade Safeguard".to_string());
        progress("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".to_string());

        if !suppressions.migrations.is_empty() {
            progress(format!(
                "🔧 {} declared migration(s) loaded",
                suppressions.migrations.len()
            ));
        }

        progress(format!(
            "\n{}",
            "📦 Loading and Parsing contracts...".cyan().bold()
        ));

        let remote_config = remote_fetch_config(args);
        let oci_config = oci_fetch_config(args);
        let mc_config = metadata_cache_config(args);
        // Log cache mode for diagnostic visibility when stats are requested.
        if mc_config.print_stats && mc_config.no_cache {
            eprintln!("metadata-cache: bypassed (--no-metadata-cache)");
        } else if mc_config.print_stats {
            let mc_dir = mc_config.resolved_cache_dir();
            eprintln!("metadata-cache: active, dir='{}'", mc_dir.display());
        }

        let mut mc_stats = soroban_upgrade_safeguard::metadata_cache::CacheStats::default();

        let new = load_wasm_input(
            new_wasm_path,
            &remote_config,
            &oci_config,
            args.no_symlinks,
            progress,
        )?;
        use_metadata_cache(&new, &mc_config, &mut mc_stats);

        let mut store_opt = if let Some(ref path) = args.lineage_store {
            let mut store = if path.exists() {
                soroban_upgrade_safeguard::lineage::LineageStore::load_from_path(path)?
            } else {
                soroban_upgrade_safeguard::lineage::LineageStore::new(
                    args.contract_id.clone(),
                    args.contract_id.clone(),
                )
            };
            if let Some(max_v) = args.max_live_versions {
                store.policy.max_live_versions = Some(max_v as usize);
            }
            if let Some(ref ret_v) = args.retire_version {
                if !store.retire_version(ret_v)? {
                    let known = if store.records.is_empty() {
                        "(the store has no recorded versions)".to_string()
                    } else {
                        store
                            .records
                            .iter()
                            .map(|r| r.version_id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    anyhow::bail!(
                        "--retire-version '{}' does not match any version in lineage store '{}'. \
                         Known version(s): {}",
                        ret_v,
                        path.display(),
                        known
                    );
                }
            }
            Some(store)
        } else {
            None
        };

        let safety_report = if let Some(lockfile_path) = &args.interface_lockfile {
            let lockfile_json = std::fs::read_to_string(lockfile_path).with_context(|| {
                format!(
                    "Failed to read interface lockfile '{}'.",
                    lockfile_path.display()
                )
            })?;
            progress(format!(
                "\n🔒 Checking exported interface against {}...",
                lockfile_path.display()
            ));
            log.timing("Loading inputs", load_start);
            log.sections("New", &new.bytes);
            let compare_start = std::time::Instant::now();
            let report = soroban_upgrade_safeguard::compare_wasm_against_interface_lockfile(
                &lockfile_json,
                &new.bytes,
                &soroban_upgrade_safeguard::CompareOptions {
                    suppressions: Some(suppressions),
                    explain: args.explain,
                    strict: args.strict,
                    storage_schemas: None,
                    lineage_store: store_opt.as_ref(),
                    contract: contract_name.as_deref(),
                    complexity_budget: None,
                },
            )?
            .with_symlinks(None, new.symlink.clone());
            log.timing("Interface lockfile comparison", compare_start);
            report
        } else {
            let old = if let Some(contract_id) = old_source {
                let rpc_url = args.rpc_url.as_ref().unwrap();
                loader::fetch_wasm_from_rpc_with_config(
                    contract_id,
                    &rpc_config(rpc_url, &args.rpc_headers, args.allow_http_local)?
                        .with_id_mismatch_allowed(args.rpc_allow_id_mismatch),
                )?
            } else {
                let old = load_wasm_input(
                    &args.wasm_paths[0],
                    &remote_config,
                    &oci_config,
                    args.no_symlinks,
                    progress,
                )?;
                use_metadata_cache(&old, &mc_config, &mut mc_stats);
                old
            };

            // `--expected-wasm-hash` pins the baseline's exact bytes. Checked
            // here, once `old` is resolved, so one check covers both an
            // RPC-fetched baseline and a locally loaded one — the two ways the
            // wrong build can end up on the left-hand side of a comparison.
            // It must run before `compare_contracts`: a report produced against
            // an unverified baseline is the thing this flag exists to prevent,
            // so failing early beats emitting a verdict nobody should trust.
            if let Some(expected) = &args.expected_wasm_hash {
                verify_expected_wasm_hash(expected, &old.sha256, &old.path)?;
            }

            log.timing("Loading inputs", load_start);
            compare_contracts(
                &ContractComparison {
                    old_bytes: &old.bytes,
                    old_path: &old.path,
                    new_bytes: &new.bytes,
                    new_path: &new.path,
                    suppressions,
                    explain: args.explain,
                    strict: args.strict,
                    no_timestamp: args.no_timestamp,
                    empirical: args.empirical || args.empirical_file.is_some(),
                    empirical_file: args.empirical_file.as_deref(),
                    impact_graph: args.impact_graph,
                    contract_id: old_source,
                    rpc_url: args.rpc_url.as_deref(),
                    rpc_headers: &args.rpc_headers,
                    rpc_allow_id_mismatch: args.rpc_allow_id_mismatch,
                    allow_http_local: args.allow_http_local,
                    policy_bundle: policy_bundle_provenance,
                    lineage_store: store_opt.as_ref(),
                    contract: contract_name.as_deref(),
                    scope: diff::SpecScope::only(
                        &args.scope.iter().map(|a| a.area()).collect::<Vec<_>>(),
                    ),
                    target: target_selection.as_ref(),
                    canonical: args.canonical.mode(),
                    complexity_budget: None,
                },
                progress,
                &log,
            )?
            .with_symlinks(old.symlink.clone(), new.symlink.clone())
        };

        if mc_config.print_stats && !mc_config.no_cache {
            mc_stats.print_summary();
        }

        if let (Some(ref mut store), Some(ref version_id), Some(ref path)) =
            (&mut store_opt, &args.record_version, &args.lineage_store)
        {
            let new_meta = parser::extract_metadata(&new.bytes)?;
            let new_spec = spec::ContractSpec::from_entries(&new_meta.spec);
            let extracted = ExtractedSpec::new(&new.path, &new_meta, &new_spec);
            let spec_json = canonical_json_bytes(&extracted)
                .ok()
                .and_then(|b| String::from_utf8(b).ok());

            let record = soroban_upgrade_safeguard::lineage::LineageRecord {
                version_id: version_id.clone(),
                order: 0,
                created_at: timestamp::now_rfc3339(),
                status: soroban_upgrade_safeguard::lineage::LiveStatus::Live,
                wasm_hash: loader::sha256_hex(&new.bytes),
                interface_hash: soroban_upgrade_safeguard::interface_hash::InterfaceHash::of_spec(
                    &new_spec,
                )
                .to_hex(),
                spec_json,
                storage_schema: None,
                metadata: std::collections::BTreeMap::new(),
            };
            store.record_version(record)?;
            store.save_to_path(path)?;
            progress(format!(
                "📜 Lineage store updated and saved to {}",
                path.display()
            ));
        } else if let (Some(store), Some(_), Some(path)) =
            (&store_opt, &args.retire_version, &args.lineage_store)
        {
            // --retire-version without --record-version still has to persist,
            // otherwise the store on disk keeps the version as live.
            store.save_to_path(path)?;
            progress(format!(
                "📜 Lineage store updated and saved to {}",
                path.display()
            ));
        }

        // Rules that matched nothing are usually stale; say so, verdict unchanged.
        let seen: Vec<&diff::Finding> = safety_report
            .findings_by_category()
            .values()
            .flatten()
            .map(|f| f.finding())
            .collect();
        for rule in suppressions.unmatched_rules(seen) {
            eprintln!(
                "Warning: suppression rule matched no finding: {}",
                rule.describe()
            );
        }

        let render_start = std::time::Instant::now();
        render_to_outputs(
            &safety_report,
            outputs,
            args.explain,
            args.ascii,
            args.plain,
            resolve_text_width(args.width, std::io::stdout().is_terminal()),
            args.redact_paths,
            args.compact,
            None,
            progress,
            args.min_severity.as_severity(),
        )?;
        log.timing("Rendering report", render_start);
        log.timing("Comparison cycle", cycle_start);

        let is_safe = safety_report.is_safe();
        Ok(is_safe)
    };

    let cycle_counter = std::cell::Cell::new(0u64);
    let status_path = args.watch_status_file.clone();
    let run_comparison_tracked = move |progress: &dyn Fn(String)| -> Result<bool> {
        let cycle = cycle_counter.get() + 1;
        cycle_counter.set(cycle);
        let status = soroban_upgrade_safeguard::watch_status::WatchStatus::starting(cycle);
        if let Some(ref path) = status_path {
            if let Err(e) = status.write_to(path) {
                eprintln!(
                    "Warning: failed to write watch status file {}: {e}",
                    path.display()
                );
            }
        }
        let result = run_comparison(progress);
        if let Some(ref path) = status_path {
            let final_status = match &result {
                Ok(is_safe) => status.clone().completed(*is_safe),
                Err(e) => status.clone().failed(e.to_string()),
            };
            if let Err(write_err) = final_status.write_to(path) {
                eprintln!(
                    "Warning: failed to write watch status file {}: {write_err}",
                    path.display()
                );
            }
        }
        result
    };

    // In watch mode a failing first cycle (a corrupt or half-written input) is
    // reported and the watcher still starts, so fixing the input triggers a new
    // cycle. Without --watch the error is returned and the run exits 1 as before.
    let is_safe = match run_comparison_tracked(&progress) {
        Ok(is_safe) => is_safe,
        Err(e) if args.watch && !watch_paths.is_empty() => {
            eprintln!("\n\u{26a0}\u{fe0f}  Error during comparison: {e:#}");
            false
        }
        Err(e) => return Err(e),
    };

    // Print metadata-cache stats if requested (after the run so the final
    // hit/miss counts are available in a future extension; for now this
    // prints the directory summary since the cache session object lives
    // inside the analysis pipeline). Skip if the cache was bypassed.
    if args.metadata_cache_stats && !args.no_metadata_cache {
        let mc_dir = args
            .metadata_cache_dir
            .clone()
            .unwrap_or_else(soroban_upgrade_safeguard::metadata_cache::default_cache_dir);
        soroban_upgrade_safeguard::metadata_cache::print_cache_inspect(&mc_dir);
    }

    if args.watch && !watch_paths.is_empty() {
        run_watch_mode(
            &watch_paths,
            args,
            outputs,
            suppressions,
            args.watch_debounce_ms,
            args.watch_status_file.as_deref(),
            run_comparison_tracked,
        )?;
    } else if args.watch {
        eprintln!(
            "Warning: --watch requires local file paths (stdin or RPC sources not supported)"
        );
    }

    Ok(is_safe)
}

/// Lower bound for `--watch-debounce-ms`. Below this, the burst of events a
/// build tool emits for a single logical change (e.g. write-to-temp-then-
/// rename) would each trigger a separate re-run instead of being coalesced.
const WATCH_DEBOUNCE_MIN_MS: u64 = 10;

/// Upper bound for `--watch-debounce-ms`. Above this, watch mode would feel
/// unresponsive to a genuine single-file edit.
const WATCH_DEBOUNCE_MAX_MS: u64 = 60_000;

/// Default debounce window, matching the fixed value watch mode used before
/// this option existed.
const DEFAULT_WATCH_DEBOUNCE_MS: u64 = 300;

fn parse_watch_debounce_ms(s: &str) -> Result<u64, String> {
    let ms: u64 = s
        .parse()
        .map_err(|_| format!("'{s}' is not a valid number of milliseconds"))?;
    if !(WATCH_DEBOUNCE_MIN_MS..=WATCH_DEBOUNCE_MAX_MS).contains(&ms) {
        return Err(format!(
            "watch debounce must be between {WATCH_DEBOUNCE_MIN_MS}ms and \
             {WATCH_DEBOUNCE_MAX_MS}ms, got {ms}ms"
        ));
    }
    Ok(ms)
}

/// Write a watch status document to the requested path, best-effort. Shared by
/// the single-comparison and batch watch loops so the atomic-write behavior is
/// identical everywhere.
#[cfg(feature = "watch")]
fn handle_status_write(
    status: &soroban_upgrade_safeguard::watch_status::WatchStatus,
    path: Option<&Path>,
) {
    if let Some(path) = path {
        if let Err(e) = status.write_to(path) {
            eprintln!(
                "Warning: failed to write watch status file {}: {e}",
                path.display()
            );
        }
    }
}

fn is_batch_mode(args: &Args) -> bool {
    args.manifest.is_some() || is_directory_mode(args)
}

/// Whether this run sweeps `--old-dir`/`--new-dir`, as opposed to naming pairs
/// through a manifest. The distinction matters for `--exclude`, which only has
/// a directory sweep to apply to.
fn is_directory_mode(args: &Args) -> bool {
    args.old_dir.is_some() && args.new_dir.is_some()
}

#[allow(clippy::too_many_arguments)]
fn render_to_outputs(
    report: &report::SafetyReport,
    outputs: &[OutputSpec],
    explain: bool,
    ascii: bool,
    plain: bool,
    width: Option<usize>,
    redact: bool,
    compact: bool,
    contract_name: Option<&str>,
    progress: &dyn Fn(String),
    min_severity: &diff::Severity,
) -> Result<()> {
    for output in outputs {
        let content = render_single(
            report,
            output.format,
            explain,
            ascii,
            plain,
            width,
            redact,
            compact,
            min_severity,
        )?;
        emit_output(output, &content)?;

        if let Some(ref path) = output.path {
            let label = contract_name
                .map(|n| format!("{}.{}", n, output.format.file_extension()))
                .unwrap_or_else(|| path.to_string_lossy().to_string());
            progress(format!("  {} report written to {}", output.format, label));
        }
    }
    Ok(())
}

/// Render a pair's labels as a comma-joined list, or `empty` (e.g. `"-"` for
/// a table cell, `""` to omit the line entirely) when there are none. Kept to
/// plain ASCII rather than an em dash so it survives `--plain` unchanged.
fn format_labels(labels: &[String], empty: &str) -> String {
    if labels.is_empty() {
        empty.to_string()
    } else {
        labels.join(", ")
    }
}

/// Render a path into batch JSON with display normalization applied (see
/// [`loader::normalize_path_display`]), rather than `PathBuf`'s own
/// `Serialize` (which would embed the OS-native separator the run happened
/// to use).
fn json_path(path: &Path, redact: bool) -> serde_json::Value {
    let display = loader::normalize_path_display(&path.display().to_string());
    if redact {
        // Same shape as single comparisons: the directory becomes `<redacted>`
        // and only the file name is kept.
        let file_name = display
            .rsplit(['/', '\\'])
            .find(|segment| !segment.is_empty())
            .unwrap_or(&display);
        return serde_json::Value::String(format!("<redacted>/{file_name}"));
    }
    serde_json::Value::String(display)
}

fn json_path_opt(path: Option<&Path>, redact: bool) -> serde_json::Value {
    match path {
        Some(path) => json_path(path, redact),
        None => serde_json::Value::Null,
    }
}

/// Resolve the wrap width for text-format finding messages.
///
/// `explicit` (`--width`) always wins, clamped up to
/// [`render::MIN_TEXT_WIDTH`]: a mistakenly tiny value is widened to a still
/// narrow but readable floor rather than rejected outright, since clamping a
/// display width is a much smaller intervention than failing the whole run.
///
/// Otherwise: there is nothing meaningful to detect for piped or redirected
/// output, so wrapping is off (`None`) unless `stdout_is_terminal`. When it
/// is a terminal, the `COLUMNS` environment variable is used if set to a
/// valid positive number — the same signal most shells export and the
/// conventional first thing a CLI checks — falling back to
/// [`render::DEFAULT_TEXT_WIDTH`] when `COLUMNS` is unset or not a number.
/// This is deliberately not a raw terminal-size ioctl query: `COLUMNS` needs
/// no new dependency and works the same way on every platform, and a fixed,
/// documented fallback for when it's absent is exactly what "detection with
/// a documented fallback" asks for.
fn resolve_text_width(explicit: Option<usize>, stdout_is_terminal: bool) -> Option<usize> {
    if let Some(width) = explicit {
        return Some(width.max(render::MIN_TEXT_WIDTH));
    }
    if !stdout_is_terminal {
        return None;
    }
    let detected = std::env::var("COLUMNS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&w| w > 0);
    Some(detected.unwrap_or(render::DEFAULT_TEXT_WIDTH))
}

/// Apply `--ascii`/`--plain` marker and separator substitution to rendered
/// text/Markdown. `plain` implies (and supersedes) `ascii`.
fn destyle_text(text: String, ascii: bool, plain: bool) -> String {
    if plain {
        report::plainify(&text)
    } else if ascii {
        report::asciify_markers(&text)
    } else {
        text
    }
}

#[allow(clippy::too_many_arguments)]
fn render_single(
    report: &report::SafetyReport,
    format: OutputFormat,
    explain: bool,
    ascii: bool,
    plain: bool,
    width: Option<usize>,
    redact: bool,
    compact: bool,
    min_severity: &diff::Severity,
) -> Result<String> {
    // JSON carries the severity as a field rather than as a marker glyph, and
    // the GitHub Actions workflow-command syntax is already plain ASCII, so
    // `--ascii`/`--plain` only affect the human-readable formats. `width` is
    // narrower still: it only ever reaches `to_text_with_min_severity`
    // below, so JSON and Markdown output are structurally incapable of being
    // affected by it.
    let mut renderable = report.to_renderable();
    if redact {
        renderable.redact_local_paths();
    }
    match format {
        OutputFormat::Json => {
            if compact {
                Ok(serde_json::to_string(&renderable)?)
            } else {
                Ok(serde_json::to_string_pretty(&renderable)?)
            }
        }
        OutputFormat::Markdown => {
            let markdown = renderable.to_markdown_explained(min_severity, explain);
            Ok(destyle_text(markdown, ascii, plain))
        }
        OutputFormat::Text => {
            let text = renderable.to_text_with_min_severity(explain, width, min_severity);
            Ok(destyle_text(text, ascii, plain))
        }
        OutputFormat::GithubActions => {
            Ok(renderable.to_github_actions_with_min_severity(min_severity))
        }
    }
}

/// Reject an output destination that already exists as a directory. Without
/// this the write fails deep inside the rename with a generic filesystem
/// error that never mentions what the user actually needs to change.
fn ensure_not_a_directory(path: &Path) -> Result<()> {
    if path.is_dir() {
        anyhow::bail!(
            "Output path '{}' is a directory. Provide a file path instead, for example '{}'.",
            path.display(),
            path.join("report.json").display()
        );
    }
    Ok(())
}

struct AtomicWriteCleanup<'a> {
    active: bool,
    temp_path: &'a Path,
}

impl<'a> Drop for AtomicWriteCleanup<'a> {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(self.temp_path);
        }
    }
}

/// Reject an output path that resolves to the same file as an input, so a
/// command can never replace its own input build.
fn ensure_output_is_not_input(output: &Path, input: &Path) -> Result<()> {
    if output == Path::new("-") || input == Path::new("-") {
        return Ok(());
    }
    if let (Ok(out), Ok(inp)) = (std::fs::canonicalize(output), std::fs::canonicalize(input)) {
        if out == inp {
            anyhow::bail!(
                "Output path '{}' is the same file as the input '{}'. Choose a different --output path.",
                output.display(),
                input.display()
            );
        }
    }
    Ok(())
}

fn write_atomically(path: &Path, content: &[u8]) -> Result<()> {
    ensure_not_a_directory(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp_path = path.with_extension(format!(
        "{}.tmp",
        path.extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("tmp")
    ));

    let mut cleanup = AtomicWriteCleanup {
        active: true,
        temp_path: &temp_path,
    };

    std::fs::write(&temp_path, content)?;

    if let Ok(metadata) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&temp_path, metadata.permissions());
    }

    std::fs::rename(&temp_path, path)?;
    cleanup.active = false;

    Ok(())
}

fn emit_output(spec: &OutputSpec, content: &str) -> Result<()> {
    match &spec.path {
        Some(path) => {
            let mut formatted = content.trim_end_matches('\n').to_string();
            formatted.push('\n');
            write_atomically(path, formatted.as_bytes())
                .with_context(|| format!("Failed to write output file '{}'.", path.display()))?;
        }
        None => {
            println!("{content}");
        }
    }
    Ok(())
}

/// Set from the SIGTERM handler; polled by the watch loop at safe points
/// (between cycles, never mid-write) so shutdown never truncates a report or
/// the status file. `AtomicBool::store`/`load` are async-signal-safe, which
/// is why the handler does nothing else.
#[cfg(all(feature = "watch", unix))]
static WATCH_SIGTERM_RECEIVED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(all(feature = "watch", unix))]
extern "C" fn handle_watch_sigterm(_signum: libc::c_int) {
    WATCH_SIGTERM_RECEIVED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Install a SIGTERM handler that only records that a signal arrived,
/// overriding the default disposition (immediate termination, which could
/// otherwise cut off a report or status-file write that was in progress).
/// The watch loop itself decides when it is safe to actually stop.
#[cfg(all(feature = "watch", unix))]
fn install_watch_sigterm_handler() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_watch_sigterm as *const () as libc::sighandler_t,
        );
    }
}

#[cfg(all(feature = "watch", not(unix)))]
fn install_watch_sigterm_handler() {
    // SIGTERM is a POSIX signal; there is no equivalent to intercept here.
    // On these platforms watch mode still exits via Ctrl+C, or is stopped by
    // the OS/service manager's default kill behavior for the process.
}

#[cfg(all(feature = "watch", unix))]
fn watch_shutdown_requested() -> bool {
    WATCH_SIGTERM_RECEIVED.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(all(feature = "watch", not(unix)))]
fn watch_shutdown_requested() -> bool {
    false
}

/// Only create, modify and rename events are changes. Access events fire when
/// the comparison itself reads the inputs and must not trigger another run.
#[cfg(feature = "watch")]
fn watch_event_is_change(event: &notify::Event) -> bool {
    matches!(
        event.kind,
        notify::EventKind::Create(_) | notify::EventKind::Modify(_)
    )
}

/// Watch mode: monitor input files and re-run on changes.
#[cfg(feature = "watch")]
fn run_watch_mode(
    watch_paths: &[PathBuf],
    args: &Args,
    _outputs: &[OutputSpec],
    _suppressions: &SuppressionConfig,
    debounce_ms: u64,
    status_path: Option<&Path>,
    run_comparison: impl Fn(&dyn Fn(String)) -> Result<bool>,
) -> Result<()> {
    use notify::Watcher;
    use std::sync::mpsc;
    use std::time::Duration;

    install_watch_sigterm_handler();

    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |res| {
        if let Ok(event) = res {
            tx.send(event).ok();
        }
    })
    .map_err(|e| anyhow::anyhow!("Failed to create file watcher: {e}"))?;

    for path in watch_paths {
        watcher
            .watch(path, notify::RecursiveMode::NonRecursive)
            .unwrap_or_else(|e| {
                eprintln!("Warning: cannot watch {}: {e}", path.display());
            });
    }

    let log = DiagnosticLog::new(args, true);
    log.progress(format_args!(
        "\n👀 Watch mode active (debounce: {debounce_ms}ms). Waiting for file changes... (Ctrl+C or SIGTERM to stop)\n"
    ));

    let loop_result = (|| -> Result<()> {
        loop {
            if watch_shutdown_requested() {
                log.progress("\n🛑 SIGTERM received, shutting down watch mode...\n");
                return Ok(());
            }

            match rx.recv_timeout(Duration::from_millis(debounce_ms)) {
                Ok(event) => {
                    if !watch_event_is_change(&event) {
                        continue;
                    }
                    // Brief debounce window: wait for more events
                    loop {
                        match rx.recv_timeout(Duration::from_millis(50)) {
                            Ok(_) => {}
                            Err(mpsc::RecvTimeoutError::Timeout) => break,
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                return Err(anyhow::anyhow!("File watcher channel disconnected"));
                            }
                        }
                        if watch_shutdown_requested() {
                            break;
                        }
                    }

                    if watch_shutdown_requested() {
                        log.progress("\n🛑 SIGTERM received, shutting down watch mode...\n");
                        return Ok(());
                    }

                    // Check that watched files exist before re-running
                    let all_exist = watch_paths.iter().all(|p| p.exists());
                    if !all_exist {
                        eprintln!("⚠️  Watched file(s) missing, waiting for them to reappear...");
                        // Poll until files exist or timeout
                        let start = std::time::Instant::now();
                        let timeout = Duration::from_secs(30);
                        loop {
                            if watch_paths.iter().all(|p| p.exists()) {
                                break;
                            }
                            if watch_shutdown_requested() {
                                log.progress(
                                    "\n🛑 SIGTERM received, shutting down watch mode...\n",
                                );
                                return Ok(());
                            }
                            if start.elapsed() > timeout {
                                eprintln!("⚠️  Timed out waiting for files to reappear");
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }

                    // Clear the screen only for an interactive text run: escape
                    // codes would corrupt redirected output and machine formats.
                    if !args.quiet
                        && args.format.unwrap_or(OutputFormat::Text) == OutputFormat::Text
                        && std::io::stdout().is_terminal()
                    {
                        print!("\x1B[2J\x1B[H");
                    }

                    let progress = |line: String| log.progress(line);

                    log.progress("🔄 Change detected, re-running comparison...\n");

                    match run_comparison(&progress) {
                        Ok(safe) => {
                            if safe {
                                log.progress("\n✅ Comparison passed");
                            } else {
                                log.progress("\n❌ Comparison failed (breaking changes detected)");
                            }
                        }
                        Err(e) => {
                            eprintln!("\n⚠️  Error during comparison: {e:#}");
                        }
                    }

                    log.progress(format_args!(
                    "\n👀 Watch mode active (debounce: {debounce_ms}ms). Waiting for file changes... (Ctrl+C or SIGTERM to stop)\n"
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    // No event - if this is the first run, just continue
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(anyhow::anyhow!("File watcher channel disconnected"));
                }
            }
        }
    })();

    if let Some(path) = status_path {
        let mut status =
            soroban_upgrade_safeguard::watch_status::WatchStatus::starting(0).shutdown();
        // Keep the last cycle number and verdict from the document on disk, so
        // a supervisor reading the shutdown document can still see them.
        let previous = std::fs::read_to_string(path).ok().and_then(|text| {
            serde_json::from_str::<soroban_upgrade_safeguard::watch_status::WatchStatus>(&text).ok()
        });
        if let Some(previous) = previous {
            status.cycle = previous.cycle;
            status.is_safe = previous.is_safe;
        }
        if let Err(e) = status.write_to(path) {
            eprintln!(
                "Warning: failed to write watch status file {}: {e}",
                path.display()
            );
        }
    }

    loop_result
}

#[cfg(not(feature = "watch"))]
fn run_watch_mode(
    _watch_paths: &[PathBuf],
    _args: &Args,
    _outputs: &[OutputSpec],
    _suppressions: &SuppressionConfig,
    _debounce_ms: u64,
    _status_path: Option<&Path>,
    _run_comparison: impl Fn(&dyn Fn(String)) -> Result<bool>,
) -> Result<()> {
    eprintln!("Warning: --watch is not available in this build. Rebuild with the 'watch' feature enabled.");
    Ok(())
}

fn is_stdin_wasm_path(path: &Path) -> bool {
    path == Path::new("-")
}

/// Loads an `init` input: `-` reads one WASM from stdin, anything else is a
/// local path.
fn load_init_wasm(path: &Path) -> Result<loader::WasmModule> {
    if is_stdin_wasm_path(path) {
        let mut stdin = std::io::stdin().lock();
        return Ok(loader::load_wasm_from_stdin(&mut stdin)?);
    }
    Ok(loader::load_wasm(path)?)
}

/// Assert that the resolved baseline matches the digest pinned with
/// `--expected-wasm-hash`.
///
/// `actual` is [`loader::WasmModule::sha256`], which in RPC mode is the
/// on-chain contract code hash already verified against the instance entry.
/// Comparing against it turns "the endpoint answered" into "the endpoint
/// answered with the build I expected" — the difference a compromised or
/// merely misconfigured RPC endpoint turns on.
///
/// Matching is case-insensitive so a digest pasted from a block explorer in
/// upper case still matches. A malformed value is rejected as a configuration
/// error rather than reported as a mismatch: telling someone their deployment
/// is wrong when in fact their flag is wrong sends them to debug the wrong
/// thing, and on a security control that misdirection is the expensive kind.
fn verify_expected_wasm_hash(expected: &str, actual: &str, path: &str) -> Result<()> {
    let expected = expected.trim();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!(
            "--expected-wasm-hash must be a 64-character hex SHA-256 digest, but got \
             '{expected}' ({} characters)",
            expected.len(),
        );
    }
    if !expected.eq_ignore_ascii_case(actual) {
        anyhow::bail!(
            "Baseline hash mismatch for '{path}'\n  \
             expected: {expected}\n  \
             actual:   {actual}\n\
             The baseline is not the bytes you pinned, so this comparison would judge the \
             candidate against the wrong build."
        );
    }
    Ok(())
}

/// Loads a WASM input that may be `-` for stdin, a local file path, an
/// `https://…#sha256=<hex>` remote reference, or an
/// `oci://registry/repository@sha256:<hex>` reference.
///
/// This is the single dispatch point shared by the comparison positional
/// arguments, `extract`, and batch manifest entries, so every WASM input
/// position gets HTTPS and OCI support uniformly.
fn load_wasm_input(
    path: &Path,
    remote_config: &RemoteFetchConfig,
    oci_config: &OciFetchConfig,
    reject_symlinks: bool,
    progress: &dyn Fn(String),
) -> Result<loader::WasmModule> {
    if is_stdin_wasm_path(path) {
        let mut stdin = std::io::stdin().lock();
        return Ok(loader::load_wasm_from_stdin(&mut stdin)?);
    }
    if let Some(remote) =
        RemoteRef::parse(&path.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))?
    {
        let (module, artifact) = loader::load_wasm_from_url(&remote, remote_config)?;
        progress(format!(
            "🌐 Remote input: {} (sha256:{}, cache {}{})",
            artifact.final_url,
            artifact.sha256,
            artifact.cache_status,
            artifact
                .media_type
                .as_deref()
                .map(|m| format!(", {m}"))
                .unwrap_or_default()
        ));
        return Ok(module);
    }
    if let Some(reference) =
        OciReference::parse(&path.to_string_lossy()).map_err(|e| anyhow::anyhow!(e))?
    {
        let (module, artifact) = loader::load_wasm_from_oci(&reference, oci_config)?;
        progress(format!(
            "📦 OCI input: {}/{}@{} (manifest {}{}, cache {}, {})",
            artifact.registry,
            artifact.repository,
            artifact.layer_digest,
            artifact.manifest_digest,
            artifact
                .resolved_tag
                .as_deref()
                .map(|t| format!(", resolved from tag '{t}'"))
                .unwrap_or_default(),
            artifact.cache_status,
            artifact.media_type
        ));
        return Ok(module);
    }
    let module = loader::load_wasm_with_policy(path, reject_symlinks)?;
    if let Some(symlink) = &module.symlink {
        progress(format!(
            "🔗 Symlink input: {} -> {}",
            symlink.requested, symlink.resolved
        ));
    }
    Ok(module)
}

/// Look up a loaded WASM in the metadata cache and, on a miss, decode
/// it and store the result.
///
/// Every input kind takes part, including `https://` inputs, which are keyed by
/// the content hash of the verified download. The cache is advisory, so a
/// decode failure here is ignored; the analysis itself reports it with full
/// context.
fn use_metadata_cache(
    module: &loader::WasmModule,
    config: &soroban_upgrade_safeguard::metadata_cache::MetadataCacheConfig,
    stats: &mut soroban_upgrade_safeguard::metadata_cache::CacheStats,
) {
    let _ = soroban_upgrade_safeguard::metadata_cache::extract_with_cache(
        config,
        &module.sha256,
        &module.bytes,
        stats,
    );
}

/// One pair the batch loop is about to run, with the settings it runs under.
///
/// Manifest mode resolves these through [`manifest::resolve`]; directory-scan
/// mode builds them from the command line alone. Both feed the same loop, so
/// per-pair settings need no special-casing there.
struct BatchPair {
    name: String,
    /// Stable identifier for CI annotations and reruns. See
    /// [`manifest::ResolvedPair::id`]; directory-scan mode has no manifest to
    /// read an explicit one from, so it always falls back to `name`, the same
    /// deterministic rule manifest mode uses when `id` is omitted.
    id: String,
    /// Free-form grouping tags for filtering and review. See
    /// [`manifest::ResolvedPair::labels`]; always empty in directory-scan
    /// mode, which has no manifest to read them from.
    labels: Vec<String>,
    old: PathBuf,
    new: PathBuf,
    old_storage_schema: Option<PathBuf>,
    new_storage_schema: Option<PathBuf>,
    settings: manifest::ResolvedSettings,
}

impl From<manifest::ResolvedPair> for BatchPair {
    fn from(p: manifest::ResolvedPair) -> Self {
        Self {
            name: p.name,
            id: p.id,
            labels: p.labels,
            old: p.old,
            new: p.new,
            old_storage_schema: p.old_storage_schema,
            new_storage_schema: p.new_storage_schema,
            settings: p.settings,
        }
    }
}

struct ContractComparison<'a> {
    old_bytes: &'a [u8],
    old_path: &'a str,
    new_bytes: &'a [u8],
    new_path: &'a str,
    suppressions: &'a SuppressionConfig,
    explain: bool,
    strict: bool,
    no_timestamp: bool,
    empirical: bool,
    empirical_file: Option<&'a Path>,
    impact_graph: bool,
    contract_id: Option<&'a str>,
    rpc_url: Option<&'a str>,
    rpc_headers: &'a [String],
    rpc_allow_id_mismatch: bool,
    allow_http_local: bool,
    policy_bundle: Option<&'a soroban_upgrade_safeguard::policy_bundle::BundleProvenance>,
    lineage_store: Option<&'a soroban_upgrade_safeguard::lineage::LineageStore>,
    /// The contract's name, used to scope migrations declared with
    /// `contracts = [..]` in a config shared across several contracts.
    contract: Option<&'a str>,
    /// Spec areas that take part in the comparison.
    scope: diff::SpecScope,
    /// Deployment target to validate each build against.
    target: Option<&'a capability::TargetSelection>,
    /// How strictly to check the WASM section layout.
    canonical: canonical::CanonicalMode,
    /// Complexity budgets for the WASM code section. `None` skips profiling.
    complexity_budget:
        Option<&'a soroban_upgrade_safeguard::wasm_complexity::ComplexityBudgetConfig>,
}

struct PairStorageSchemas {
    old: soroban_upgrade_safeguard::StorageSchema,
    new: soroban_upgrade_safeguard::StorageSchema,
}

fn load_pair_storage_schemas(pair: &BatchPair) -> Result<Option<PairStorageSchemas>> {
    match (&pair.old_storage_schema, &pair.new_storage_schema) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => anyhow::bail!(
            "partial storage schema declaration for '{}': both old_storage_schema and new_storage_schema are required",
            pair.name
        ),
        (Some(old_path), Some(new_path)) => Ok(Some(PairStorageSchemas {
            old: load_storage_schema(old_path)?,
            new: load_storage_schema(new_path)?,
        })),
    }
}

fn load_storage_schema(path: &Path) -> Result<soroban_upgrade_safeguard::StorageSchema> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read storage schema '{}'", path.display()))?;
    let format = if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
    {
        soroban_upgrade_safeguard::SchemaFormat::Json
    } else {
        soroban_upgrade_safeguard::SchemaFormat::Toml
    };
    soroban_upgrade_safeguard::StorageSchema::from_str(&content, format)
        .map_err(|error| anyhow::anyhow!("{}: {}", path.display(), error))
}

fn compare_contracts(
    comparison: &ContractComparison<'_>,
    progress: &dyn Fn(String),
    log: &DiagnosticLog,
) -> Result<report::SafetyReport> {
    let ContractComparison {
        old_bytes,
        old_path,
        new_bytes,
        new_path,
        suppressions,
        explain,
        strict,
        no_timestamp,
        empirical,
        empirical_file,
        impact_graph,
        contract_id,
        rpc_url,
        rpc_headers,
        rpc_allow_id_mismatch,
        allow_http_local,
        policy_bundle,
        lineage_store,
        contract,
        scope,
        target,
        canonical,
        complexity_budget,
    } = comparison;
    // Layout check runs before any spec analysis. Strict fails on any anomaly,
    // compat only on structural ones; results are kept out of the findings.
    let mut canonical_reports = Vec::new();
    if *canonical != canonical::CanonicalMode::Off {
        for (label, bytes) in [("old", *old_bytes), ("new", *new_bytes)] {
            let layout = canonical::check_layout(label, bytes, *canonical);
            if !layout.passes() {
                let details = layout
                    .issues
                    .iter()
                    .map(|i| format!("  - [{}] {} (offset {})", i.rule, i.message, i.byte_offset))
                    .collect::<Vec<_>>()
                    .join("\n");
                anyhow::bail!(
                    "The {label} WASM layout is not canonical ({} mode):\n{details}",
                    layout.mode
                );
            }
            canonical_reports.push(layout);
        }
    }

    log.sections("Old", old_bytes);
    log.sections("New", new_bytes);
    let parse_start = std::time::Instant::now();
    let old_meta = parser::extract_metadata(old_bytes)?;
    let old_spec = spec::ContractSpec::from_entries(&old_meta.spec);
    log.diagnostic(
        1,
        format_args!(
            "Old: {} spec entries, {} host imports",
            old_meta.spec.len(),
            old_meta.host_imports.len()
        ),
    );
    log.timing("Parsing old contract", parse_start);
    progress(format!(
        "  {} {} ({} bytes)",
        "✅ Old:".green().bold(),
        old_path,
        old_bytes.len()
    ));
    progress(format!("     ├─ {}", old_spec.summary().dimmed()));
    progress(format!(
        "     └─ {}",
        format!("sha256: {}", loader::sha256_hex(old_bytes)).dimmed()
    ));

    let parse_start = std::time::Instant::now();
    let new_meta = parser::extract_metadata(new_bytes)?;
    let new_spec = spec::ContractSpec::from_entries(&new_meta.spec);
    log.diagnostic(
        1,
        format_args!(
            "New: {} spec entries, {} host imports",
            new_meta.spec.len(),
            new_meta.host_imports.len()
        ),
    );
    log.timing("Parsing new contract", parse_start);
    progress(format!(
        "  {} {} ({} bytes)",
        "✅ New:".green().bold(),
        new_path,
        new_bytes.len()
    ));
    progress(format!("     ├─ {}", new_spec.summary().dimmed()));
    progress(format!(
        "     └─ {}",
        format!("sha256: {}", loader::sha256_hex(new_bytes)).dimmed()
    ));

    progress(format!(
        "\n{}",
        "🔬 Analyzing structural compatibility...".cyan().bold()
    ));
    let compare_start = std::time::Instant::now();
    let mut diff_report = diff::compare(&old_spec, &new_spec);
    diff::compare_env_metadata(
        old_meta.env_meta.as_ref(),
        new_meta.env_meta.as_ref(),
        &mut diff_report,
    );
    diff::compare_host_imports(
        &old_meta.host_imports,
        &new_meta.host_imports,
        old_meta.env_meta.as_ref(),
        new_meta.env_meta.as_ref(),
        &mut diff_report,
    );
    diff::compare_runtime_surfaces(
        &old_meta.runtime_surface,
        &new_meta.runtime_surface,
        &mut diff_report,
    );
    diff_report.apply_scope(scope);
    diff_report.apply_scope(scope);
    log.diagnostic(
        1,
        format_args!(
            "Structural comparison: {} findings",
            diff_report.findings.len()
        ),
    );
    log.timing("Structural comparison", compare_start);

    let report_start = std::time::Instant::now();
    let mut report = report::SafetyReport::with_suppressions_with_specs(
        &diff_report,
        suppressions,
        *explain,
        *strict,
        &old_spec,
        &new_spec,
        *contract,
    )
    .with_interface_hashes(old_spec.interface_hash(), new_spec.interface_hash());

    report.no_timestamp = *no_timestamp;
    report.scope.exported_interface = true;
    report.scope.env_metadata = old_meta.env_meta.is_some() || new_meta.env_meta.is_some();
    report.scope.excluded_areas = scope.excluded().into_iter().map(String::from).collect();
    report.scope.canonical = canonical_reports;

    if let Some(target) = target {
        report = report.with_target_validation(capability::TargetValidation {
            target: (*target).clone(),
            builds: vec![
                capability::validate_build(
                    "old",
                    &old_meta.host_imports,
                    old_meta
                        .env_meta
                        .as_ref()
                        .and_then(parser::ContractEnvMeta::protocol_version),
                    target,
                ),
                capability::validate_build(
                    "new",
                    &new_meta.host_imports,
                    new_meta
                        .env_meta
                        .as_ref()
                        .and_then(parser::ContractEnvMeta::protocol_version),
                    target,
                ),
            ],
        });
    }

    if *impact_graph {
        let old_build = soroban_upgrade_safeguard::impact_graph::BuildIdentity::new(
            Some(loader::sha256_hex(old_bytes)),
            Some(old_spec.interface_hash().to_hex()),
        );
        let new_build = soroban_upgrade_safeguard::impact_graph::BuildIdentity::new(
            Some(loader::sha256_hex(new_bytes)),
            Some(new_spec.interface_hash().to_hex()),
        );
        report.impact_graph = Some(soroban_upgrade_safeguard::impact_graph::build_impact_graph(
            &old_spec,
            &new_spec,
            &diff_report.findings,
            suppressions,
            None,
            (old_build, new_build),
            &soroban_upgrade_safeguard::impact_graph::GraphLimits::default(),
        ));
    }

    // WASM complexity profiling — runs when a budget is configured.
    if let Some(budget) = complexity_budget {
        report.apply_complexity(old_bytes, new_bytes, budget);
    }

    let mut empirical_findings = Vec::new();
    let mut is_empirical = false;
    let mut snapshot_integrity: Option<
        soroban_upgrade_safeguard::snapshot_manifest::SnapshotIntegrityReport,
    > = None;

    if *empirical {
        is_empirical = true;
        let mut entries = Vec::new();

        if let Some(file_path) = empirical_file {
            progress(format!(
                "📖 Loading empirical storage entries from: {}",
                file_path.display()
            ));
            match soroban_upgrade_safeguard::empirical::load_empirical_snapshot(file_path) {
                Ok((loaded, manifest)) => {
                    progress(format!(
                        "✅ Loaded {} storage entries from file",
                        loaded.len()
                    ));

                    let expected = soroban_upgrade_safeguard::snapshot_manifest::ExpectedContext {
                        contract_id: contract_id.map(|s| s.to_string()),
                        code_hash: report.rpc_provenance.as_ref().map(|p| p.code_hash.clone()),
                        network: report.rpc_provenance.as_ref().map(|p| p.network.clone()),
                        ledger_sequence: report.rpc_provenance.as_ref().map(|p| p.ledger_sequence),
                    };
                    let integrity_report =
                        soroban_upgrade_safeguard::snapshot_manifest::verify_snapshot(
                            manifest.as_ref(),
                            &loaded,
                            &expected,
                        )
                        .map_err(|e| anyhow::anyhow!("Empirical validation error: {}", e))?;

                    if integrity_report.integrity
                        == soroban_upgrade_safeguard::snapshot_manifest::SnapshotIntegrity::Failed
                    {
                        progress("❌ Snapshot integrity manifest failed verification:".to_string());
                        for issue in &integrity_report.issues {
                            progress(format!("   - {issue}"));
                        }
                        return Err(anyhow::anyhow!(
                            "Empirical validation error: snapshot integrity manifest rejected ({} issue(s)): {}",
                            integrity_report.issues.len(),
                            integrity_report.issues.join("; ")
                        ));
                    }

                    if manifest.is_some() {
                        progress("✅ Snapshot integrity manifest verified".to_string());
                    } else {
                        progress(
                            "⚠️  Snapshot has no integrity manifest; coverage is unverified"
                                .to_string(),
                        );
                    }

                    snapshot_integrity = Some(integrity_report);
                    entries = loaded;
                }
                Err(e) => {
                    progress(format!("❌ Failed to load empirical storage file: {}", e));
                    return Err(anyhow::anyhow!("Empirical validation error: {}", e));
                }
            }
        } else if let (Some(cid), Some(rpc)) = (contract_id, rpc_url) {
            progress("🌐 Fetching contract instance storage from RPC...".to_string());
            match rpc_config(rpc, rpc_headers, *allow_http_local).and_then(|config| {
                let config = config.with_id_mismatch_allowed(*rpc_allow_id_mismatch);
                loader::fetch_instance_storage_from_rpc_with_provenance(cid, &config)
                    .map_err(|e| anyhow::anyhow!(e))
            }) {
                Ok((loaded, storage_provenance)) => {
                    if let Some(ref contract_provenance) = report.rpc_provenance {
                        if contract_provenance.ledger_sequence != storage_provenance.ledger_sequence
                        {
                            return Err(anyhow::anyhow!(soroban_upgrade_safeguard::error::Error::RpcSnapshotConsistency {
                                rpc_url: storage_provenance.rpc_endpoint,
                                details: format!("Empirical storage ledger {} does not match contract/code ledger {}", storage_provenance.ledger_sequence, contract_provenance.ledger_sequence),
                                attempts: 1,
                                observed_sequences: vec![contract_provenance.ledger_sequence, storage_provenance.ledger_sequence],
                            }));
                        }
                    }
                    progress(format!(
                        "✅ Fetched {} instance storage entries from RPC",
                        loaded.len()
                    ));
                    entries = loaded;
                    // Surface the sampled entry's durability (expiration) in
                    // the report even when contract/code provenance was
                    // never separately captured, without clobbering a
                    // code_hash the code-fetch path may have already set.
                    match report.rpc_provenance.as_mut() {
                        Some(existing) => {
                            existing.live_until_ledger_seq =
                                storage_provenance.live_until_ledger_seq;
                        }
                        None => {
                            report.rpc_provenance = Some(storage_provenance);
                        }
                    }
                }
                Err(e) => {
                    progress(format!(
                        "⚠️  Failed to fetch instance storage from RPC: {}",
                        e
                    ));
                    progress("Limits: Stellar RPC does not support wildcard ledger enumeration. Degrading gracefully.".to_string());
                }
            }
        } else {
            progress("⚠️  Empirical mode requested, but no local file (--empirical-file) or RPC source (--contract-id and --rpc-url) was provided.".to_string());
        }

        // Run empirical checks
        let structural_findings: Vec<diff::Finding> = diff_report.findings.clone();
        empirical_findings = soroban_upgrade_safeguard::empirical::run_empirical_check(
            &old_spec,
            &new_spec,
            &entries,
            &structural_findings,
        );
    }

    report.empirical = is_empirical;
    report.empirical_findings = empirical_findings;
    report.snapshot_integrity = snapshot_integrity;
    report.policy_bundle = policy_bundle.cloned();

    if report.empirical_findings.iter().any(|ef| !ef.is_success) {
        report.is_safe = false;
    }

    if let Some(store) = lineage_store {
        let lineage_report =
            soroban_upgrade_safeguard::lineage::validate_candidate_against_lineage(
                new_bytes,
                &new_spec,
                store,
                suppressions,
                *strict,
            )?;
        report.apply_lineage_report(&lineage_report, suppressions, *explain, *strict);
    }

    log.timing("Building safety report", report_start);
    Ok(report)
}

/// Render `err` together with its full `source()` chain, so nested detail —
/// like a `require_reason` policy violation, or the underlying TOML parser's
/// own complaint — is never swallowed behind a generic top-level message.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(s) = source {
        message.push_str(": ");
        message.push_str(&s.to_string());
        source = s.source();
    }
    message
}

/// Validate a suppression config in isolation and exit with a status that
/// reflects the outcome: `0` when the config is valid, `1` when it is malformed
/// or names a category the tool never emits. Requires no WASM inputs.
fn validate_suppression_config(path: &Path) -> Result<()> {
    println!("Validating suppression config: {}", path.display());

    let schema_check = soroban_upgrade_safeguard::config_schema::validate_config_file(path);

    // Parsing (and file-read) problems surface here as a clear, specific error.
    let config = match SuppressionConfig::load_from_path(path) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("{}", format!("❌ {}", error_chain(&e)).red().bold());
            if let Err(diags) = schema_check {
                for d in diags {
                    eprintln!("{}", format!("  {d}").red());
                }
            }
            std::process::exit(1);
        }
    };

    let schema_valid = match schema_check {
        Ok(()) => true,
        Err(diags) => {
            for d in diags {
                eprintln!("{}", format!("❌ {d}").red());
            }
            false
        }
    };

    println!("  Parsed {} rule(s).", config.rules.len());
    warn_unapplied_settings(path);

    let validation = config.validate();
    if schema_valid && validation.is_valid() {
        println!("{}", "✅ Config is valid.".green().bold());
        return Ok(());
    }

    for (rule_number, category) in &validation.unknown_categories {
        eprintln!(
            "{}",
            format!(
                "❌ Rule #{rule_number}: unknown category '{category}' — the tool never emits \
                 this category, so this rule can never match.",
            )
            .red()
        );
    }
    for error in &validation.errors {
        eprintln!("{}", format!("❌ {error}").red());
    }
    if !validation.unknown_categories.is_empty() {
        eprintln!(
            "{}",
            format!(
                "\n{} rule(s) name an unknown category. Fix the category name(s) above.",
                validation.unknown_categories.len()
            )
            .red()
            .bold()
        );
    }
    std::process::exit(1);
}

/// One resolved configuration value paired with the layer that produced it,
/// for `--show-config`. `source` is a short, stable label: `"cli"`, `"env"`,
/// `"config file"`, or `"default"`.
fn setting<T: serde::Serialize>(value: T, source: impl Into<String>) -> serde_json::Value {
    serde_json::json!({ "value": value, "source": source.into() })
}

/// `--show-config`: resolve configuration exactly as a normal run would (CLI
/// flags, environment variables, and the suppression config file) and print
/// every value together with the layer that decided it, then exit without
/// touching any WASM input.
///
/// RPC header *values* are never resolved here — only the environment
/// variable name that would supply them at run time — so a printed config
/// never leaks a secret even when redirected into a CI log.
fn run_show_config(args: &Args) -> Result<()> {
    let (suppressions, config_source) = load_suppressions(
        args.no_config,
        args.config.as_deref(),
        args.search_parent_config,
    )?;

    let mut root = serde_json::Map::new();

    root.insert(
        "config_file".to_string(),
        match &config_source {
            Some((path, source)) => setting(path.display().to_string(), source.to_string()),
            None => setting(serde_json::Value::Null, "default (none found)"),
        },
    );

    let mut output = serde_json::Map::new();
    output.insert(
        "format".to_string(),
        setting(
            args.format.unwrap_or(OutputFormat::Text).to_string(),
            if args.format.is_some() {
                "cli"
            } else {
                "default"
            },
        ),
    );
    output.insert(
        "explain".to_string(),
        setting(args.explain, if args.explain { "cli" } else { "default" }),
    );
    output.insert(
        "strict".to_string(),
        setting(args.strict, if args.strict { "cli" } else { "default" }),
    );
    let no_color_env = std::env::var_os("NO_COLOR").is_some();
    output.insert(
        "no_color".to_string(),
        setting(
            args.no_color || no_color_env,
            if args.no_color {
                "cli"
            } else if no_color_env {
                "env (NO_COLOR)"
            } else {
                "default"
            },
        ),
    );
    output.insert(
        "color".to_string(),
        setting(
            format!("{:?}", args.color.unwrap_or_default()).to_lowercase(),
            if args.color.is_some() {
                "cli"
            } else {
                "default"
            },
        ),
    );
    output.insert(
        "ascii".to_string(),
        setting(args.ascii, if args.ascii { "cli" } else { "default" }),
    );
    output.insert(
        "plain".to_string(),
        setting(args.plain, if args.plain { "cli" } else { "default" }),
    );
    output.insert(
        "width".to_string(),
        match args.width {
            Some(w) => setting(w, "cli"),
            None => setting(serde_json::Value::Null, "default (auto-detected)"),
        },
    );
    output.insert(
        "quiet".to_string(),
        setting(args.quiet, if args.quiet { "cli" } else { "default" }),
    );
    output.insert(
        "no_timestamp".to_string(),
        setting(
            args.no_timestamp,
            if args.no_timestamp { "cli" } else { "default" },
        ),
    );
    root.insert("output".to_string(), serde_json::Value::Object(output));

    let mut input = serde_json::Map::new();
    input.insert(
        "contract_id".to_string(),
        match &args.contract_id {
            Some(v) => setting(v.clone(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    input.insert(
        "rpc_url".to_string(),
        match &args.rpc_url {
            Some(v) => setting(v.clone(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    input.insert(
        "rpc_headers".to_string(),
        serde_json::Value::Array(
            args.rpc_headers
                .iter()
                .map(|spec| match spec.split_once('=') {
                    Some((name, env_var)) => {
                        serde_json::json!({ "name": name, "value_from_env": env_var, "value": "<redacted>" })
                    }
                    None => serde_json::json!({ "raw": spec }),
                })
                .collect(),
        ),
    );
    input.insert(
        "allow_http_local".to_string(),
        setting(
            args.allow_http_local,
            if args.allow_http_local {
                "cli"
            } else {
                "default"
            },
        ),
    );
    input.insert(
        "no_symlinks".to_string(),
        setting(
            args.no_symlinks,
            if args.no_symlinks { "cli" } else { "default" },
        ),
    );
    input.insert(
        "expected_wasm_hash".to_string(),
        match &args.expected_wasm_hash {
            Some(v) => setting(v.clone(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    input.insert(
        "interface_lockfile".to_string(),
        match &args.interface_lockfile {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    root.insert("input".to_string(), serde_json::Value::Object(input));

    let mut batch = serde_json::Map::new();
    batch.insert(
        "manifest".to_string(),
        match &args.manifest {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    batch.insert("max_pairs".to_string(), {
        let is_default = args.max_pairs == manifest::DEFAULT_MAX_PAIRS;
        setting(args.max_pairs, if is_default { "default" } else { "cli" })
    });
    batch.insert(
        "old_dir".to_string(),
        match &args.old_dir {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    batch.insert(
        "new_dir".to_string(),
        match &args.new_dir {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    batch.insert(
        "per_contract_output_dir".to_string(),
        match &args.per_contract_output_dir {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    batch.insert("per_contract_output_name_template".to_string(), {
        let is_default = args.per_contract_output_name_template == "{name}.{ext}";
        setting(
            args.per_contract_output_name_template.clone(),
            if is_default { "default" } else { "cli" },
        )
    });
    root.insert("batch".to_string(), serde_json::Value::Object(batch));

    let mut watch = serde_json::Map::new();
    watch.insert(
        "watch".to_string(),
        setting(args.watch, if args.watch { "cli" } else { "default" }),
    );
    watch.insert("watch_debounce_ms".to_string(), {
        let is_default = args.watch_debounce_ms == DEFAULT_WATCH_DEBOUNCE_MS;
        setting(
            args.watch_debounce_ms,
            if is_default { "default" } else { "cli" },
        )
    });
    watch.insert(
        "watch_status_file".to_string(),
        match &args.watch_status_file {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    root.insert("watch".to_string(), serde_json::Value::Object(watch));

    let mut remote = serde_json::Map::new();
    remote.insert("max_bytes".to_string(), {
        let is_default = args.remote_max_bytes == remote::DEFAULT_MAX_BYTES;
        setting(
            args.remote_max_bytes,
            if is_default { "default" } else { "cli" },
        )
    });
    remote.insert("timeout_secs".to_string(), {
        let is_default = args.remote_timeout_secs == remote::DEFAULT_TIMEOUT_SECS;
        setting(
            args.remote_timeout_secs,
            if is_default { "default" } else { "cli" },
        )
    });
    remote.insert("max_redirects".to_string(), {
        let is_default = args.remote_max_redirects == remote::DEFAULT_MAX_REDIRECTS;
        setting(
            args.remote_max_redirects,
            if is_default { "default" } else { "cli" },
        )
    });
    let remote_cache_env = std::env::var_os(remote::CACHE_DIR_ENV_VAR);
    remote.insert(
        "cache_dir".to_string(),
        match &args.remote_cache_dir {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(
                remote::default_cache_dir().display().to_string(),
                if remote_cache_env.is_some() {
                    "env (SOROBAN_SAFEGUARD_REMOTE_CACHE)"
                } else {
                    "default"
                },
            ),
        },
    );
    remote.insert(
        "no_cache".to_string(),
        setting(
            args.no_remote_cache,
            if args.no_remote_cache {
                "cli"
            } else {
                "default"
            },
        ),
    );
    root.insert(
        "remote_fetch".to_string(),
        serde_json::Value::Object(remote),
    );

    let mut oci_section = serde_json::Map::new();
    oci_section.insert("max_bytes".to_string(), {
        let is_default = args.oci_max_bytes == oci::DEFAULT_MAX_BYTES;
        setting(
            args.oci_max_bytes,
            if is_default { "default" } else { "cli" },
        )
    });
    oci_section.insert("timeout_secs".to_string(), {
        let is_default = args.oci_timeout_secs == oci::DEFAULT_TIMEOUT_SECS;
        setting(
            args.oci_timeout_secs,
            if is_default { "default" } else { "cli" },
        )
    });
    let oci_cache_env = std::env::var_os(oci::CACHE_DIR_ENV_VAR);
    oci_section.insert(
        "cache_dir".to_string(),
        match &args.oci_cache_dir {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(
                oci::default_cache_dir().display().to_string(),
                if oci_cache_env.is_some() {
                    "env (SOROBAN_SAFEGUARD_OCI_CACHE)"
                } else {
                    "default"
                },
            ),
        },
    );
    oci_section.insert(
        "no_cache".to_string(),
        setting(
            args.no_oci_cache,
            if args.no_oci_cache { "cli" } else { "default" },
        ),
    );
    oci_section.insert(
        "allow_tags".to_string(),
        setting(
            args.allow_oci_tags,
            if args.allow_oci_tags {
                "cli"
            } else {
                "default"
            },
        ),
    );
    root.insert(
        "oci_fetch".to_string(),
        serde_json::Value::Object(oci_section),
    );

    let mut metadata_section = serde_json::Map::new();
    let metadata_cache_env =
        std::env::var_os(soroban_upgrade_safeguard::metadata_cache::CACHE_DIR_ENV_VAR);
    metadata_section.insert(
        "cache_dir".to_string(),
        match &args.metadata_cache_dir {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(
                soroban_upgrade_safeguard::metadata_cache::default_cache_dir()
                    .display()
                    .to_string(),
                if metadata_cache_env.is_some() {
                    "env (SOROBAN_SAFEGUARD_METADATA_CACHE)"
                } else {
                    "default"
                },
            ),
        },
    );
    metadata_section.insert(
        "no_cache".to_string(),
        setting(
            args.no_metadata_cache,
            if args.no_metadata_cache {
                "cli"
            } else {
                "default"
            },
        ),
    );
    root.insert(
        "metadata_cache".to_string(),
        serde_json::Value::Object(metadata_section),
    );

    let mut lineage = serde_json::Map::new();
    lineage.insert(
        "lineage_store".to_string(),
        match &args.lineage_store {
            Some(v) => setting(v.display().to_string(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    lineage.insert(
        "record_version".to_string(),
        match &args.record_version {
            Some(v) => setting(v.clone(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    lineage.insert(
        "retire_version".to_string(),
        match &args.retire_version {
            Some(v) => setting(v.clone(), "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    lineage.insert(
        "max_live_versions".to_string(),
        match args.max_live_versions {
            Some(v) => setting(v, "cli"),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    root.insert("lineage".to_string(), serde_json::Value::Object(lineage));

    // Values sourced from the suppression config file. When no file was
    // loaded these all report the built-in default, matching a fresh
    // `SuppressionConfig::default()`.
    let from_file = config_source.is_some();
    let mut suppression = serde_json::Map::new();
    suppression.insert(
        "max_suppressions".to_string(),
        match suppressions.max_suppressions {
            Some(v) => setting(v, if from_file { "config file" } else { "default" }),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    suppression.insert(
        "allow_targetless".to_string(),
        match suppressions.allow_targetless {
            Some(v) => setting(v, if from_file { "config file" } else { "default" }),
            None => setting(serde_json::Value::Null, "default"),
        },
    );
    suppression.insert(
        "rule_count".to_string(),
        setting(
            suppressions.rules.len(),
            if from_file { "config file" } else { "default" },
        ),
    );
    let policy = suppressions.policy();
    let mut gating = serde_json::Map::new();
    let default_policy = soroban_upgrade_safeguard::suppression::PolicyConfig::default();
    macro_rules! gate_setting {
        ($field:ident) => {
            gating.insert(
                stringify!($field).to_string(),
                setting(
                    policy.$field,
                    if from_file && policy.$field != default_policy.$field {
                        "config file"
                    } else {
                        "default"
                    },
                ),
            );
        };
    }
    gate_setting!(gate_storage_layout);
    gate_setting!(gate_call_abi);
    gate_setting!(gate_event_indexer);
    gate_setting!(gate_source_level);
    gate_setting!(gate_runtime_surface);
    suppression.insert("gating".to_string(), serde_json::Value::Object(gating));
    root.insert(
        "suppression_policy".to_string(),
        serde_json::Value::Object(suppression),
    );

    let report = serde_json::Value::Object(root);

    let format = args.format.unwrap_or(OutputFormat::Text);
    if format == OutputFormat::Json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_resolved_config_text(&report, ""));
    }
    Ok(())
}

/// Flatten a `--show-config` JSON tree of `{"value": ..., "source": ...}`
/// leaves into `dotted.path = value  (source)` text lines.
fn render_resolved_config_text(value: &serde_json::Value, prefix: &str) -> String {
    let mut out = String::new();
    match value {
        serde_json::Value::Object(map)
            if map.len() == 2 && map.contains_key("value") && map.contains_key("source") =>
        {
            let source = map["source"].as_str().unwrap_or("?");
            let rendered = match &map["value"] {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Null => "<none>".to_string(),
                other => other.to_string(),
            };
            out.push_str(&format!("{prefix} = {rendered}  ({source})\n"));
        }
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                let child_prefix = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                out.push_str(&render_resolved_config_text(child, &child_prefix));
            }
        }
        serde_json::Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                out.push_str(&render_resolved_config_text(
                    item,
                    &format!("{prefix}[{i}]"),
                ));
            }
        }
        other => {
            out.push_str(&format!("{prefix} = {other}\n"));
        }
    }
    out
}

/// The command-line layer of the manifest precedence chain.
///
/// The implicit `.safeguard.toml` lookup is passed as `default_config` rather
/// than resolved here, so it lands at the built-in level of the chain and any
/// manifest naming a config outranks it.
fn cli_settings(args: &Args) -> Result<manifest::CliSettings> {
    let env_config = std::env::var_os(CONFIG_PATH_ENV_VAR).map(PathBuf::from);
    let default_config = (!args.no_config && args.config.is_none() && env_config.is_none())
        .then(|| PathBuf::from(DEFAULT_CONFIG_FILE))
        .filter(|path| path.exists());
    // Only searched once nothing more specific already resolved a path —
    // same reasoning as `default_config`, one tier further out.
    let ancestor_config = if default_config.is_none() {
        resolve_ancestor_config(!args.no_config && args.search_parent_config)?
    } else {
        None
    };

    Ok(manifest::CliSettings {
        config: args.config.clone(),
        env_config,
        default_config,
        ancestor_config,
        no_config: args.no_config,
        strict: args.strict,
        explain: args.explain,
        ascii: args.ascii,
        no_timestamp: args.no_timestamp,
        max_pairs: args.max_pairs,
    })
}

/// Load the suppression config a pair runs under, caching by resolved path so
/// twenty pairs sharing one config parse it once, then fold the pair's `[policy]`
/// overrides onto it.
fn suppressions_for_pair(
    settings: &manifest::ResolvedSettings,
    cache: &mut std::collections::HashMap<PathBuf, SuppressionConfig>,
) -> Result<SuppressionConfig> {
    let base = match settings.config.value.as_ref() {
        Some(path) => match cache.get(path) {
            Some(cached) => cached.clone(),
            None => {
                let loaded = SuppressionConfig::load_from_path(path).with_context(|| {
                    format!(
                        "Failed to load the suppression config '{}' named by the manifest \
                         (origin: {})",
                        path.display(),
                        settings.config.origin
                    )
                })?;
                cache.insert(path.to_path_buf(), loaded.clone());
                loaded
            }
        },
        None => SuppressionConfig::default(),
    };
    Ok(settings.apply_policy(base))
}

struct GapContract {
    name: String,
    old_path: PathBuf,
}

/// A `.wasm` file present in the new directory with no counterpart in the old
/// one.
///
/// This is deliberately *not* a [`GapContract`]. An old-only artifact is a
/// contract that disappeared, which is a breaking change and becomes a Critical
/// finding. A new-only artifact has nothing to be compared against, so it
/// cannot produce a verdict at all — but it is just as likely to be a rename
/// applied to one side only as it is a genuinely new contract, and the tool
/// cannot tell which from the file alone. Reporting it as a warning is what
/// keeps a one-sided rename from shipping as a contract nobody checked.
struct NewOnlyContract {
    name: String,
    new_path: PathBuf,
}

/// Which scanned directory an artifact was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ScanSide {
    Old,
    New,
}

impl ScanSide {
    /// Lowercase name for report lines, matching the `--old-dir`/`--new-dir`
    /// flag names rather than a phrase a reader has to translate.
    fn label(self) -> &'static str {
        match self {
            ScanSide::Old => "old",
            ScanSide::New => "new",
        }
    }
}

/// A `.wasm` artifact that an `--exclude` pattern kept out of a directory scan.
///
/// Recorded rather than dropped so the run can account for every artifact it
/// found: a file the user asked to skip and a file the scan never saw look
/// identical in a report that only lists what was compared, and the first is a
/// decision someone made while the second is a gap in what was checked.
///
/// One entry per side. The two directories are swept independently and either
/// sweep could have dropped the artifact on its own, so an artifact present in
/// both is two entries — naming the side is what tells a reader whether a
/// pattern was meant to cover both.
struct SkippedFile {
    side: ScanSide,
    /// The artifact's path relative to the scanned directory — the exact string
    /// the matching pattern was tested against, so the report shows the pattern
    /// failing to match precisely what the user sees in their own tree.
    relative_path: String,
    /// The first `--exclude` pattern that matched, so a pattern that
    /// over-matched is traceable to its own flag rather than to "an exclude".
    pattern: String,
    /// Absolute path, for the same reason new-only artifacts print one: the
    /// report is read after the fact, away from the working directory.
    path: PathBuf,
}

/// Is this directory entry a `.wasm` artifact a scan should consider?
///
/// Both sweeps test this identically, so the two can never disagree about
/// which files are candidates. `--exclude` is applied *after* this test, so
/// candidacy and exclusion stay separate decisions and an excluded file is
/// still known to have been a `.wasm` file — which is what makes reporting it
/// as skipped honest rather than speculative.
fn is_wasm_artifact(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("wasm"))
}

/// Does `pattern` match `text` under the `--exclude` glob dialect?
///
/// `*` stands for any run of characters except `/`, `**` for any run including
/// `/`, and `?` for exactly one character other than `/`. Every other character
/// matches only itself, so a pattern containing regex or shell syntax is
/// literal rather than silently reinterpreted. Matching is case-sensitive over
/// the path as the filesystem spelled it.
///
/// Written out rather than pulled from a crate: patterns match the paths of
/// scanned artifacts relative to their root, and the dialect above is complete.
fn glob_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    glob_match_from(&pattern, &text, &mut std::collections::HashSet::new())
}

/// Whether the pattern suffix matches the whole remaining text.
///
/// Recursing past a wildcard means the same suffix is retried at every offset
/// it can consume, which is exponential for a pattern like `*a*a*a*a*b` against
/// a long non-matching string. `seen` memoizes the (suffix, remainder) pairs
/// already reached, which is sound because this is a pure function of those
/// two: a pair that matched would have returned `true` out of every frame on the
/// way, so a repeated pair is always one already known not to match.
fn glob_match_from(
    pattern: &[char],
    text: &[char],
    seen: &mut std::collections::HashSet<(usize, usize)>,
) -> bool {
    if !seen.insert((pattern.len(), text.len())) {
        return false;
    }

    let Some(&first) = pattern.first() else {
        return text.is_empty();
    };

    match first {
        '*' => {
            if pattern.get(1) == Some(&'*') {
                if pattern.get(2) == Some(&'/') {
                    // `**/` is "zero or more directory levels", which has to
                    // include the zero case or `**/token.wasm` would only ever
                    // match a file nested at least one level down — the
                    // opposite of what a user writing it against a flat scan
                    // means. So try the remainder against the text as it
                    // stands, then again past each separator in turn: a deep
                    // path has to be reachable by skipping more than one
                    // level, so the positions are walked rather than the single
                    // next component being handed back to the matcher.
                    let rest = &pattern[3..];
                    if glob_match_from(rest, text, seen) {
                        return true;
                    }
                    let mut end = 0;
                    while let Some(slash) = text[end..].iter().position(|&c| c == '/') {
                        end += slash + 1;
                        if glob_match_from(rest, &text[end..], seen) {
                            return true;
                        }
                    }
                    return false;
                }
                // A bare `**` spans separators and may stand for nothing at all,
                // so the remainder after it has to be offered every suffix of
                // the text rather than only the text one character in.
                let rest = &pattern[2..];
                let mut end = 0;
                loop {
                    if glob_match_from(rest, &text[end..], seen) {
                        return true;
                    }
                    match text.get(end) {
                        Some(_) => end += 1,
                        None => return false,
                    }
                }
            }
            // A lone `*` stops at a separator, so `*/token.wasm` selects one
            // level rather than swallowing a whole subtree. It still consumes a
            // variable number of characters, so each shorter remainder is tried
            // in turn until a separator or the end of the text ends the run.
            let rest = &pattern[1..];
            let mut end = 0;
            loop {
                if glob_match_from(rest, &text[end..], seen) {
                    return true;
                }
                match text.get(end) {
                    Some(&c) if c != '/' => end += 1,
                    _ => return false,
                }
            }
        }
        '?' => match text.split_first() {
            Some((head, tail)) => *head != '/' && glob_match_from(&pattern[1..], tail, seen),
            None => false,
        },
        literal => match text.split_first() {
            Some((head, tail)) => *head == literal && glob_match_from(&pattern[1..], tail, seen),
            None => false,
        },
    }
}

/// The first `--exclude` pattern that excludes `path`, or `None` if it is kept.
///
/// Tested against the path relative to the directory being scanned so a pattern
/// reads the way the tree is laid out instead of depending on where the run was
/// launched from. A path that does not sit under `root` falls back to its own
/// final component rather than being reported as matching everything, so a
/// surprising path can never exclude an artifact by accident.
fn excluded_by<'a>(path: &Path, root: &Path, patterns: &'a [String]) -> Option<&'a str> {
    if patterns.is_empty() {
        return None;
    }
    let relative = relative_scan_path(path, root);
    patterns
        .iter()
        .find(|pattern| glob_matches(pattern, &relative))
        .map(String::as_str)
}

/// `path` relative to the directory being scanned, with `/` separators
/// whatever the platform, so a pattern means the same thing everywhere. Falls
/// back to the file name whenever stripping leaves nothing usable — an empty
/// string or a still-absolute one — which keeps the value safe to hand a
/// pattern that matches everything.
fn relative_scan_path(path: &Path, root: &Path) -> String {
    let relative = path.strip_prefix(root).unwrap_or(path);
    let text = relative.to_string_lossy().replace('\\', "/");
    if text.is_empty() || text.starts_with('/') {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or(text)
    } else {
        text
    }
}

/// A trailing sentence naming the `--exclude` patterns in force, or nothing at
/// all when there are none.
///
/// Appended to the "found nothing to compare" diagnostics. A pattern that
/// matches everything leaves the scan legitimately empty, and the error would
/// otherwise send the reader looking for missing build artifacts that are
/// sitting right there on disk.
fn exclude_hint(exclude: &[String]) -> String {
    if exclude.is_empty() {
        return String::new();
    }
    let patterns = exclude
        .iter()
        .map(|pattern| format!("'{pattern}'"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("\n  Every .wasm artifact present was excluded by: {patterns}")
}

#[cfg(test)]
mod exclude_glob_tests {
    use super::*;

    #[test]
    fn a_star_spans_any_run_except_a_separator() {
        assert!(glob_matches("*.wasm", "token.wasm"));
        assert!(glob_matches("tok*asm", "token.wasm"));
        assert!(glob_matches("*.wasm", "a-rather-long-contract-name.wasm"));
        // The separator is what a lone `*` refuses to cross, so this must not
        // match: a pattern that quietly ignored it would exclude whole
        // subtrees the user never named.
        assert!(!glob_matches("*.wasm", "nested/token.wasm"));
    }

    #[test]
    fn a_double_star_spans_separators_and_may_stand_for_nothing() {
        assert!(glob_matches("**/*.wasm", "token.wasm"));
        assert!(glob_matches("**/*.wasm", "nested/token.wasm"));
        assert!(glob_matches("**/*.wasm", "deeply/nested/token.wasm"));
        assert!(glob_matches("nested/**", "nested/token.wasm"));
        assert!(glob_matches("nested/**", "nested/"));
        // Only the pattern side is allowed to be empty; the path still has to
        // have something in it.
        assert!(!glob_matches("**/*.wasm", "nested/token.wasm.bak"));
    }

    #[test]
    fn a_question_mark_matches_exactly_one_non_separator_character() {
        assert!(glob_matches("token?.wasm", "token1.wasm"));
        assert!(!glob_matches("token?.wasm", "token.wasm"));
        assert!(!glob_matches("token?.wasm", "token12.wasm"));
        assert!(!glob_matches("token?.wasm", "nested/token1.wasm"));
    }

    #[test]
    fn a_pattern_with_no_wildcards_is_an_exact_comparison() {
        assert!(glob_matches("token.wasm", "token.wasm"));
        assert!(!glob_matches("token.wasm", "Token.wasm"));
        assert!(!glob_matches("token.wasm", "token.wasm.bak"));
    }

    #[test]
    fn an_empty_pattern_matches_only_an_empty_path() {
        // A stray `--exclude ""` must not behave like a match-everything
        // wildcard and silently drop the whole scan.
        assert!(glob_matches("", ""));
        assert!(!glob_matches("", "token.wasm"));
    }

    #[test]
    fn excluded_by_reports_the_first_pattern_that_matched() {
        let root = Path::new("/builds/old");
        let patterns = vec![
            "vendor/**".to_string(),
            "*.wasm".to_string(),
            "never-matches".to_string(),
        ];
        assert_eq!(
            excluded_by(Path::new("/builds/old/token.wasm"), root, &patterns),
            Some("*.wasm")
        );
        // The leading `vendor/**` is tried first, so it is the one reported.
        assert_eq!(
            excluded_by(Path::new("/builds/old/vendor/token.wasm"), root, &patterns),
            Some("vendor/**")
        );
        assert_eq!(
            excluded_by(Path::new("/builds/old/notes.txt"), root, &patterns),
            None
        );
    }

    #[test]
    fn no_patterns_means_nothing_is_excluded() {
        assert_eq!(
            excluded_by(Path::new("/builds/a.wasm"), Path::new("/builds"), &[]),
            None
        );
    }

    #[test]
    fn a_path_outside_the_scan_root_is_matched_on_its_own_name() {
        // A path that is somehow not under `root` must be reduced to a bare
        // name rather than handed to the matcher still absolute: an absolute
        // path would let a pattern with a leading separator exclude a file the
        // user never named, and an empty one would let `--exclude ""` swallow
        // it. A plain catch-all still matches, which is what a user writing
        // `**` asked for.
        let root = Path::new("/builds/old");
        let strayed = Path::new("/somewhere/else/token.wasm");
        assert_eq!(relative_scan_path(strayed, root), "token.wasm");
        assert_eq!(excluded_by(strayed, root, &["**".to_string()]), Some("**"));
        assert_eq!(excluded_by(strayed, root, &["/**".to_string()]), None);
        assert_eq!(excluded_by(strayed, root, &["**/".to_string()]), None);
    }

    #[test]
    fn exclude_hint_names_every_pattern_in_force() {
        assert_eq!(exclude_hint(&[]), "");
        let hint = exclude_hint(&["*.wasm".to_string(), "vendor/**".to_string()]);
        assert!(hint.contains("'*.wasm'"), "{hint}");
        assert!(hint.contains("'vendor/**'"), "{hint}");
    }
}

/// Everything one `--old-dir`/`--new-dir` sweep found.
///
/// A struct rather than a four-tuple: the four lists are four different
/// verdicts about a file — compared, vanished, added, or deliberately left out —
/// and naming them at the call site is worth more than the brevity. Each list
/// is disjoint, so the counts add up to the number of `.wasm` artifacts
/// discovered, and a file appears in at most one of `gaps` and `new_only`.
struct ScannedArtifacts {
    /// Artifacts whose name matched on both sides.
    pairs: Vec<BatchPair>,
    /// Present in the old directory only — a Critical finding, not a skip.
    gaps: Vec<GapContract>,
    /// Present in the new directory only — a warning, never a pair.
    new_only: Vec<NewOnlyContract>,
    /// Present but matched by an `--exclude` pattern.
    skipped: Vec<SkippedFile>,
}

fn collect_wasm_artifacts(root: &Path) -> Result<Vec<PathBuf>> {
    let mut pending = vec![root.to_path_buf()];
    let mut artifacts = Vec::new();
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            let path = entry.path();
            // Do not descend through directory symlinks.
            if entry.file_type()?.is_dir() {
                pending.push(path);
            } else if is_wasm_artifact(&path) {
                artifacts.push(path);
            }
        }
    }
    artifacts.sort();
    Ok(artifacts)
}

fn scan_contract_name(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .with_extension("")
        .to_string_lossy()
        .replace('\\', "/")
}

fn scan_directories(
    old_dir: &Path,
    new_dir: &Path,
    settings: &manifest::ResolvedSettings,
    exclude: &[String],
) -> Result<ScannedArtifacts> {
    if !old_dir.is_dir() {
        anyhow::bail!("Old directory '{}' is not a directory", old_dir.display());
    }
    if !new_dir.is_dir() {
        anyhow::bail!("New directory '{}' is not a directory", new_dir.display());
    }

    let mut pairs = Vec::new();
    let mut gaps = Vec::new();
    let mut skipped = Vec::new();
    for path in collect_wasm_artifacts(old_dir)? {
        if let Some(pattern) = excluded_by(&path, old_dir, exclude) {
            skipped.push(SkippedFile {
                side: ScanSide::Old,
                relative_path: relative_scan_path(&path, old_dir),
                pattern: pattern.to_string(),
                path,
            });
            continue;
        }
        {
            let relative = path.strip_prefix(old_dir)?;
            let new_path = new_dir.join(relative);
            let name = scan_contract_name(&path, old_dir);
            if new_path.is_file() {
                // Reject self-comparison in directory scan mode too
                use crate::manifest::canonical_identity;
                if canonical_identity(&path) == canonical_identity(&new_path) {
                    anyhow::bail!(
                        "Directory scan attempted to compare a file with itself.\n  \
                         file: {}\n  old-dir: {}\n  new-dir: {}\n\
                         A comparison requires two distinct build inputs (old and new).",
                        path.display(),
                        old_dir.display(),
                        new_dir.display()
                    );
                }
                pairs.push(BatchPair {
                    name: name.clone(),
                    id: name,
                    labels: Vec::new(),
                    old: path,
                    new: new_path,
                    old_storage_schema: None,
                    new_storage_schema: None,
                    settings: settings.clone(),
                });
            } else {
                gaps.push(GapContract {
                    name,
                    old_path: path,
                });
            }
        }
    }

    // The reverse sweep: new-side artifacts the old-side loop never looked at.
    // The match test mirrors that loop exactly — a pair is formed when the same
    // relative path exists as a file on both sides — so the two views can never
    // disagree about what counts as matched. `--exclude` is applied here on the
    // same terms, and before the match test, so an excluded artifact is
    // accounted for as skipped rather than escaping through either the matched
    // branch or the new-only list.
    let mut new_only = Vec::new();
    for path in collect_wasm_artifacts(new_dir)? {
        if let Some(pattern) = excluded_by(&path, new_dir, exclude) {
            skipped.push(SkippedFile {
                side: ScanSide::New,
                relative_path: relative_scan_path(&path, new_dir),
                pattern: pattern.to_string(),
                path,
            });
            continue;
        }
        let relative = path.strip_prefix(new_dir)?;
        if old_dir.join(relative).is_file() {
            continue;
        }
        let name = scan_contract_name(&path, new_dir);
        new_only.push(NewOnlyContract {
            name,
            new_path: path,
        });
    }

    // `read_dir` yields entries in unspecified order; sort so the warning reads
    // the same way on every run and in every CI log.
    new_only.sort_by(|a, b| a.name.cmp(&b.name));
    // Same reason, and this list is read as a record of what was left out: an
    // unordered one would make two runs over the same tree disagree.
    skipped.sort_by(|a, b| {
        (a.relative_path.as_str(), a.side).cmp(&(b.relative_path.as_str(), b.side))
    });

    let hint = exclude_hint(exclude);
    if pairs.is_empty() && gaps.is_empty() {
        if new_only.is_empty() {
            // Both directories contain no WASM files. Check if directories are truly empty
            // or just contain no WASM artifacts, for a better diagnostic.
            let old_has_files = std::fs::read_dir(old_dir)?.next().is_some();
            let new_has_files = std::fs::read_dir(new_dir)?.next().is_some();

            if !old_has_files && !new_has_files {
                anyhow::bail!(
                    "Both batch directories are empty.\n  \
                     old-dir: {}\n  \
                     new-dir: {}\n\
                     No .wasm files found in batch directories.\n\
                     Directory scan requires .wasm artifacts. Check that the directories contain built contract files.{}",
                    old_dir.display(),
                    new_dir.display(),
                    hint
                );
            } else {
                anyhow::bail!(
                    "No .wasm files found in batch directories.\n  \
                     old-dir: {}\n  \
                     new-dir: {}\n\
                     Directory scan requires .wasm artifacts. Check that the directories contain built contract files.{}",
                    old_dir.display(),
                    new_dir.display(),
                    hint
                );
            }
        }
        // Every artifact sits on the new side only. Bailing with just "no files
        // in the old directory" would describe the symptom; reversed directory
        // arguments are by far the likeliest cause, so name it.
        anyhow::bail!(
            "No .wasm files found in '{}', but '{}' contains {} .wasm file(s). \
             Directory mode only compares files that share a name in both \
             directories — check that --old-dir and --new-dir are not reversed.{}",
            old_dir.display(),
            new_dir.display(),
            new_only.len(),
            hint,
        );
    }

    Ok(ScannedArtifacts {
        pairs,
        gaps,
        new_only,
        skipped,
    })
}

fn write_report_file(
    output_dir: &Path,
    contract_name: &str,
    pair_id: &str,
    template: &str,
    format: OutputFormat,
    content: &str,
) -> Result<()> {
    let ext = match format {
        OutputFormat::Json => "json",
        OutputFormat::Markdown => "md",
        OutputFormat::Text => "txt",
        OutputFormat::GithubActions => "txt",
    };
    let filename = evaluate_template(template, contract_name, pair_id, ext)?;
    let output_path = output_dir.join(filename);
    let mut formatted = content.trim_end_matches('\n').to_string();
    formatted.push('\n');
    write_atomically(&output_path, formatted.as_bytes())
        .with_context(|| format!("Failed to write output file '{}'.", output_path.display()))?;
    Ok(())
}

fn validate_template(template: &str) -> Result<()> {
    if template.contains('/') || template.contains('\\') {
        anyhow::bail!("Template cannot contain path separators: '{}'", template);
    }

    let mut chars = template.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '{' {
            let mut placeholder = String::new();
            let mut closed = false;
            while let Some(&next_ch) = chars.peek() {
                if next_ch == '}' {
                    chars.next();
                    closed = true;
                    break;
                } else {
                    placeholder.push(chars.next().unwrap());
                }
            }
            if !closed {
                anyhow::bail!("Unclosed placeholder in template: '{}'", template);
            }
            match placeholder.as_str() {
                "name" | "id" | "ext" => {}
                _ => anyhow::bail!("Unknown placeholder '{{{}}}' in template. Supported placeholders are: {{name}}, {{id}}, {{ext}}", placeholder),
            }
        } else if ch == '}' {
            anyhow::bail!("Unmatched closing brace in template: '{}'", template);
        }
    }

    let mocked = evaluate_template(template, "mock-name", "mock-id", "txt")?;
    if mocked.is_empty() || mocked == "." || mocked == ".." {
        anyhow::bail!(
            "Template '{}' resolves to an invalid empty or dot-only filename",
            template
        );
    }

    Ok(())
}

fn evaluate_template(template: &str, name: &str, id: &str, ext: &str) -> Result<String> {
    let name_sanitized = sanitize_component(name);
    let id_sanitized = sanitize_component(id);
    let ext_sanitized = sanitize_component(ext);

    if name_sanitized.is_empty() {
        anyhow::bail!("Contract name is empty");
    }
    if id_sanitized.is_empty() {
        anyhow::bail!("Pair identity is empty");
    }

    let mut result = template.to_string();
    result = result.replace("{name}", &name_sanitized);
    result = result.replace("{id}", &id_sanitized);
    result = result.replace("{ext}", &ext_sanitized);

    if result.contains('/') || result.contains('\\') {
        anyhow::bail!(
            "Template '{}' resolved to a path containing separators: '{}'",
            template,
            result
        );
    }

    if result.is_empty() || result == "." || result == ".." {
        anyhow::bail!(
            "Template '{}' resolved to an invalid filename: '{}'",
            template,
            result
        );
    }

    Ok(result)
}

fn sanitize_component(component: &str) -> String {
    let mut sanitized = String::new();
    for ch in component.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
    }
    sanitized
}

#[cfg(test)]
mod ancestor_config_tests {
    use super::*;

    /// A fresh scratch directory for one test, under the OS temp dir rather
    /// than `CARGO_TARGET_TMPDIR` — these tests build their own directory
    /// trees from scratch and never touch the process's real current
    /// directory (only `resolve_ancestor_config` does that, and only the
    /// `enabled: false` short-circuit, which never reaches it, is exercised
    /// here — everything else goes through `find_ancestor_configs`, which
    /// takes its starting point as a plain argument).
    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "safeguard-ancestor-config-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("failed to create scratch dir");
        path
    }

    #[test]
    fn is_workspace_boundary_detects_a_git_directory() {
        let dir = scratch("git-dir");
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        assert!(is_workspace_boundary(&dir));
    }

    #[test]
    fn is_workspace_boundary_detects_a_git_worktree_file() {
        // Worktrees and submodules use a `.git` *file* (a pointer to the
        // real git dir elsewhere), not a directory.
        let dir = scratch("git-file");
        std::fs::write(dir.join(".git"), "gitdir: /elsewhere/.git/worktrees/x\n").unwrap();
        assert!(is_workspace_boundary(&dir));
    }

    #[test]
    fn is_workspace_boundary_is_false_without_a_git_entry() {
        let dir = scratch("no-git");
        assert!(!is_workspace_boundary(&dir));
    }

    #[test]
    fn find_ancestor_configs_finds_nothing_below_an_empty_workspace() {
        let root = scratch("empty-workspace");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        let nested = root.join("services").join("api").join("src");
        std::fs::create_dir_all(&nested).unwrap();

        assert!(find_ancestor_configs(&nested).is_empty());
    }

    #[test]
    fn find_ancestor_configs_finds_a_nested_ancestor_match() {
        let root = scratch("nested-match");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(DEFAULT_CONFIG_FILE), "").unwrap();
        let nested = root.join("services").join("api").join("src");
        std::fs::create_dir_all(&nested).unwrap();

        assert_eq!(
            find_ancestor_configs(&nested),
            vec![root.join(DEFAULT_CONFIG_FILE)]
        );
    }

    #[test]
    fn find_ancestor_configs_does_not_check_the_starting_directory_itself() {
        // `start` is covered by the separate, higher-priority
        // current-directory-default tier — the ancestor search must not
        // re-report it as if it were a distinct candidate.
        let root = scratch("skip-start");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(DEFAULT_CONFIG_FILE), "").unwrap();

        assert!(find_ancestor_configs(&root).is_empty());
    }

    #[test]
    fn find_ancestor_configs_stops_at_the_git_boundary() {
        // A .safeguard.toml ABOVE the workspace boundary must never surface.
        let outer = scratch("stops-at-boundary");
        let root = outer.join("repo");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(outer.join(DEFAULT_CONFIG_FILE), "").unwrap();
        let nested = root.join("src");
        std::fs::create_dir_all(&nested).unwrap();

        assert!(find_ancestor_configs(&nested).is_empty());
    }

    #[test]
    fn find_ancestor_configs_returns_every_candidate_nearest_first() {
        let root = scratch("multiple-candidates");
        std::fs::create_dir_all(root.join(".git")).unwrap();
        std::fs::write(root.join(DEFAULT_CONFIG_FILE), "").unwrap();
        let mid = root.join("services");
        std::fs::create_dir_all(&mid).unwrap();
        std::fs::write(mid.join(DEFAULT_CONFIG_FILE), "").unwrap();
        let nested = mid.join("api").join("src");
        std::fs::create_dir_all(&nested).unwrap();

        assert_eq!(
            find_ancestor_configs(&nested),
            vec![
                mid.join(DEFAULT_CONFIG_FILE),
                root.join(DEFAULT_CONFIG_FILE)
            ]
        );
    }

    #[test]
    fn resolve_ancestor_config_is_a_noop_when_disabled() {
        // Short-circuits before ever reading the real current directory, so
        // this is safe to run alongside every other test in this binary.
        assert_eq!(resolve_ancestor_config(false).unwrap(), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fresh scratch directory for one test, under the OS temp dir.
    fn scratch(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("safeguard-main-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("failed to create scratch dir");
        path
    }

    #[test]
    fn batch_verdict_summary_totals_and_line_format() {
        let summary = BatchVerdictSummary {
            safe: 2,
            unsafe_count: 1,
            errored: 1,
            incomplete: 1,
        };
        assert_eq!(summary.total(), 5);
        assert_eq!(
            summary.to_line(),
            "2 safe, 1 unsafe, 1 errored, 1 incomplete (5 total)"
        );
    }

    #[test]
    fn batch_verdict_summary_json_keys_match_as_str() {
        // Guards src/main.rs's `to_json()` literal keys against drifting away
        // from `BatchVerdict::as_str()`, since the JSON impl intentionally
        // writes them as plain literals rather than through the enum.
        let summary = BatchVerdictSummary {
            safe: 1,
            unsafe_count: 2,
            errored: 3,
            incomplete: 4,
        };
        let json = summary.to_json();
        assert_eq!(json[BatchVerdict::Safe.as_str()], 1);
        assert_eq!(json[BatchVerdict::Unsafe.as_str()], 2);
        assert_eq!(json[BatchVerdict::Errored.as_str()], 3);
        assert_eq!(json[BatchVerdict::Incomplete.as_str()], 4);
        assert_eq!(json["total"], 10);
    }

    #[test]
    fn batch_verdict_summary_default_is_all_zero() {
        let summary = BatchVerdictSummary::default();
        assert_eq!(summary.total(), 0);
        assert_eq!(
            summary.to_line(),
            "0 safe, 0 unsafe, 0 errored, 0 incomplete (0 total)"
        );
    }

    #[test]
    fn test_output_spec_from_str_format_only() {
        let spec: OutputSpec = "json".parse().unwrap();
        assert_eq!(spec.format, OutputFormat::Json);
        assert!(spec.path.is_none());
    }

    #[test]
    fn test_output_spec_from_str_format_with_path() {
        let spec: OutputSpec = "json:report.json".parse().unwrap();
        assert_eq!(spec.format, OutputFormat::Json);
        assert_eq!(spec.path.unwrap(), PathBuf::from("report.json"));
    }

    #[test]
    fn test_output_spec_from_str_markdown_with_path() {
        let spec: OutputSpec = "markdown:docs/report.md".parse().unwrap();
        assert_eq!(spec.format, OutputFormat::Markdown);
        assert_eq!(spec.path.unwrap(), PathBuf::from("docs/report.md"));
    }

    #[test]
    fn bare_output_paths_infer_supported_formats_unless_explicitly_overridden() {
        for (path, expected) in [
            ("report.json", OutputFormat::Json),
            ("report.md", OutputFormat::Markdown),
            ("report.txt", OutputFormat::Text),
        ] {
            let spec: OutputSpec = path.parse().unwrap();
            assert_eq!(resolved_output_format(&spec, None), expected);
        }

        let json_path: OutputSpec = "report.json".parse().unwrap();
        assert_eq!(
            resolved_output_format(&json_path, Some(OutputFormat::Markdown)),
            OutputFormat::Markdown
        );

        let prefixed: OutputSpec = "json:report.md".parse().unwrap();
        assert_eq!(
            resolved_output_format(&prefixed, Some(OutputFormat::Markdown)),
            OutputFormat::Json
        );
    }

    #[test]
    fn test_output_spec_from_str_is_case_insensitive() {
        for value in ["JSON", "Json", "jSoN"] {
            let spec: OutputSpec = value.parse().unwrap();
            assert_eq!(spec.format, OutputFormat::Json);
            assert!(spec.path.is_none());
        }

        let spec: OutputSpec = "MarkDown:docs/report.md".parse().unwrap();
        assert_eq!(spec.format, OutputFormat::Markdown);
        assert_eq!(spec.path.unwrap(), PathBuf::from("docs/report.md"));
    }

    #[test]
    fn test_output_format_from_str_is_case_insensitive() {
        assert_eq!("TEXT".parse::<OutputFormat>().unwrap(), OutputFormat::Text);
        assert_eq!("Json".parse::<OutputFormat>().unwrap(), OutputFormat::Json);
        assert_eq!(
            "MARKDOWN".parse::<OutputFormat>().unwrap(),
            OutputFormat::Markdown
        );
        assert_eq!(
            "MD".parse::<OutputFormat>().unwrap(),
            OutputFormat::Markdown
        );
    }

    #[test]
    fn test_unknown_format_lists_supported_values() {
        let err = "yaml".parse::<OutputFormat>().unwrap_err();
        assert!(err.contains(SUPPORTED_OUTPUT_FORMATS), "{err}");

        let err = "yaml:report.yaml".parse::<OutputSpec>().unwrap_err();
        assert!(err.contains(SUPPORTED_OUTPUT_FORMATS), "{err}");
    }

    fn file_spec(path: &str) -> OutputSpec {
        OutputSpec {
            format: OutputFormat::Json,
            path: Some(PathBuf::from(path)),
            inherit_format: false,
        }
    }

    fn stdout_spec(format: OutputFormat) -> OutputSpec {
        OutputSpec {
            format,
            path: None,
            inherit_format: false,
        }
    }

    #[test]
    fn test_validate_output_destinations_accepts_distinct_paths() {
        let outputs = vec![
            file_spec("report.json"),
            file_spec("docs/report.md"),
            file_spec("out/report.json"),
        ];
        assert!(validate_output_destinations(&outputs).is_ok());
    }

    #[test]
    fn test_validate_output_destinations_allows_multiple_stdout_formats() {
        let outputs = vec![
            stdout_spec(OutputFormat::Text),
            stdout_spec(OutputFormat::Json),
            stdout_spec(OutputFormat::Markdown),
        ];
        assert!(validate_output_destinations(&outputs).is_ok());
    }

    #[test]
    fn test_validate_output_destinations_rejects_duplicates() {
        let outputs = vec![file_spec("report.json"), file_spec("report.json")];
        let err = validate_output_destinations(&outputs)
            .unwrap_err()
            .to_string();
        assert!(err.contains("report.json"), "{err}");
        assert!(err.contains("unique"), "{err}");
    }

    #[test]
    fn test_validate_output_destinations_ignores_redundant_current_dir() {
        let outputs = vec![file_spec("./report.json"), file_spec("report.json")];
        assert!(validate_output_destinations(&outputs).is_err());
    }

    #[test]
    fn test_output_spec_from_str_rejects_empty_destination() {
        for value in ["json:", "markdown:", "text:", "json:   "] {
            let err = value.parse::<OutputSpec>().unwrap_err();
            assert!(err.contains(value), "{err}");
            assert!(err.contains("no destination path"), "{err}");
            assert!(err.contains("json:report.json"), "{err}");
        }
    }

    #[test]
    fn test_output_spec_from_str_stdout_specs_still_work() {
        for value in ["json", "markdown", "text"] {
            let spec: OutputSpec = value.parse().unwrap();
            assert!(spec.path.is_none());
        }
    }

    #[test]
    fn test_output_spec_from_str_invalid_format() {
        let result: Result<OutputSpec, String> = "invalid".parse();
        assert!(result.is_err());
    }

    #[test]
    fn test_output_spec_from_str_invalid_format_in_pair() {
        let result: Result<OutputSpec, String> = "invalid:path.txt".parse();
        assert!(result.is_err());
    }

    #[test]
    fn test_output_format_file_extension() {
        assert_eq!(OutputFormat::Json.file_extension(), "json");
        assert_eq!(OutputFormat::Markdown.file_extension(), "md");
        assert_eq!(OutputFormat::Text.file_extension(), "txt");
    }

    #[test]
    fn test_output_spec_default() {
        let spec: OutputSpec = "text".parse().unwrap();
        assert_eq!(spec.format, OutputFormat::Text);
        assert!(spec.path.is_none());
    }

    #[test]
    fn output_name_template_without_output_dir_is_a_clap_error_naming_the_dir_flag() {
        let err = Args::try_parse_from([
            "prog",
            "--per-contract-output-name-template",
            "{name}_x.{ext}",
        ])
        .expect_err("the template must require --per-contract-output-dir");
        assert_eq!(err.exit_code(), 2);
        assert!(
            err.to_string().contains("--per-contract-output-dir"),
            "error must name the missing flag: {err}"
        );
    }

    #[test]
    fn output_name_template_with_output_dir_is_accepted() {
        let args = Args::try_parse_from([
            "prog",
            "--per-contract-output-dir",
            "out",
            "--per-contract-output-name-template",
            "{name}_x.{ext}",
        ])
        .expect("template with an output dir must parse");
        assert_eq!(args.per_contract_output_name_template, "{name}_x.{ext}");
    }

    #[test]
    fn output_dir_alone_uses_default_template() {
        let args = Args::try_parse_from(["prog", "--per-contract-output-dir", "out"])
            .expect("output dir alone must parse");
        assert_eq!(args.per_contract_output_name_template, "{name}.{ext}");
    }

    #[test]
    fn watch_debounce_without_watch_is_a_clap_error_naming_watch() {
        let err = Args::try_parse_from(["prog", "--watch-debounce-ms", "500"])
            .expect_err("--watch-debounce-ms must require --watch");
        assert_eq!(err.exit_code(), 2);
        assert!(
            err.to_string().contains("--watch"),
            "error must name --watch: {err}"
        );
    }

    #[test]
    fn watch_debounce_with_watch_is_accepted() {
        let args = Args::try_parse_from(["prog", "--watch", "--watch-debounce-ms", "500"])
            .expect("--watch with --watch-debounce-ms must parse");
        assert!(args.watch);
        assert_eq!(args.watch_debounce_ms, 500);
    }

    #[test]
    fn watch_debounce_default_is_accepted() {
        assert_eq!(
            parse_watch_debounce_ms(&DEFAULT_WATCH_DEBOUNCE_MS.to_string()).unwrap(),
            DEFAULT_WATCH_DEBOUNCE_MS
        );
    }

    #[test]
    fn watch_debounce_accepts_boundary_values() {
        assert_eq!(
            parse_watch_debounce_ms(&WATCH_DEBOUNCE_MIN_MS.to_string()).unwrap(),
            WATCH_DEBOUNCE_MIN_MS
        );
        assert_eq!(
            parse_watch_debounce_ms(&WATCH_DEBOUNCE_MAX_MS.to_string()).unwrap(),
            WATCH_DEBOUNCE_MAX_MS
        );
    }

    #[test]
    fn watch_debounce_rejects_out_of_range_values() {
        assert!(parse_watch_debounce_ms(&(WATCH_DEBOUNCE_MIN_MS - 1).to_string()).is_err());
        assert!(parse_watch_debounce_ms(&(WATCH_DEBOUNCE_MAX_MS + 1).to_string()).is_err());
        assert!(parse_watch_debounce_ms("0").is_err());
    }

    #[test]
    fn watch_debounce_rejects_non_numeric_values() {
        assert!(parse_watch_debounce_ms("fast").is_err());
        assert!(parse_watch_debounce_ms("").is_err());
        assert!(parse_watch_debounce_ms("-5").is_err());
    }

    // -----------------------------------------------------------------
    // resolve_text_width
    // -----------------------------------------------------------------

    #[test]
    fn resolve_text_width_is_none_when_not_a_terminal_and_no_explicit_width() {
        // Piped/redirected output: nothing meaningful to detect, and no
        // override given, so wrapping stays off.
        assert_eq!(resolve_text_width(None, false), None);
    }

    #[test]
    fn resolve_text_width_explicit_wins_even_when_not_a_terminal() {
        assert_eq!(resolve_text_width(Some(100), false), Some(100));
    }

    #[test]
    fn resolve_text_width_explicit_is_clamped_up_to_the_minimum() {
        assert_eq!(
            resolve_text_width(Some(1), false),
            Some(render::MIN_TEXT_WIDTH)
        );
        assert_eq!(
            resolve_text_width(Some(0), true),
            Some(render::MIN_TEXT_WIDTH)
        );
        // A value already at or above the floor passes through unchanged.
        assert_eq!(
            resolve_text_width(Some(render::MIN_TEXT_WIDTH), false),
            Some(render::MIN_TEXT_WIDTH)
        );
    }

    #[test]
    fn resolve_text_width_falls_back_to_the_default_on_a_terminal_without_columns() {
        // SAFETY: main.rs's tests run single-threaded-safe with respect to
        // this var (no other test in this binary reads or writes COLUMNS),
        // matching the existing precedent for env-var-scoped tests here.
        let prev = std::env::var("COLUMNS").ok();
        std::env::remove_var("COLUMNS");
        assert_eq!(
            resolve_text_width(None, true),
            Some(render::DEFAULT_TEXT_WIDTH)
        );
        if let Some(prev) = prev {
            std::env::set_var("COLUMNS", prev);
        }
    }

    #[test]
    fn resolve_text_width_uses_columns_when_set_on_a_terminal() {
        let prev = std::env::var("COLUMNS").ok();
        std::env::set_var("COLUMNS", "132");
        assert_eq!(resolve_text_width(None, true), Some(132));
        match prev {
            Some(prev) => std::env::set_var("COLUMNS", prev),
            None => std::env::remove_var("COLUMNS"),
        }
    }

    #[test]
    fn resolve_text_width_ignores_an_invalid_columns_value() {
        let prev = std::env::var("COLUMNS").ok();
        std::env::set_var("COLUMNS", "not-a-number");
        assert_eq!(
            resolve_text_width(None, true),
            Some(render::DEFAULT_TEXT_WIDTH)
        );
        std::env::set_var("COLUMNS", "0");
        assert_eq!(
            resolve_text_width(None, true),
            Some(render::DEFAULT_TEXT_WIDTH)
        );
        match prev {
            Some(prev) => std::env::set_var("COLUMNS", prev),
            None => std::env::remove_var("COLUMNS"),
        }
    }

    #[test]
    fn test_write_atomically_success() {
        let dir = scratch("atomic-success");
        let path = dir.join("report.json");
        let content = b"{\"safe\": true}";
        write_atomically(&path, content).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), content);
    }

    #[test]
    fn test_write_atomically_rejects_directory_destination() {
        let dir = scratch("atomic-directory");
        let path = dir.join("reports");
        std::fs::create_dir_all(&path).unwrap();

        let err = write_atomically(&path, b"content").unwrap_err().to_string();
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(err.contains("is a directory"), "{err}");
        assert!(err.contains("file path"), "{err}");
        assert!(path.is_dir());
    }

    #[test]
    fn test_write_atomically_cleanup_on_failure() {
        let dir = scratch("atomic-failure");
        let temp_path = dir.join("report.json.tmp");
        std::fs::write(&temp_path, b"temp").unwrap();
        assert!(temp_path.exists());
        {
            let _cleanup = AtomicWriteCleanup {
                active: true,
                temp_path: &temp_path,
            };
        }
        assert!(!temp_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_write_atomically_preserves_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("atomic-perms");
        let path = dir.join("report.json");
        std::fs::write(&path, b"initial").unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o400);
        std::fs::set_permissions(&path, perms).unwrap();

        let new_content = b"new content";
        write_atomically(&path, new_content).unwrap();

        assert_eq!(std::fs::read(&path).unwrap(), new_content);
        let final_perms = std::fs::metadata(&path).unwrap().permissions();
        assert_eq!(final_perms.mode() & 0o777, 0o400);
    }

    #[test]
    fn test_validate_template_valid() {
        assert!(validate_template("{name}_{id}.{ext}").is_ok());
        assert!(validate_template("{name}.{ext}").is_ok());
        assert!(validate_template("report_{id}").is_ok());
    }

    #[test]
    fn test_validate_template_invalid() {
        assert!(validate_template("{name}/{id}.{ext}").is_err());
        assert!(validate_template("{invalid}.{ext}").is_err());
        assert!(validate_template("{name").is_err());
        assert!(validate_template("}").is_err());
    }
}
