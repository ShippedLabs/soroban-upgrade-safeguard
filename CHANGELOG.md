# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `SECURITY.md` with the vulnerability reporting policy.
- `CHANGELOG.md`.
- Subcommands: `extract`, `lockfile`, `render`, `upgrade-report`, `init`, `attest`, `verify-attestation`, `stream`, `lint`, `preflight`, `fuzz-minimize`, `print-schema`, `categories` and `doctor`.
- Comparison flags for batch input (`--manifest`, `--old-dir`/`--new-dir`), `--watch`, `--strict`, `--min-severity`, `--redact-paths`, `--policy-bundle`, `--lineage-store` and `--metrics-file`.
- Output formats `text`, `json`, `markdown` and `github-actions`, selected with `--format` or `--output FORMAT:PATH`.
