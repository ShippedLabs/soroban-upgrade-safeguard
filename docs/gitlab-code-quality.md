# GitLab Code Quality output

`render` can turn a saved JSON report into a
[GitLab Code Quality](https://docs.gitlab.com/ee/ci/testing/code_quality.html)
report, so findings show up in merge requests.

```sh
soroban-upgrade-safeguard old.wasm new.wasm --format json > report.json
soroban-upgrade-safeguard render report.json --format gitlab-code-quality \
  --output gl-code-quality-report.json
```

The output is a JSON array with one entry per finding:

| Field | Value |
|---|---|
| `description` | `[category] message`, prefixed `(suppressed)` for a suppressed finding |
| `check_name` | the finding's rule id (the category when the report has none) |
| `fingerprint` | SHA-256 of rule id, category, target and message, so it is stable across runs |
| `severity` | `critical`, `major` or `info`; a suppressed finding is always `info` |
| `location` | the last input of the report (`contract.wasm` when none), line 1 |

Names and messages are written by the JSON serializer, so quotes, newlines and
control characters are always escaped correctly.

`--min-severity` filters the findings the same way it does for the other
renderers.

## Exit status

`render` exits `1` when the saved report is unsafe, after writing the file, so
the job fails on a breaking change. A report it cannot read is reported on
stderr and writes nothing.

## GitLab CI example

```yaml
upgrade-safety:
  script:
    - soroban-upgrade-safeguard old.wasm new.wasm --format json > report.json || true
    - soroban-upgrade-safeguard render report.json --format gitlab-code-quality --output gl-code-quality-report.json
  artifacts:
    when: always
    reports:
      codequality: gl-code-quality-report.json
```
