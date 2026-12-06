# GitHub Action and SARIF output

mirasec can report quantum-vulnerable cryptography to GitHub code scanning. The report is a SARIF 2.1.0 file.

## SARIF from the CLI

```sh
mirasec scan source . --format sarif --out mirasec.sarif
```

- `--format cbom` (default) writes the CycloneDX CBOM. `--format sarif` writes SARIF 2.1.0.
- Exit codes do not change: 0 clean, 1 vulnerable findings, 2 usage error, failure or timeout.
- One rule per reason and asset (rule id `mirasec/<reason>/<asset>`), with help text and the recommended target.
- One result per vulnerable finding, with a relative file and line. A finding without a source location points to the repository root (`.`) with no region.
- Level: P0 and P1 are `error`, P2 is `warning`, P3 is `note`. Rules carry a `security-severity` for GitHub's severity badges.
- `partialFingerprints["mirasec/v1"]` is stable across runs (rule, file, line), so alerts are not reopened on every push.
- Endpoint scans (`scan endpoint`) are not available as SARIF in v0.1 and exit with code 2.

## The action

```yaml
name: mirasec
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
  security-events: write
jobs:
  quantum-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4   # pin to a commit SHA in your own workflows
      - uses: mirastacklabs-ai/mirasec@v0.1.0
        with:
          fail-on: P1
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan. SARIF paths are relative to it, so keep `.` for code scanning. |
| `version` | the action ref when it is a release tag, else the latest release | mirasec release to run. |
| `fail-on` | `P1` | `P0`, `P1`, `P2` or `none`. Fails when a finding at that priority or higher exists. |
| `sarif-file` | `mirasec.sarif` | Output file. |
| `upload-sarif` | `true` | Upload to code scanning with `github/codeql-action/upload-sarif` (pinned by SHA). |
| `category` | `mirasec` | Code scanning category. |

Outputs: `sarif-file`, `exit-code`.

`fail-on` and exit codes: a scan failure (exit 2) always fails the step. Exit 1 means vulnerable findings of any priority; the step then fails only if a finding is at or above `fail-on` (`none` never fails on findings). The SARIF file is uploaded before the check, so results appear in code scanning even when the step fails.

Runners: Linux, macOS and Windows, x64 and arm64. The action downloads `mirasec_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) and `checksums.txt` from the GitHub release and refuses to run the binary unless the SHA-256 matches.

Code scanning needs GitHub Advanced Security on private repositories; it is free for public ones.

## Maintainer notes

- `make action-test` runs the offline tests of `scripts/action/install.sh` and `gate.sh` (fake release, tampered archive, fail-on mapping).
- `make action-lint` runs shellcheck and actionlint 1.7.12.
- The SARIF schema used by the tests is vendored in `internal/report/testdata/` (source, commit and checksum in its README).
