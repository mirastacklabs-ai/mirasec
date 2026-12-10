# GitHub Action and SARIF output

mirasec can report quantum-vulnerable cryptography to GitHub code scanning. The report is a SARIF 2.1.0 file.

## SARIF from the CLI

```sh
mirasec scan source . --format sarif --out mirasec.sarif
```

- `--format cbom` (default) writes the CycloneDX CBOM. `--format sarif` writes SARIF 2.1.0.
- Exit codes: 0 complete and clean, 1 vulnerable findings (any scope), 2 usage error, failure or timeout, 3 `incomplete` (no vulnerable findings, but coverage gaps or dropped matches). The SARIF carries `run.properties.coverage` and `run.properties.result`, and each result always carries `heuristic`; `scope` and `confidence` appear only when set.
- One rule per reason and asset (rule id `mirasec/<reason>/<asset>`; a reason code longer than 60 characters is cut and a short hash appended). Rules carry help text and the recommended target. The rule's `security-severity` is the highest across its results.
- One result per evidence entry of a vulnerable finding (at most 50 per asset; a note on stderr says when more were dropped), with a relative file and line.
- Findings without a source location are left out of the SARIF, with one warning on stderr. The exit code is unchanged.
- URIs are relative to the process working directory. When the scan path is a subdirectory of the working directory (`mirasec scan source svc/api`), URIs carry the `svc/api/` prefix, as code scanning expects repository-relative paths. When the scan path is outside the working directory, or a git URL, URIs stay relative to the scan root.
- Level: P0 and P1 are `error`, P2 is `warning`, P3 is `note`. Rules carry a `security-severity` for GitHub's severity badges.
- `partialFingerprints["mirasec/v1"]` hashes the rule id, the file, the whitespace-normalised snippet text and an occurrence counter for that combination. It does not include the line number, so inserting lines above a finding keeps its alert. Editing the flagged code, or moving it to another file, creates a new alert.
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
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: mirastacklabs-ai/mirasec@v0.1.0
        with:
          fail-on: P1
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan. SARIF paths are made relative to the working directory, so a subdirectory works. |
| `version` | the action ref when it is a release tag, else the latest release | mirasec release to run. Set it explicitly when you pin the action by commit SHA; otherwise the latest release is used (a `::notice::` says so). |
| `fail-on` | `P1` | `P0`, `P1`, `P2` or `none`. Fails when a finding at that priority or higher exists. |
| `fail-scope` | `any` | `any` or `main`. With `main` only findings in main code (not test or vendored paths) can fail the step; the rest are still uploaded and reported. Case and surrounding spaces are ignored and an empty value means `any`. Passed to mirasec as `--fail-on main` only when the scope is `main`, so a pinned older `version:` keeps working with the default. (`fail-on` already names the priority threshold, so the scope input has its own name.) |
| `sarif-file` | `$RUNNER_TEMP/mirasec.sarif` | Output file. The default is outside the scanned tree. |
| `upload-sarif` | `true` | Upload to code scanning with `github/codeql-action/upload-sarif` (pinned by SHA). |
| `category` | `mirasec` | Code scanning category. |

Outputs: `sarif-file`, `exit-code`.

`fail-on` and exit codes: a scan failure (exit 2) always fails the step. The gate reads `properties.priority` of every SARIF result with `jq` (preinstalled on GitHub-hosted runners; install it on self-hosted ones), case-insensitively, and runs even when an earlier step failed (unless the run was cancelled), as long as the scan produced an exit code. Exit 3 (`incomplete`) is not a step failure: the SARIF is still uploaded, `fail-on` treats it like a clean scan, and the gate prints `::warning::coverage incomplete`. Exit 1 means vulnerable findings of any priority; the step then fails only if a finding is at or above `fail-on` (`none` never fails on findings). With `fail-scope: main` the scan exits 1 only for main-scope findings and the gate counts only SARIF results whose `properties.scope` is `main`. When findings in other scopes did not fail the step, mirasec and the gate print `--fail-on main: N vulnerable finding(s) in test/vendored scope did not fail the gate`.

Shell scripts in the scanned repository are scanned for `openssl` and `ssh-keygen` key generation; `pkeyutl`, `dgst -sign` and `ssh-keygen` without `-t` are heuristics, and variable algorithms, `dgst -verify`, other command variables and commands built in strings are not seen (see [signatures](signatures.md#shell-scripts)). A scripted post-quantum key (for example ML-DSA through `pkeyutl`) is over-reported as vulnerable.

The SARIF file is uploaded before the check, so results appear in code scanning even when the step fails.

Runners: Linux, macOS and Windows, x64 and arm64. The action downloads `mirasec_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) and `checksums.txt` from the GitHub release and refuses to run the binary unless the SHA-256 matches.

Trust model: `checksums.txt` comes from the same release as the archive. The check catches corrupted or partial downloads, not a compromised release. To verify provenance (cosign signature, attestation), follow [verify.md](verify.md).

Fork pull requests: GitHub gives them a read-only token, so the upload fails with a permissions error. Set `upload-sarif: false` for runs from forks, for example `upload-sarif: ${{ github.event.pull_request.head.repo.full_name == github.repository }}`. Avoid `pull_request_target` for this: it runs with a write token and secrets.

Code scanning needs GitHub Advanced Security on private repositories; it is free for public ones.

## Maintainer notes

- `make action-test` runs the offline tests of `scripts/action/install.sh` and `gate.sh` (fake release, tampered archive, fail-on mapping).
- `make action-lint` runs shellcheck and actionlint 1.7.12.
- The SARIF schema test fetches the OASIS schema instead of vendoring it: `make sarif-schema` downloads it to `.cache/` (gitignored) and `make test` passes it into the container; CI downloads it in every test job. Without it the schema test is skipped (see `internal/report/testdata/README.md`).
- `make action-test` builds a small image (`scripts/action/Dockerfile.test`, golang plus `jq`) and runs offline.
