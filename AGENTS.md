# mirasec: standards for agents and contributors

mirasec scans source code, TLS endpoints and networks, and produces a CycloneDX 1.6 CBOM with
post-quantum readiness findings. It ships as one Go binary: `mirasec mcp` (stdio MCP server),
`mirasec serve` (HTTP API) and `mirasec scan` (CLI). These rules apply to every change.

## Workflow: plan -> implement -> review
- Design docs live in `docs/superpowers/specs/`, implementation plans in `docs/superpowers/plans/`.
  The plan is the task tracker: update a task's status in the plan when you start and finish it.
- Implement each task test-first. Every change ships with tests.
- Every task gets a read-only review with findings ranked P0-P3. P0/P1 are fixed before merge.
- Verify before claiming done: run the test, call the tool, check the output. Report the command
  and its result. A step that "ran" is not a step that "took effect".
- Debugging: find the root cause before fixing. If a fix doesn't fix it, say so and log the
  dead end in the task's notes.
- Read a file before editing it.

## Toolchain: containers only
Nothing is installed on the host. Go, golangci-lint, gitleaks, nmap and Node run in Docker.
```bash
docker run --rm -v "$PWD":/src -v mirasec-gomod:/go/pkg/mod -w /src golang:1.25 go test ./...
docker run --rm -v "$PWD":/src -v mirasec-gomod:/go/pkg/mod -w /src golangci/golangci-lint:latest golangci-lint run ./...
docker run --rm -v "$PWD":/src -w /src zricethezav/gitleaks:latest dir /src
```
Once the Makefile wraps these, use `make test`, `make lint` and `make secrets` instead.

## Code standards
- Go 1.25, `gofmt` and `golangci-lint` clean.
- Tests never touch real data stores or the network: use an in-memory or temp SQLite store and
  local TLS test servers. Tests needing nmap or the network sit behind the `integration` build tag.
- Stable (content-derived) IDs are UUIDv5; submission and event IDs are UUIDv7 (`github.com/gofrs/uuid/v5`).
- Dependencies: prefer Apache-2.0. Flag anything else in the PR and record it in `docs/licenses.md`.
- No secrets in committed files. Local secrets go in a gitignored `.env.local`.
- Stage files by name, never `git add .` or `git add -A`.
- Commits: short imperative summary, then 1-2 sentences on intent.

## Safety
- Scan only targets you are authorized to test. Offensive TLS tests stay off by default.
- Ask the maintainer before any outward-facing or destructive action: pushing to `main`,
  force-push, publishing (npm, container registry, MCP registry), changing repo visibility,
  deleting branches, tags or releases.
- The archived `miradorsec` repository is read-only. Never modify it.

## Clean workspace
When work stops, everything is committed and pushed, with no stray branches or worktrees, no build
outputs or scratch files, and no running containers or background waiters.

Long jobs (builds, image builds, integration runs) get at most one background waiter. It must exit
on a failure marker, on success, or when the job dies. Never wait on a plain `sleep N`:
```bash
until grep -qE "^(OK|FAIL)|FAIL|ERROR|level=fatal|Traceback|exit [1-9]" job.log || ! pgrep -f <job>; do sleep 30; done
```
