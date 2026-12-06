# mirasec v1: open-source MCP server and Claude Code plugin (design)

Date: 2026-12-06. Status: draft, waiting for maintainer approval.
Source: the earlier private prototype (archived; read-only).
Target: the new repo `mirastacklabs-ai/mirasec`, local at `~/repos/github/public/mirasec`.

## 1. Intent

Quantum-safe cryptography became a top priority across the industry in early December 2026.
Teams need to answer one question fast: "where do we use cryptography that a quantum computer
breaks, and what do we move to?" The earlier private prototype already answered it. It scans source code, TLS
endpoints and networks, and produces a CycloneDX 1.6 CBOM with post-quantum findings. But it is a
private HTTP service that someone has to deploy before anyone can use it.

v1 makes it open source and lets anyone use it from their AI tool in one step:

- In Claude Code: install the plugin, then ask "is this repo quantum-safe?"
- In any MCP-capable tool (Cursor, VS Code, Codex, Gemini CLI, Windsurf): add
  `npx -y mirasec mcp` as an MCP server.

**Success:**
- A developer with Node installed goes from nothing to a CBOM of their own repo in under
  2 minutes, with no config file, database or server to set up.
- The public repo contains nothing from the private past.

## 2. Goals, non-goals, anti-goals

**Goals (v1)**
1. One binary, `mirasec`, with these subcommands:
   - `mcp`: a stdio MCP server that runs scans itself;
   - `serve`: the existing HTTP API;
   - `scan`: a CLI that writes a CBOM;
   - `version`.
2. MCP tools covering all three scanners: source code (a local folder or a git URL), TLS endpoint,
   and network discovery. Plus tools to read status, the CBOM, quantum findings and signatures.
3. A Claude Code plugin, with the repo as its own marketplace, and skills that guide the agent.
4. Distribution through npm (prebuilt binaries, no install scripts), a Docker image (bundles
   nmap), GitHub Releases, and a listing in the official MCP registry.
5. A setup guide for Claude Code, Cursor, VS Code, Codex CLI, Gemini CLI and Windsurf.
6. Apache-2.0 license, CI (test, lint, secrets, licenses, plugin validation), and a release
   workflow that publishes without stored secrets wherever the target supports it.

**Non-goals (v1).** These are planned as tasks for later releases:
- v1.1: a real SBOM, meaning dependency inventories from lockfiles across languages.
- v1.2: better detection accuracy, measured against reference CBOMs (Keycloak, Kafka, Flick).
  Possibly AST-based detection.
- A hosted service, a web UI, a Homebrew tap, and submission to Anthropic's plugin directory.
- Authentication for `serve`. v1 makes it safe by binding to localhost by default.

**Anti-goals.** v1 has failed, even if it works, if any of these happen:
- First use needs Docker, Go, a config file, a database or a running server.
  (The one exception is network discovery, which needs nmap. See 4.4.)
- Anything from the private repo's history, its customer-demo material or a secret reaches the
  public repo.
- The MCP server writes anything to stdout except protocol frames. That corrupts the session in
  every client.
- The release over-claims. Source detection is rule-based (regex and manifest rules) and the
  docs must say so.

## 3. Constraints
- Every rule in `AGENTS.md` and `CLAUDE.md` applies. In particular:
  - containers only on the host;
  - tests never touch the network or real stores;
  - ask the maintainer before any push to `main`, publish, or visibility change.
- The Go module becomes `github.com/mirastacklabs-ai/mirasec` and the binary `mirasec`. Every
  the old product name and env-var prefix changes, including env vars, with no compatibility aliases.
  No public users of the old name exist.
- Bump `modelcontextprotocol/go-sdk` from v1.7.0 to v1.9.0. It targets MCP spec 2026-07-28 and
  adds stdio hardening. The SDK has no "tasks" support, so long scans use progress notifications
  plus status tools.
- Facts found in the current code that the design must handle:
  - Signatures and the quantum policy load from paths relative to the working directory
    (`signatures/codescan`, `signatures/standards/quantum-policy.yaml`). A binary run through
    npx has no such directory, so they must be embedded.
  - Logging uses zap's production config, which writes to stderr. Keep it that way and add a
    test for it.
  - `serve` binds `:port`, which means all interfaces, and the API has no auth.
  - With no queue configured, `ProcessManager.RequestScan` runs the job in a goroutine and
    returns immediately.
  - The existing MCP tools reach the API through the `tools.Client` interface and already
    wait for results.
  - Network discovery does not work end to end:
    - without Valkey, the handler returns 503, and the durable worker skips network jobs on
      purpose;
    - with Valkey, only the discover stage exists in practice. `RunPortscanWorker` and
      `RunEnrichWorker` are never started, and nothing marks a network scan completed;
    - it accepts CIDRs only.
  - `CBOMEngine.ProcessEndpointScan` (engine.go:749) exists but nothing calls it. Endpoint scans
    store a custom `EndpointScanReport`, not CycloneDX.
  - The codescan detector writes the prototype's `<old-name>_file_languages.json` into the scanned folder.
  - `api/openapi.*` contains old-org domains.
- License review (AGENTS.md):
  - The vendored nmap Go wrapper is MIT and is fine.
  - The Docker image bundles the `nmap` binary, which is under the Nmap Public Source License.
    Flag it for human review in the PR and in `docs/licenses.md`.
  - MPL-2.0 is **approved by the maintainer (2026-12-06)** for unmodified library use. It covers
    `go-sql-driver/mysql` (the MariaDB store) and `hashicorp/golang-lru/v2`. MariaDB support
    stays. Record both in `docs/licenses.md`.
  - go-git is Apache-2.0. The old AGENTS.md calls it BSD; correct that.

## 4. Design

### 4.1 Approach chosen: snapshot first, then build in the new repo
| Approach | Trade-off | Decision |
|---|---|---|
| **A. Curated snapshot into a new private repo, build there, make it public at launch** | Clean history from the first commit. The rename happens once, before new code depends on it. Later fixes in the old repo don't carry over, which is fine because it is being retired. | **Chosen by the maintainer** |
| B. Build in the old repo, snapshot at launch | Familiar location, but the rename, cleanup and leak risk all land on launch day | Rejected |
| C. Publish the snapshot now and build in public | Fast, but a half-working repo goes public during peak attention | Rejected |

### 4.2 Snapshot (first task; it gates everything else)

**Copy and rename** (tracked files only):

| Copy | Changes on the way |
|---|---|
| `cmd/`, `internal/`, `pkg/`, `api/`, `signatures/` | Rename only |
| `deployments/localdev/` | Rename only |
| `docs/licenses.md` | Fix the go-git entry |
| `go.mod`, `go.sum` | Rename the module |
| `Dockerfile` | Rewritten later, in 4.6 |
| `Makefile` | Trimmed to container targets |
| `config.yaml` | Becomes the example config for `serve` |
| `tools/validate_signatures/` | Rename only |
| `internal/thirdparty/nmap/` | Keep the library and its `LICENSE`; drop `examples/`, `img/` and `tests/` |
| `dev/desired-results-quality/*.json` | Move to `testdata/reference-cboms/` for v1.2 |
| `.gitignore` | Extend for `data/`, `dist/`, `.env.local`, `node_modules/` |

**Leave out:**
- `run_local_scan`, `test_output.log`, `test_demo_test.go`, `demo-test.sh`, `config.demo.yaml`
- `tools/run_local_scan.go` and `tools/run_codescan/` (replaced by `mirasec scan`)
- all of `dev/`, except the reference CBOMs above
- `.kilo/`, `.vscode/`, `.github/`
- `deployments/{docker-prod,helm,server-native}` (READMEs only)
- `docs/ARCHITECTURE_SUMMARY.md` (stale; rewritten later)
- the old `AGENTS.md` (replaced already)

**Gate.** The snapshot task is done only when all of these hold:
1. `gitleaks dir` finds nothing in the snapshot.
2. `gitleaks git` over the old repo's history has run, and every finding is reported to the
   maintainer. A real secret must be rotated, even though history is not copied.
3. A sweep finds no old product or org names. The old-org domains in
   `api/openapi.*` are replaced with `localhost` or `example.com`. The sweep also lists **every
   real organisation name or domain** that isn't a well-known public project (Apache, Kafka,
   Keycloak, Flink, Google, GitHub and the like, plus standards bodies such as NIST). The
   maintainer clears that list before the gate passes. This rule was chosen by the maintainer.
4. `go build ./...`, `go vet ./...` and `go test ./...` pass in a container. The two tests that
   need the network or nmap move behind the `integration` build tag, and the TLS tests use a
   local `httptest` TLS server instead of `www.google.com`.
5. The work lands as one commit, "Initial import", on local `main`, then goes to the new
   **private** GitHub repo (the maintainer approves creating it).

### 4.3 One binary, four commands
`cmd/mirasec/main.go` uses the standard `flag` package with subcommands, adding no dependency.
The current `main.go` becomes a `serve` package or function; its behavior is unchanged except
where noted.

- `mirasec mcp [--data-dir DIR]` runs the stdio MCP server (4.4).
- `mirasec serve [--config FILE] [--addr 127.0.0.1:8020]`
  - It is the existing HTTP API. `POST /api/v1/network_discovery/scan` uses the new pipeline
    from 4.4.
  - The default bind address changes to `127.0.0.1`. Use `--addr 0.0.0.0:8020` to expose it,
    and print a warning that there is no auth.
  - MariaDB stays optional, as today. Valkey is removed (see 4.3a).
- `mirasec scan source <path|git-url> | endpoint <host:port> | network <targets>`
  - It runs one scan in-process and writes the CBOM JSON to `--out FILE`, or to stdout when
    `--out` is not given.
  - It prints a short summary to stderr.
  - Exit codes: 0 means no quantum-vulnerable findings, 1 means findings, 2 means error.
    That makes it usable in CI.
- `mirasec version` prints the version, commit and date, set by `-ldflags`.

**Shared core.** Add `internal/app`. It builds the store, the CBOM engine, the ProcessManager
and the scanners from a config, and exposes typed methods:
- `ScanSource`, `ScanEndpoint`, `ScanNetwork`
- `ScanStatus`, `GetCBOM`, `ListScans`, `QuantumFindings`, `ListSignatures`

`serve` (through the existing handlers), `mcp` and `scan` all go through it. The builder may
choose to implement the existing `tools.Client` interface on top of `internal/app` instead of
rewriting the tools. That choice is theirs, as long as the MCP path makes no HTTP calls.

**Zero config defaults** for `mcp` and `scan`:
- Storage is SQLite at `<data-dir>/mirasec.db`.
- `<data-dir>` is resolved in this order:
  1. `--data-dir`
  2. `$MIRASEC_DATA_DIR`
  3. `${CLAUDE_PLUGIN_DATA}`, when set
  4. `os.UserCacheDir()/mirasec`
- Signatures and the quantum policy come from the binary, through `go:embed` of `signatures/`.
- `--signatures DIR` overrides the embedded set.
- The config file is optional, and every value has a default.

### 4.3a Built-in queue, event bus and cache (replaces Valkey)
Maintainer's choice, 2026-12-06. Valkey is removed entirely: `internal/queue/valkey`,
`internal/cache/valkeycache`, the `valkey:` config section, the `valkey-go` modules, and the
Valkey service in `deployments/localdev`. Each of its three jobs gets a built-in replacement:

| Job | Replacement |
|---|---|
| **Job queue** | The existing SQL-backed `store.ScanJobQueue`. **In `serve`:** a worker pool (`internal/scan`, size configurable, default `runtime.NumCPU()`) claims pending jobs atomically and handles all three scan types. **Network jobs are included**: drop today's network exclusion. Stale running jobs are requeued after the claim lease runs out, using the existing `RequeueStaleRunningScanJobs`. On MariaDB, several `serve` instances share one queue safely. **In `mcp` and `scan`:** jobs are persisted but run in the process that requested them (`executor: "inline"`, never claimed by the pool). Two AI windows sharing a data dir therefore never run each other's jobs. Inline jobs left running by a crashed process are marked `failed` (`interrupted`) at the next start. (Decided while writing the plan.) |
| **Event bus** | `internal/bus`, an in-process pub/sub (see below). |
| **Cache** | `internal/cache`, an in-memory TTL cache using `hashicorp/golang-lru/v2/expirable` (MPL-2.0, approved). It keeps the methods `valkeycache` had (`Get/SetEndpointScan`, `Stage/Release`, `StageFileLanguages`), so callers change only their import. |

**How `internal/bus` works**
- Topics are named by scan ID, and there is one wildcard topic for "all scans".
- `Publish` never blocks. Each subscriber has a bounded buffer, and when it is full the oldest
  event is dropped and a counter is incremented.
- `Subscribe(ctx, topic)` returns a channel that closes when the context ends.
- Every published `ProgressEvent` is also saved through `store.AppendEvent`, so history survives
  restarts and other instances can read it.

**Who consumes the bus**
- MCP `scan_*` tools, which turn events into progress notifications.
- `mirasec scan`, which prints progress to stderr.
- A new `GET /api/v1/scan/{scanId}/events` in `serve`. It sends Server-Sent Events: stored
  history first, then live events. Add it to `api/openapi.yaml`.

**Known limit:** live events reach only subscribers in the same process. With several `serve`
instances on MariaDB, other instances read events from the database. Document this.

### 4.3b Cross-platform
The binary and the project must work on Linux, macOS and Windows, each on amd64 and arm64.
- **Process control for nmap**: `runner.go` uses Unix-only `Setpgid` and `syscall.Kill`. Split
  it into `proc_unix.go` and `proc_windows.go` behind build tags. Windows uses a job object, or
  `cmd.Process.Kill` plus `taskkill /T`; the builder decides.
- **Paths**: use `filepath` everywhere, and `os.UserCacheDir()` for the data dir. SQLite uses
  modernc, so there is no CGO.
- **nmap**: on Windows the binary is `nmap.exe`. Look it up with `exec.LookPath`.
- **CI**: run unit tests on `ubuntu-latest`, `macos-latest` and `windows-latest`, and
  cross-compile every release target on every PR (`GOOS`/`GOARCH` build).
- **npm shim**: resolves the binary as `@mirastacklabs/mirasec-<os>-<arch>/bin/mirasec[.exe]` on all three
  operating systems.

### 4.4 MCP server
Built on go-sdk v1.9.0 with `server.Run(ctx, &mcp.StdioTransport{})`. Logs go to stderr only.
A test starts the binary, completes the MCP handshake, calls a tool, and fails if stdout ever
carries anything that isn't JSON-RPC.

**Tools.** `scan_*` tools start the scan, send progress notifications when the client supplied
a progress token, and wait up to `waitSeconds`. The default wait is 120 seconds and the maximum
is 600. If the scan finishes, the tool returns the summary. If not, it returns
`{scanId, status:"running"}` and tells the agent to call `get_scan_status`. Cancelling the
request cancels the scan.

| Tool | Inputs | Returns |
|---|---|---|
| `scan_source` | `path` (default: the client's working directory) or `gitUrl` (+`branch`); `projectName` (optional, derived if missing) | scanId, status, counts by quantum priority, top findings with file:line, cbomId |
| `scan_endpoint` | `target` (`host:port`), `sni` (opt) | scanId, status, TLS version, cipher suites, certificate summary, CVE checks, quantum findings, cbomId |
| `scan_network` | `targets` (CIDR or list of hosts/IPs), `ports` (opt) | scanId, status, hosts, open ports, TLS services with their quantum findings, cbomId |
| `get_scan_status` | `scanId` | status, timestamps, error if failed |
| `get_cbom` | `scanId` or `cbomId`; `outputPath` (opt) | Writes the CycloneDX JSON to `outputPath` and returns the path, or returns a size-capped CBOM summary with the full document as an embedded resource |
| `get_quantum_readiness` | `scanId` | findings with reason, priority, recommended target algorithm and transition mode |
| `list_scans` | `limit`, `type` (opt) | recent scans |
| `list_signatures` | `language` (opt) | signature IDs and descriptions |

- **Every scan type produces a CycloneDX CBOM.**
  - Source scans already do.
  - Endpoint scans call the existing `CBOMEngine.ProcessEndpointScan` with the endpoint
    results. The `EndpointScanReport` stays as extra detail.
  - Network scans produce one CBOM covering every TLS service found (below).
  - `get_cbom` and `mirasec scan … --out` therefore work the same for all three, and
    `mirasec scan` exits with 1 when the CBOM has any quantum-vulnerable finding.
- **Network scanning: a full in-process pipeline** (maintainer's choice, 2026-12-06). It runs
  as one job claimed from the built-in queue (4.3a):
  1. Expand the targets. CIDRs are chunked with the existing chunking code, and
     `maxTargetsPerScan` still applies.
  2. Discover live hosts (`nmap -sn`).
  3. Port-scan the live hosts, using the default port list or `ports`.
  4. Run the existing TLS endpoint scanner on every port where TLS was found, with concurrency
     bounded by the existing semaphore settings.
  5. Store the host, port and OS records through the existing store methods. Build one CBOM
     from all endpoint results, and mark the scan completed or failed.

  Each stage sends progress (hosts found, ports scanned, endpoints analysed). Cancelling the
  request stops nmap through its process group.
- **`serve` uses the same pipeline.** One orchestrator replaces the three disconnected Valkey
  workers (`RunDiscoverWorker`, `RunPortscanWorker`, `RunEnrichWorker`), so there is a single
  code path, and the 503 response goes away.
- **Network scan IDs** are unique per submission, the same rule source scans use, so rescanning
  a subnet never collides with an earlier scan.
- **The network tool's description** says "only scan networks you own or are authorized to
  test". If `nmap` is not on PATH, the tool returns a clear error that points to the Docker setup.
- **Offensive TLS tests** stay off; no MCP input turns them on in v1.
- **Local path scans** skip the git clone and walk the folder in place, read-only. They skip
  `.git`, `node_modules`, `vendor` and build output folders. The CBOM's metadata records the path
  and, when the folder is a git checkout, the HEAD commit. Nothing is written into the scanned
  folder: the prototype's `<old-name>_file_languages.json` moves to a temp folder under the data dir. A test checks
  that the folder is unchanged after a scan.

### 4.5 Claude Code plugin and portable skills
The repo is the plugin and its own marketplace:
```
.claude-plugin/marketplace.json   name "mirasec", owner Mirastack Labs, plugins: [{name: "mirasec", source: "./plugin"}]
plugin/.claude-plugin/plugin.json name, description, version, author, repository, homepage, license, keywords
plugin/.mcp.json                  {"mirasec":{"command":"npx","args":["-y","mirasec@<version>","mcp"]}}
plugin/skills/quantum-scan/SKILL.md      when the user asks about crypto or quantum readiness: pick a scan tool, run it, summarize by priority, offer to write the CBOM
plugin/skills/quantum-remediate/SKILL.md explain a finding and propose a migration (hybrid ML-KEM, ML-DSA, larger symmetric keys), editing code only when the user asks
.agents/skills/                   byte-identical copies of plugin/skills/* for Codex, Gemini CLI, VS Code and Cursor; CI fails if they drift
```
- The plugin pins the npm version, which the release workflow stamps.
- Users install with `/plugin marketplace add mirastacklabs-ai/mirasec`, then
  `/plugin install mirasec@mirasec`.
- CI runs `claude plugin validate` on `.` and on `./plugin`, using the Claude Code npm package
  inside a Node container.

### 4.6 Distribution
**GoReleaser (OSS edition)** cross-compiles `mirasec`:
- platforms: `linux`, `darwin` and `windows`, each on `amd64` and `arm64`;
- `CGO_ENABLED=0`, which works because SQLite is pure-Go through modernc;
- outputs: archives, checksums and a GitHub Release.

**npm**
- A small Node script (`npm/build.mjs`) turns the GoReleaser output into these packages:
  - `mirasec`: the launcher. Its `bin` is a JS shim that `exec`s the platform binary, with
    `optionalDependencies` on every platform package and `"mcpName": "io.github.mirastacklabs-ai/mirasec"`.
  - `@mirastacklabs/mirasec-<os>-<arch>`: one per platform, each with `os` and `cpu` set and no install
    scripts.
- Publishing uses npm trusted publishing from GitHub Actions, through OIDC with no stored token.
- The first publish of each package may need a one-time token and a manual trusted-publisher
  setup on npmjs.com. That is a maintainer step (see section 6).

**Docker:** `ghcr.io/mirastacklabs-ai/mirasec:<version>`
- built in multiple stages on a Debian-slim base with `nmap` and CA certificates installed;
- labelled `io.modelcontextprotocol.server.name="io.github.mirastacklabs-ai/mirasec"`;
- entrypoint `mirasec`, default command `mcp`;
- pushed with `GITHUB_TOKEN`;
- the docs show mounting the project at `/workspace` for local scans.

**MCP registry**
- `server.json` uses schema `2025-12-11` and is named `io.github.mirastacklabs-ai/mirasec`.
- It lists two packages: npm `mirasec` and OCI `ghcr.io/mirastacklabs-ai/mirasec:<version>`, both
  stdio.
- It is published with `mcp-publisher login github-oidc`, with the publisher version pinned.

**Version bump before the tag.** A release starts with a version-bump PR that sets the same
version in all of these:
- `plugin/.claude-plugin/plugin.json`
- the pinned `mirasec@<version>` in `plugin/.mcp.json`
- `server.json`
- the npm templates

`scripts/bump-version.sh` does the edits. After the maintainer merges the PR, they push the tag.

**Release workflow:** a tag `v*` triggers these steps in order. Any failure stops the release.
1. Verify that every pinned version equals the tag. If not, fail.
2. test
3. GoReleaser
4. npm packages
5. Docker
6. MCP registry

The workflow never pushes to `main`.

**Versioning:** v1 ships as `0.1.0`.

### 4.7 Repo, CI and docs
**CI on every pull request:**
- `go test` (unit tests), `golangci-lint`, `gofmt`
- `gitleaks`
- `go-licenses`, which fails on anything other than Apache-2.0, MIT, BSD, ISC or MPL-2.0
  (approved) unless it is on the reviewed allowlist
- `claude plugin validate`
- the skill-mirror check
- the stdout-purity MCP test

**Docs**
- `README.md`:
  - what mirasec finds;
  - a quickstart per tool, with exact snippets from the research (Claude Code plugin,
    `claude mcp add`, Cursor, VS Code `servers`, Codex TOML, Gemini, Windsurf, Docker);
  - an example output;
  - limitations, including that detection is rule-based;
  - responsible use.
- `docs/architecture.md`, `docs/signatures.md`, `docs/licenses.md`, `SECURITY.md`,
  `CONTRIBUTING.md` (pointing at AGENTS.md), `CODE_OF_CONDUCT.md`, `LICENSE` (Apache-2.0).
- `docs/roadmap.md` with v1.1 SBOM and v1.2 accuracy.

### 4.8 Launch gate (the maintainer approves each outward step)
1. An Opus security audit of the snapshot and the MCP surface: input validation on paths and
   targets, path traversal in `outputPath`, stdout purity, and what `scan_network` can reach.
2. A clean-room test in a fresh `node` container:
   - `npx -y mirasec mcp` completes the handshake;
   - `scan_source` on a fixture repo returns findings;
   - in Claude Code, the plugin installs and the skill runs.
3. The maintainer approves each of these separately:
   - make the repo public;
   - push the tag;
   - npm publish;
   - Docker push;
   - MCP registry publish.

## 5. Left to the builder
- How `internal/app` is wired (a wrapper versus refactoring handlers), within 4.3.
- The exact skip list and size limits for local scans, and how the CBOM summary is capped.
- The Makefile target names, as long as AGENTS.md is updated to match.
- The GoReleaser config details and the npm shim implementation.
- Test fixtures: a small sample repo that uses RSA, ECDSA, AES and SHA-1, and a local TLS
  server.

## 6. Decisions log
| Decision | By |
|---|---|
| Snapshot-first new repo `mirasec`, private until launch; Apache-2.0 | Maintainer |
| One binary with `mcp`/`serve`/`scan`; npm plus Docker distribution | Maintainer |
| v1 packages what exists; v1.1 SBOM; v1.2 accuracy | Maintainer |
| Network scanning: a full in-process pipeline that produces quantum findings | Maintainer |
| Allow MPL-2.0 dependencies; keep MariaDB | Maintainer |
| Leak sweep flags every real organisation name for maintainer review | Maintainer |
| Endpoint scans produce a CBOM through `ProcessEndpointScan` | Claude (builder check) |
| Release versions are bumped by PR before tagging; the workflow never pushes to `main` | Claude (builder check) |
| `serve` binds to localhost by default; signatures embedded; go-sdk v1.9.0 | Claude (code facts) |
| Network scan IDs unique per submission; local scans never write into the folder | Claude (builder check) |
| Replace Valkey with a built-in event bus, the SQL job queue and an in-memory cache | Maintainer |
| Launch v0.1.0 on 2026-12-06. Network scanning (`scan_network`, the network pipeline, nmap in the image) moves to v0.2. The Valkey replacement stays in v0.1. | Maintainer |
| SQLite is the default storage in every mode, including `serve`; MariaDB is opt-in | Maintainer |
| Cross-platform binary and project (Linux/macOS/Windows; CI on all three) | Maintainer |
| npm: launcher `mirasec`; platform packages `@mirastacklabs/mirasec-<os>-<arch>` under the existing `mirastacklabs` npm org (frozen) | Maintainer |

## 7. Open for the maintainer (before release only)
These are not needed before building.
- **npm:** publish under the existing `mirastacklabs` npm org. Do the first publish of all 7 packages (with a
  one-time token kept in `.env.local`, never committed). Then register the GitHub trusted
  publisher for each package on npmjs.com.
- **Approve each launch-gate step** in 4.8.
