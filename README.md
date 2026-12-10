# mirasec

Find the quantum-vulnerable cryptography in your code and TLS endpoints, and get a CycloneDX 1.6 CBOM, from inside any MCP-capable AI tool or your CI.

## Why mirasec

Governments now set dates for moving off quantum-vulnerable public-key cryptography. You can't plan that move without an inventory of what you use.

- **US Executive Order 14412** (signed 2026-06-22) requires federal high value assets and high impact systems to use post-quantum cryptography (PQC) for key establishment by 2030-12-31 and for digital signatures by 2031-12-31. It also tells CISA to publish minimum elements for a cryptographic bill of materials (CBOM) within 270 days. mirasec's output is a CBOM. That guidance isn't published yet, and mirasec makes no claim to meet it.
- **NIST IR 8547**: NIST will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards after 2035.
- Other governments, including the UK NCSC, the EU and Canada, set similar timelines. See [docs/deadlines.md](docs/deadlines.md).
- See also the [NSA's December 2026 advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

Industry says the same. In its [joint statement on transition to post-quantum cryptography](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography) (December 2, 2026), Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, and Oracle wrote: "We strongly support the guidance issued by the U.S. government urging organizations to move to the algorithms in the National Institute of Standards and Technology (NIST) Post-Quantum Cryptography (PQC) standards and to accelerate the migration as soon as possible." No endorsement or affiliation implied.

mirasec is an open-source scanner for that first step. It inventories cryptography and reports which parts are at risk from a future cryptographically relevant quantum computer.

- Works with any MCP client and any model.
- One binary, local SQLite. Nothing leaves your machine.
- Output is a CycloneDX 1.6 CBOM, schema-validated. SARIF and a GitHub Action are for CI. Deadline profiles are selected with `--profile`.
- Signed releases.

## What it finds

- **Source code.** Crypto use in a local folder or a git URL (RSA, ECDSA, ECDH, AES, SHA-1 and similar), found with regex and manifest rules for C, C++, Go, Java, Python and Rust.
- **TLS endpoints.** Protocol version, cipher suites, certificate summary and CVE checks for a `host:port`.
- **CBOM.** Every scan produces a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).
- **Quantum priorities.** Each finding is classified against a quantum policy (NIST FIPS 203, 204 and 205), with a priority (P0 to P3), a reason, a recommended target algorithm (for example ML-KEM-768 or ML-DSA-65) and a transition mode (hybrid by default).

Network scanning (CIDR ranges, port discovery) is coming in v0.2. It is not part of v0.1.0.

mirasec v0.1.0 runs on Linux, macOS and Windows (amd64 and arm64). It needs no config file, database or server.

## Quick start

mirasec is a stdio MCP server, so it works with any MCP client. `mirasec setup` registers it in your harness and installs the Agent Skills (needs Node.js for `npx`):

```bash
npx -y mirasec setup <harness>     # one harness, for example: cursor, codex, gemini, vscode
npx -y mirasec setup all           # every supported harness whose config directory already exists
npx -y mirasec setup list          # supported harnesses and what is configured
```

Add `--dry-run` to see a diff first. It backs up each file it edits and touches only the `mirasec` entry. For the full behaviour and the flags (`--scope`, `--force`, `--no-skills`, `--launcher`), see [docs/setup.md](docs/setup.md). Then ask your agent "is this repo quantum-safe?".

For harnesses that setup configures manually (its config is JSONC or YAML, or its path is not confirmed), it prints the snippet and path instead of writing. Every harness below runs the same server command: `npx -y mirasec mcp`.

**Windows.** `npx` is a `.cmd` shim that many harnesses cannot spawn directly. Use `cmd` as the command and `["/c", "npx", "-y", "mirasec", "mcp"]` as the arguments (`mirasec setup` does this for you).

### Claude Code

Plugin (MCP server plus the `quantum-scan` and `quantum-remediate` skills):

```
/plugin marketplace add mirastacklabs-ai/mirasec
/plugin install mirasec@mirasec
```

Or only the MCP server:

```bash
claude mcp add --transport stdio --scope user mirasec -- npx -y mirasec mcp
```

Pinning the version (`npx -y mirasec@<ver> mcp`) is preferred, so upgrades are deliberate; see [docs/setup.md](docs/setup.md).

Project scope: put this in `.mcp.json` (`mirasec setup claude-code --scope project` writes it):

```json
{ "mcpServers": { "mirasec": { "type": "stdio", "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### Codex

```bash
codex mcp add mirasec -- npx -y mirasec mcp
```

Or add this to `~/.codex/config.toml` (or `.codex/config.toml` in a trusted project). Raise the timeouts: the defaults (10 s startup, 60 s per tool call) are short for an `npx` cold start.

```toml
[mcp_servers.mirasec]
command = "npx"
args = ["-y", "mirasec", "mcp"]
startup_timeout_sec = 60
tool_timeout_sec = 120
```

### OpenCode

`opencode.json` (project) or `~/.config/opencode/opencode.json`. The shape depends on your OpenCode version; this is the newer one (`mcp.servers.<name>`). Older versions put the entry directly under `mcp.<name>`, so check your version's docs.

```json
{ "mcp": { "servers": { "mirasec": { "type": "local", "command": ["npx", "-y", "mirasec", "mcp"], "protocol": "legacy" } } } }
```

### VS Code (GitHub Copilot)

[Install in VS Code](vscode:mcp/install?%7B%22name%22%3A%22mirasec%22%2C%22type%22%3A%22stdio%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22mirasec%22%2C%22mcp%22%5D%7D)

Native format: `~/.copilot/mcp-config.json` (or `$COPILOT_HOME`), or `.mcp.json` in the workspace root:

```json
{ "mcpServers": { "mirasec": { "type": "stdio", "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

The editor's own `.vscode/mcp.json` uses `servers` as the root key instead:

```json
{ "servers": { "mirasec": { "type": "stdio", "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### Cursor

[Add to Cursor](cursor://anysphere.cursor-deeplink/mcp/install?name=mirasec&config=eyJjb21tYW5kIjoibnB4IiwiYXJncyI6WyIteSIsIm1pcmFzZWMiLCJtY3AiXX0%3D)

If the link does nothing in your Cursor version, add this to `~/.cursor/mcp.json` or `.cursor/mcp.json`:

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### Gemini CLI

`~/.gemini/settings.json` or `.gemini/settings.json`. The `timeout` is in milliseconds.

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"], "timeout": 600000 } } }
```

### Windsurf

Windsurf's config location is split. Use `~/.codeium/windsurf/mcp_config.json`, or `~/.config/devin/mcp_config.json` / `.devin/mcp_config.json` if your install is managed by Devin:

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### Claude Desktop

Settings, Developer, Edit Config. On macOS the file is `~/Library/Application Support/Claude/claude_desktop_config.json`; on Windows and Linux use the path that Edit Config opens.

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

A GUI app may not have Node.js on its PATH. If `npx` is not found, install the `mirasec` binary and use `mirasec setup claude-desktop --launcher binary`.

### Zed

User `settings.json` (`~/.config/zed/settings.json`). Zed uses `context_servers`, not `mcpServers`:

```json
{ "context_servers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"], "env": {} } } }
```

### Cline

Open the MCP Servers panel and choose Configure to edit `cline_mcp_settings.json` (the file's location depends on how you run Cline; the CLI keeps it at `~/.cline/data/settings/cline_mcp_settings.json`):

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### Goose

[Add to Goose](goose://extension?cmd=npx&arg=-y&arg=mirasec&arg=mcp&id=mirasec&name=mirasec&description=Quantum-safe%20crypto%20scanner)

Or add this to `~/.config/goose/config.yaml` (`timeout` is in seconds):

```yaml
extensions:
  mirasec: { type: stdio, name: mirasec, enabled: true, cmd: npx, args: ["-y", "mirasec", "mcp"], timeout: 300 }
```

### Amp

`~/.config/amp/settings.json` (a workspace `.amp/settings.json` needs your approval):

```json
{ "amp.mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### Kiro

`~/.kiro/settings/mcp.json` or `.kiro/settings/mcp.json`:

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### JetBrains Junie

`~/.junie/mcp/mcp.json` or `.junie/mcp/mcp.json`:

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

### Roo Code

`.roo/mcp.json` in the project (the global `mcp_settings.json` lives in the extension's storage):

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

Other MCP clients: register a stdio server with the command `npx` and the arguments `-y mirasec mcp`. JetBrains AI Assistant takes the same `mcpServers` JSON in Settings, Tools, AI Assistant, MCP.

### Docker

Mount the project at `/workspace` so the server can read it:

```bash
docker run -i --rm -v "$PWD":/workspace ghcr.io/mirastacklabs-ai/mirasec
```

The image's default command is `mcp`, so the line above starts the stdio MCP server. As an MCP server entry, use `docker` as the command and `["run","-i","--rm","-v","/path/to/project:/workspace","ghcr.io/mirastacklabs-ai/mirasec"]` as the arguments.

### MCP tools

The server exposes 7 tools:

| Tool | Inputs | What it does |
|---|---|---|
| `scan_source` | `path` or `gitUrl` (+ `branch`), `projectName` (optional), `wait_seconds` (optional) | Scan a local folder or a git repository. Returns counts by quantum priority, top findings with file and line, and a CBOM ID. |
| `scan_endpoint` | `target` (`host:port`), `sni` (optional), `wait_seconds` (optional) | Scan a TLS endpoint. Returns TLS version, cipher suites, certificate summary, CVE checks and quantum findings. |
| `get_scan_status` | `scanId` | Status, timestamps and the error if the scan failed. |
| `get_cbom` | `scanId` or `cbomId`, `outputPath` (optional), `overwrite` (optional) | Write the CycloneDX JSON to `outputPath`, or return a summary with the document attached. The document is CycloneDX 1.6; mirasec extras live in `metadata.properties` as `mirasec:*` entries with JSON-string values. An existing `outputPath` is not replaced unless `overwrite` is `true`. |
| `get_quantum_readiness` | `scanId`, `profile` (optional: a jurisdiction deadline profile, default none) | Findings with reason, priority, recommended target algorithm and transition mode. |
| `list_scans` | `limit` (optional, default 20, max 100), `type` (optional: `sourcecode` or `endpoint`) | Recent scans, newest first. |
| `list_signatures` | `language` (optional) | Detection signature IDs and descriptions. |

The scan tools wait up to `wait_seconds` (default 25, maximum 50, kept under common client timeouts). If the scan is not done by then, they return a `scanId` with status `running`; call `get_scan_status` to follow up. A scan still running stops if the MCP client disconnects.

## Agent Skills

mirasec ships two skills in the open [Agent Skills](https://agentskills.io) format (a `SKILL.md` with `name` and `description` frontmatter): `quantum-scan` and `quantum-remediate`. They come from three places:

- **The Claude Code plugin** bundles them with the MCP server.
- **`mirasec setup <harness>`** copies them into the harness's skills directory (`--no-skills` skips this). Most harnesses read the shared `~/.agents/skills` or a project's `.agents/skills`; others have their own directory, listed in [docs/setup.md](docs/setup.md).
- **`.agents/skills/` in this repository** is the canonical copy. Copy a skill folder into your harness's skills directory by hand if you prefer.

## CLI and CI usage

```bash
mirasec scan source ./my-repo --out cbom.json
mirasec scan source https://github.com/example/repo.git --out cbom.json
mirasec scan endpoint example.com:443 --out cbom.json
```

Add `--profile <id>` to show each finding's migration deadline under a jurisdiction (`nist-ir8547`, `us-eo14412`, `uk-ncsc`, `eu`, `ca-cccs`). The dates and quotes are in [docs/deadlines.md](docs/deadlines.md).

Skip more of a source tree with `--exclude-dir <name>` and `--exclude-ext <.ext>` (both repeatable; a name is exact and case-sensitive, with no glob patterns, and matches a directory at any depth; an extension is a case-insensitive file-name suffix such as `.pb.go`). They add to the built-in skips (`.git`, `.github`, `node_modules`, `build`, `dist`, `target`, virtualenvs and similar, plus `.md`, `.markdown`, `.rst` files). The same lists can be set for every scan, including the MCP `scan_source` tool and the HTTP API, in mirasec's own config file (`<data-dir>/config.yaml` or `--config`), never in a file inside the scanned tree:

```yaml
scan:
  excludeDirs: [generated, third_party]
  excludeExts: [.pb.go, .min.js]
```

Excluded files are not scanned and do not count towards coverage. A user exclusion does not make the scan `incomplete`, but it is always shown: the stderr summary, a `Coverage.Reasons` entry (also in MCP `get_quantum_readiness`), SARIF `run.properties.exclusions` (`dirs`, `exts`, `skippedFiles`) and the CBOM properties `mirasec:scan.excludeDirs`, `mirasec:scan.excludeExts` and `mirasec:walk.skippedExcluded`. An entry that matched nothing is reported as well, and mirasec warns when the config file lies inside the scanned tree. When a pattern hits the 200-matches-per-file cap, one log line per scan reports the count and a few `file:signature` examples; the SARIF `run.properties.truncation` (`patterns`, `files`, `droppedMatches`) carries the same totals when matches were dropped, as do the CBOM properties `mirasec:walk.truncatedPatterns` and `mirasec:walk.truncatedFiles` (one pair per file and signature).

`mirasec scan` runs one scan in-process and writes the CBOM JSON to `--out`, or to stdout if `--out` is not given. A short summary goes to stderr. Exit codes:

| Code | Meaning |
|---|---|
| 0 | Complete scan, no quantum-vulnerable findings |
| 1 | Quantum-vulnerable findings (any scope: main, test or vendored; with `--fail-on main`, main scope only) |
| 2 | Usage error, failed scan or timeout |
| 3 | `incomplete`: no vulnerable findings, but a language with crypto-relevant files has no public-key rules, or matches were dropped at the scan caps |

The second line of the summary on stderr is `result: vulnerable | incomplete | no-vulnerable-findings` and lists coverage per language, so a clean exit code is never reported when mirasec had no rules for your code. Treat exit 3 as "not checked", not as "clean". See [Limitations](#limitations).

`--fail-on main` (source scans; default `any`) makes only vulnerable findings in main scope exit 1. Findings in test and vendored paths are still reported in the output; with none in main scope the exit is 0, or 3 if coverage is incomplete. Endpoint findings have no scope, so `scan endpoint` rejects `--fail-on main`.

That makes it usable as a CI gate:

```bash
npx -y mirasec scan source . --out cbom.json   # a non-zero exit fails the CI step
```

Other commands:

- `mirasec mcp [--data-dir DIR]`: the stdio MCP server.
- `mirasec serve [--config FILE] [--addr 127.0.0.1:8020] [--allowed-host NAME]... [--allow-private-git-hosts]`: the HTTP API. It binds to `127.0.0.1` by default and has no authentication; it warns if you bind a non-loopback address. See Limitations for the request guard and `--allowed-host`.
- `mirasec version`: version, commit and build date.

Scan data is stored in SQLite under the data directory. The directory is chosen in this order: `--data-dir`, `$MIRASEC_DATA_DIR`, `${CLAUDE_PLUGIN_DATA}`, then the user cache directory plus `mirasec`. MariaDB is opt-in (config file only) and experimental in v0.1.

Press Ctrl+C (SIGINT) to cancel running scans in `mirasec scan` and to shut `serve` down cleanly.

## Example output

Real output from `mirasec scan source testdata/fixtures/cryptoapp` (the small fixture in this repository; its Go, Java and Python files use RSA, EC and AES). The summary goes to stderr, the CBOM JSON to stdout, and the exit status is 1 because quantum-vulnerable findings were found:

```
scan 01a24c18-66f2-7cd7-a1c9-84fa47069145 completed: 10 vulnerable finding(s) (P0=10)
result: vulnerable
by scope: main=10 test=0 vendored=0
coverage: complete
  go  2 files  public-key rules: yes  packs: go-pk-ext@0.1.2,go-pk-nacl@0.1.2,go-pk-stdlib@0.1.2,go-quantum-algos@0.1.2,go-tls@0.1.2
  java  3 files  public-key rules: yes  packs: java-pk-tls@0.1.2
  python  1 files  public-key rules: yes  packs: python-public-key@0.1.2,python-quantum-algos@0.1.2,python-tls@0.1.2
  [P0] RSA at Crypto.java:7: public_key_shor
  [P0] EC at Crypto.java:11: public_key_shor
  [P0] RSA at KeyGen.java:5: public_key_shor
  [P0] RSA/ECB/PKCS1PADDING at Wrap.java:5: public_key_shor
  [P0] RSA at crypto_util.py:8: public_key_shor -> ML-DSA-65
  [P0] EC at crypto_util.py:9: public_key_shor -> ML-DSA-65
  [P0] SECP256R1 at crypto_util.py:9: public_key_shor -> ML-DSA-65
  [P0] RSA at main.go:15: public_key_shor
  [P0] ECDSA at main.go:25: public_key_shor -> ML-DSA-65
  [P0] EC at main.go:25: public_key_shor -> ML-DSA-65
exit status 1
```

An excerpt of the CBOM JSON on stdout (28 KB in total; the scan ID and the bom-refs differ on every run). Each algorithm is one component and lists every site in `evidence.occurrences`:

```json
{
  "components": [
    {
      "bom-ref": "dd361438-ff76-5cef-a514-771c3fd4ba4b",
      "cryptoProperties": {
        "algorithmProperties": {
          "cryptoFunctions": ["keygen", "encrypt", "decrypt", "sign", "verify"],
          "primitive": "pke"
        },
        "assetType": "algorithm",
        "oid": "1.2.840.113549.1.1.1"
      },
      "evidence": {
        "occurrences": [
          {
            "additionalContext": "KeyPairGenerator rsa = KeyPairGenerator.getInstance(\"RSA\");",
            "line": 7,
            "location": "Crypto.java",
            "offset": 32
          },
          {
            "additionalContext": "key, _ := rsa.GenerateKey(rand.Reader, 2048)",
            "line": 15,
            "location": "main.go",
            "offset": 12
          },
          ...
        ]
      },
      "name": "RSA",
      "properties": [
        { "name": "mirasec:language", "value": "go,java,python" },
        { "name": "mirasec:scope", "value": "main" },
        { "name": "mirasec:usage", "value": "signature" }
      ],
      "type": "cryptographic-asset"
    },
    ...
```

Counts, priorities and the findings themselves depend on your code and the scanner version.

The full CBOM for this fixture is in [docs/examples/cbom-cryptoapp.json](docs/examples/cbom-cryptoapp.json); mirasec's tests validate it against the official CycloneDX 1.6 JSON schema.

## Limitations

- **Coverage is per language, and mirasec says so.** Public-key rules exist for the languages listed in the coverage section of every result (CLI summary, CBOM property `mirasec:coverage`, SARIF `run.properties.coverage`, MCP `coverage`). A language with crypto-relevant files and no public-key rules makes the result `incomplete` (exit 3), never `no-vulnerable-findings`.
- **Languages with public-key rules:** C, C++, Go, Java and the JVM family, Python, JavaScript/TypeScript, Rust, Ruby, PHP, C#, Swift, and shell scripts (`openssl` and `ssh-keygen` calls). Every other language with crypto-relevant files is reported as `not-covered`. Every language that has a rule pack is always scanned; a `source_code_languages` list in mirasec's config can only add languages, and a list that omits a covered language logs a warning.
- **TLS cipher-suite strings are not detected in source.** Cipher-suite lists such as `ECDHE-RSA-AES256-GCM-SHA384`, Go `tls.TLS_*` constants and OpenSSL `SSL_CTX_set_cipher_list` arguments are not sites. Only key-exchange group lists, context creation, certificate and key loads are. Cipher suites are reported for live endpoints by `scan endpoint`, from the handshake.
- **A bare TLS group-name literal outside TLS** (for example `"P-256"` or `"X25519"` passed to `EVP_PKEY_Q_keygen` or `EVP_PKEY_CTX_new_from_name`, or a curve-name table) also yields a `TLS-KEX-CLASSICAL` protocol asset on that line.
- **SM2** (`EVP_PKEY_SM2`, `NID_sm2`, `SM2_sign`/`SM2_verify`/`SM2_encrypt`/`SM2_decrypt`, GmSSL 3 `sm2_*` functions, `"SM2"` names) is detected in C and C++ since v0.1.5, as a quantum-vulnerable ECC algorithm (P0, like ECDSA).
- **Not detected:** algorithms chosen at runtime from config files or flags (reported as configurable where the API is visible), data flow through variables and constants defined in other files, and compiled code or closed binaries. Manifest-level library detection is a hint only. Shell scripts are covered for `openssl` key and parameter generation (`genrsa`, `gendsa`, `dsaparam`, `dhparam`, `ecparam`, `genpkey -algorithm <literal>`, `req -newkey`), signing keys (`req -x509 -key`, `x509 -signkey`), `rsautl`, and `ssh-keygen -t`; `pkeyutl`, `dgst -sign` and `ssh-keygen` without `-t` are reported as heuristics. See [signatures](docs/signatures.md#shell-scripts) for what shell scanning cannot see.
- **Detection is rule-based.** Source detection uses regex and manifest rules, not data-flow analysis. Expect false positives and misses. An absence of findings is not proof that code is safe.
- Source scans find crypto that is visible in code and manifests. They do not produce a full software bill of materials.
- Live progress events are per process. With several `serve` instances sharing one MariaDB database, an instance that did not run the scan reads its events from the database.
- `mirasec serve` has no authentication. It binds to `127.0.0.1` by default and warns on any other address. Only bind it elsewhere on a network you trust.
- `serve` accepts only `https://`, `ssh://` and `git@` git URLs, but it can still reach internal hosts such as `https://localhost`. Who may call the API, and so which hosts it may reach, is the operator's responsibility.
- `serve` guards every route against browser attacks (CSRF and DNS rebinding). The `Host` header must be `localhost`, `127.0.0.1` or `[::1]` on a loopback bind (421 otherwise). On a non-loopback bind only the bind host and the names you pass with `--allowed-host` (repeatable) are accepted, so behind a proxy or in Docker add every name clients use. A request with an `Origin` header that is not same-origin is refused (403). `POST`, `PUT`, `PATCH` and `DELETE` need `Content-Type: application/json` (415). `curl` and other non-browser clients are unaffected as long as they send that header. Server-Sent Events (`GET .../events`) work as before. On a non-loopback bind, `POST /api/v1/scan` also refuses `ssh://`/scp-form git URLs and hosts that are, or resolve to, private, loopback, link-local or special-use addresses (400); `--allow-private-git-hosts` (config `server.allow_private_git_hosts`) lifts that. The same policy is enforced again when a queued job is cloned, queued local-path jobs are failed (no server-filesystem reads), and go-git's ssh, git, file and http transports are disabled in such a `serve` process. Endpoint scans (`POST /api/v1/scan/endpoint`) dial any host:port a client supplies, so a non-loopback `serve` lets clients probe hosts the server can reach: use `--allowed-host`, a firewall or an authenticating proxy. A queue worker that loses its lease can still persist engine results for at most lease/3 before it stops (terminal status is fenced). See [docs/setup.md](docs/setup.md).
- git URLs with credentials (`https://user:token@host/...`) are rejected, so tokens never reach logs or the scan list. `ssh://` and `git@host:path` URLs use the SSH agent of the user running mirasec, so a caller of `serve` (or an MCP client) can clone anything those keys reach. Treat `serve` as a tool for trusted callers only.
- Queue mode of `serve` (several instances on one MariaDB) is at-least-once: after a crash or a stalled lease a scan can run again, and a job can be picked up by two workers in rare races. Results are idempotent per scan id, but a scan can be repeated.
- MariaDB storage is opt-in and experimental in v0.1. SQLite is the default and the tested path.
- Network scanning (CIDR ranges, port discovery) arrives in v0.2. See the [roadmap](docs/roadmap.md).

## Responsible use

Scan only code, hosts and networks that you own or are authorized to test.

## Documentation

- [Setup for each harness](docs/setup.md)
- [Architecture](docs/architecture.md)
- [Signatures](docs/signatures.md)
- [Dependency licenses](docs/licenses.md)
- [Verify a release](docs/verify.md) (signatures, provenance, SBOMs)
- [Roadmap](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Code of Conduct](CODE_OF_CONDUCT.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
