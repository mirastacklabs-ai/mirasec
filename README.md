# mirasec

Find the cryptography in your code and TLS endpoints that a quantum computer breaks, and get a CycloneDX 1.6 CBOM, from inside your AI tool or your CI.

## What it finds

- **Source code.** Crypto use in a local folder or a git URL (RSA, ECDSA, ECDH, AES, SHA-1 and similar), found with regex and manifest rules for C, C++, Go, Java, Python and Rust.
- **TLS endpoints.** Protocol version, cipher suites, certificate summary and CVE checks for a `host:port`.
- **CBOM.** Every scan produces a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).
- **Quantum priorities.** Each finding is classified against a quantum policy (NIST FIPS 203, 204 and 205), with a priority (P0 and below), a reason, a recommended target algorithm (for example ML-KEM-768 or ML-DSA-65) and a transition mode (hybrid by default).

Network scanning (CIDR ranges, port discovery) is coming in v0.2. It is not part of v0.1.0.

mirasec v0.1.0 runs on Linux, macOS and Windows (amd64 and arm64). It needs no config file, database or server.

## Quickstart: Claude Code plugin

```
/plugin marketplace add mirastacklabs-ai/mirasec
/plugin install mirasec@mirasec
```

Then ask "is this repo quantum-safe?" The plugin starts the MCP server through `npx` (needs Node.js) and adds two skills: `quantum-scan` and `quantum-remediate`.

## Other AI tools

Every tool runs the same command: `npx -y mirasec mcp`. It starts a stdio MCP server and needs Node.js.

### Claude Code (without the plugin)

```bash
claude mcp add --transport stdio mirasec -- npx -y mirasec mcp
```

### Cursor

Add to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "mirasec": {
      "command": "npx",
      "args": ["-y", "mirasec", "mcp"]
    }
  }
}
```

### VS Code

Add to `.vscode/mcp.json` (the root key is `servers`):

```json
{
  "servers": {
    "mirasec": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "mirasec", "mcp"]
    }
  }
}
```

### Codex

```bash
codex mcp add mirasec -- npx -y mirasec mcp
```

Or add this to `~/.codex/config.toml`:

```toml
[mcp_servers.mirasec]
command = "npx"
args = ["-y", "mirasec", "mcp"]
```

### Gemini CLI

Add to `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "mirasec": {
      "command": "npx",
      "args": ["-y", "mirasec", "mcp"]
    }
  }
}
```

### Windsurf

Add to `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "mirasec": {
      "command": "npx",
      "args": ["-y", "mirasec", "mcp"]
    }
  }
}
```

### Docker

Mount the project at `/workspace` so the server can read it:

```bash
docker run -i --rm -v "$PWD":/workspace ghcr.io/mirastacklabs-ai/mirasec
```

The image runs `mirasec mcp` by default. As an MCP server entry, use `docker` as the command and `["run","-i","--rm","-v","/path/to/project:/workspace","ghcr.io/mirastacklabs-ai/mirasec"]` as the arguments.

### MCP tools

The server exposes 7 tools:

| Tool | Inputs | What it does |
|---|---|---|
| `scan_source` | `path` or `gitUrl` (+ `branch`), `projectName` (optional), `waitSeconds` (optional) | Scan a local folder or a git repository. Returns counts by quantum priority, top findings with file and line, and a CBOM ID. |
| `scan_endpoint` | `target` (`host:port`), `sni` (optional), `waitSeconds` (optional) | Scan a TLS endpoint. Returns TLS version, cipher suites, certificate summary, CVE checks and quantum findings. |
| `get_scan_status` | `scanId` | Status, timestamps and the error if the scan failed. |
| `get_cbom` | `scanId` or `cbomId`, `outputPath` (optional) | Write the CycloneDX JSON to `outputPath`, or return a size-capped summary. |
| `get_quantum_readiness` | `scanId` | Findings with reason, priority, recommended target algorithm and transition mode. |
| `list_scans` | `limit`, `type` (optional) | Recent scans. |
| `list_signatures` | `language` (optional) | Detection signature IDs and descriptions. |

The scan tools wait up to `waitSeconds` (default 120, maximum 600). If the scan is not done by then, they return a `scanId` with status `running`. Call `get_scan_status` to follow up.

## CLI and CI usage

```bash
mirasec scan source ./my-repo --out cbom.json
mirasec scan source https://github.com/example/repo.git --out cbom.json
mirasec scan endpoint example.com:443 --out cbom.json
```

`mirasec scan` runs one scan in-process and writes the CBOM JSON to `--out`, or to stdout if `--out` is not given. A short summary goes to stderr. Exit codes:

| Code | Meaning |
|---|---|
| 0 | No quantum-vulnerable findings |
| 1 | Quantum-vulnerable findings |
| 2 | Error |

That makes it usable as a CI gate:

```bash
npx -y mirasec scan source . --out cbom.json   # a non-zero exit fails the CI step
```

Other commands:

- `mirasec mcp [--data-dir DIR]`: the stdio MCP server.
- `mirasec serve [--config FILE] [--addr 127.0.0.1:8020]`: the HTTP API. It binds to localhost by default and has no authentication.
- `mirasec version`: version, commit and build date.

Scan data is stored in SQLite under the data directory. The directory is chosen in this order: `--data-dir`, `$MIRASEC_DATA_DIR`, `${CLAUDE_PLUGIN_DATA}`, then the user cache directory plus `mirasec`. MariaDB is an opt-in storage option for `serve`, set in the config file.

## Example output

The summary that `scan source` prints to stderr looks like this (illustrative):

```
scan 4f0c1d2e: completed
  files scanned:        212
  crypto assets:        9
  quantum-vulnerable:   5   (P0: 3, P1: 2)
  top findings:
    P0  RSA-2048        src/auth/signer.go:41      -> ML-DSA-65 (hybrid)
    P0  ECDH P-256      src/tls/client.go:88       -> ML-KEM-768 (hybrid)
    P1  SHA-1           src/legacy/hash.py:12      -> SHA-256 or SHA-3
  cbom: cbom.json (CycloneDX 1.6)
exit status 1
```

Field names, counts and priority labels in real output depend on your code and the scanner version.

## Limitations

- **Detection is rule-based.** Source detection uses regex and manifest rules, not data-flow analysis. Expect false positives and misses. An absence of findings is not proof that code is safe.
- Source scans find crypto that is visible in code and manifests. They do not produce a full software bill of materials.
- Live progress events are per process. With several `serve` instances sharing one MariaDB database, an instance that did not run the scan reads its events from the database.
- `mirasec serve` has no authentication. It binds to `127.0.0.1` by default. Only bind it to other addresses on a network you trust.
- Network scanning is not in v0.1.0. See the [roadmap](docs/roadmap.md).

## Responsible use

Scan only code, hosts and networks that you own or are authorized to test.

## Documentation

- [Architecture](docs/architecture.md)
- [Signatures](docs/signatures.md)
- [Dependency licenses](docs/licenses.md)
- [Roadmap](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md), [Security](SECURITY.md), [Code of Conduct](CODE_OF_CONDUCT.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
