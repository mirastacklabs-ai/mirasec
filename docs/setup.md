# `mirasec setup`

`mirasec setup <harness>` registers the mirasec MCP server in your AI coding harness and installs the
mirasec Agent Skills (`quantum-scan`, `quantum-remediate`). It edits files you own, so it is conservative:

- It backs up the file first to `<file>.mirasec.bak` (an existing backup is never overwritten; a numbered one is made).
- It adds or replaces only the `mirasec` entry. Every other key keeps its value and its order; the file's formatting is normalised to 2-space indentation.
- It writes atomically (temp file and rename), keeps the file mode, follows symlinks (a dotfile link survives), and never deletes anything.
- It is idempotent: a second run says "already configured" and writes nothing.
- It never edits JSONC (comments, trailing commas) or YAML. It prints the exact snippet and path instead ("manual").
- `--dry-run` prints a unified diff and writes nothing.

```
mirasec setup list [--scope user|project]
mirasec setup <harness|all> [--scope user|project] [--dry-run] [--no-skills] [--force] [--launcher npx|binary]
```

| Flag | Meaning |
|---|---|
| `--scope` | `user` (your home directory, default) or `project` (the current directory). |
| `--dry-run` | Show what would change; write nothing. |
| `--no-skills` | Configure MCP only. |
| `--force` | Replace an existing `mirasec` entry, and overwrite skills you modified (they are backed up). |
| `--launcher` | `npx` (default, `npx -y mirasec mcp`) or `binary` (this executable's absolute path plus `mcp`). |

`setup all` configures every auto harness whose config directory already exists. It never creates a new harness's directory.
Skills directories shared by several harnesses (for example `~/.agents/skills`) are installed once. Existing identical skills are
skipped; locally modified ones are kept and reported as "skipped (modified locally)" ("differs from the bundled version") unless you pass `--force`. With `--force` the previous version is saved under `<user cache dir>/mirasec/skill-backups/<timestamp>/<skill>/`, never inside a skills directory.

## Claude Code: install, upgrade, verify

**Install, plugin route** (MCP server plus the `quantum-scan` and `quantum-remediate` skills):

```
/plugin marketplace add mirastacklabs-ai/mirasec
/plugin install mirasec@mirasec
```

The plugin's `plugin/.mcp.json` pins the server to an exact version (`npx -y mirasec@0.1.2 mcp`), so a plugin release always starts the matching server.

**Install, MCP server only**, pinned:

```bash
claude mcp add --transport stdio --scope user mirasec -- npx -y mirasec@0.1.2 mcp
```

An unpinned `npx -y mirasec mcp` reuses npx's cache and can keep running an old version after a release.

**Upgrade.** A running Claude Code session keeps the server it started with, so upgrading is three steps:

1. `/plugin marketplace update mirasec`
2. `/plugin update mirasec@mirasec`
3. Quit Claude Code completely and start it again (`/mcp` reconnect is not enough to change the version).

For the pinned `claude mcp add` route, remove and re-add the server with the new version (`claude mcp remove mirasec`, then the `add` command above with the new `<ver>`), then restart.

**Verify.** Run `npx -y mirasec@0.1.2 version` (or `mirasec version`) for the CLI version. For the running server, the MCP `initialize` result carries `serverInfo.version`; `/mcp` in Claude Code shows the server and its tools. If the version is not the one you installed, a stale npx cache or an old session is the usual cause.

**One server per session is expected.** Each Claude session (the `claude` CLI, the desktop app, each open window) starts its own `mirasec mcp` process, and they all share the default SQLite database in the data directory. Two `mirasec mcp` processes with two sessions open is normal, not a bug.

MCP servers cannot install skills. The `quantum-scan` and `quantum-remediate` skills come only through the plugin or `mirasec setup`.

## Harnesses

"auto" harnesses are written by the command. "manual" ones print the snippet and the path (the harness's config is JSONC or YAML, or
its path or shape is not confirmed); skills are still installed for them.

| Id | User-scope config | Project-scope config | Mode | Skills dir (user / project) |
|---|---|---|---|---|
| `claude-code` | `~/.claude.json` (use `claude mcp add`) | `.mcp.json` | manual (user), auto (project) | `~/.claude/skills` / `.claude/skills` |
| `codex` | `~/.codex/config.toml` | `.codex/config.toml` | auto | `~/.agents/skills` / `.agents/skills` |
| `opencode` | `~/.config/opencode/opencode.json` | `opencode.json` | manual | `~/.agents/skills` / `.agents/skills` |
| `vscode` | `~/.copilot/mcp-config.json` (`$COPILOT_HOME`) | `.mcp.json` | auto | `~/.agents/skills` / `.agents/skills` |
| `cursor` | `~/.cursor/mcp.json` | `.cursor/mcp.json` | auto | `~/.cursor/skills` / `.agents/skills` |
| `gemini` | `~/.gemini/settings.json` | `.gemini/settings.json` | auto | `~/.agents/skills` / `.agents/skills` |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` or `~/.config/devin/mcp_config.json` | `.devin/mcp_config.json` | manual | `~/.agents/skills` / `.agents/skills` |
| `claude-desktop` | macOS `~/Library/Application Support/Claude/claude_desktop_config.json` | none | auto (macOS), manual (Windows, Linux) | none |
| `zed` | `~/.config/zed/settings.json` (`context_servers`) | `.zed/settings.json` | manual | `~/.agents/skills` / `.agents/skills` |
| `cline` | `~/.cline/data/settings/cline_mcp_settings.json` (CLI; IDE path varies) | none | manual | `~/.cline/skills` / `.cline/skills` |
| `goose` | `~/.config/goose/config.yaml` | none | manual (YAML) | `~/.agents/skills` / `.agents/skills` |
| `amp` | `~/.config/amp/settings.json` (`amp.mcpServers`) | `.amp/settings.json` | manual | `~/.config/agents/skills` / `.agents/skills` |
| `kiro` | `~/.kiro/settings/mcp.json` | `.kiro/settings/mcp.json` | auto | `~/.kiro/skills` / `.kiro/skills` |
| `roo` | extension storage (varies) | `.roo/mcp.json` | manual (user), auto (project) | `~/.agents/skills` / `.agents/skills` |
| `junie` | `~/.junie/mcp/mcp.json` | `.junie/mcp/mcp.json` | auto | `~/.agents/skills` / `.agents/skills` |

Notes:

- Codex gets `startup_timeout_sec = 60` and `tool_timeout_sec = 120` (the defaults, 10 s and 60 s, are too short for `npx` cold starts; scan tools return within 50 s by design).
  Its TOML is edited textually: the block is appended, never re-serialized. An inline `mcp_servers = { ... }` or dotted-key form is left alone (manual).
- Gemini CLI gets `"timeout": 600000`. VS Code gets `"type": "stdio"`.
- On Windows the `npx` launcher is written as `cmd /c npx -y mirasec mcp` (npx is a `.cmd` shim harnesses cannot spawn directly). GUI harnesses may still lack Node on their PATH; use `--launcher binary` in that case.
- With `--scope project`, `claude-code` and `vscode` share `.mcp.json` and get one entry (`"type": "stdio"`, `command`, `args`); `setup all` writes it once.
- The Claude Code plugin ships the same skills; skip them with `--no-skills` if you installed the plugin.
- OpenCode's shape differs between versions (V2 `mcp.servers.<name>`, V1 `mcp.<name>`), so it stays manual.

## Manual snippets

Cursor, Windsurf, Claude Desktop, Cline, Kiro, Roo, Junie (`mcpServers`):

```json
{ "mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

Zed (`context_servers`):

```json
{ "context_servers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"], "env": {} } } }
```

Amp:

```json
{ "amp.mcpServers": { "mirasec": { "command": "npx", "args": ["-y", "mirasec", "mcp"] } } }
```

Goose (`config.yaml`):

```yaml
extensions:
  mirasec: { type: stdio, name: mirasec, enabled: true, cmd: npx, args: ["-y", "mirasec", "mcp"], timeout: 300 }
```

OpenCode (V2):

```json
{ "mcp": { "servers": { "mirasec": { "type": "local", "command": ["npx", "-y", "mirasec", "mcp"], "protocol": "legacy" } } } }
```

Claude Code (user scope): `claude mcp add --transport stdio --scope user mirasec -- npx -y mirasec mcp`

## `mirasec serve`: git hosts on a non-loopback bind

`serve` has no authentication. On a loopback `--addr` (the default) `POST /api/v1/scan` accepts any `https://`, `ssh://` or `git@host:path` git URL. On a non-loopback `--addr` it accepts only `https://` URLs whose host is not private, loopback, link-local or otherwise special-use: the host is resolved and every address must be public (unresolvable hosts are refused), so a request cannot make the server clone from internal services. `ssh://` and scp-form URLs are refused. To scan internal git hosts, opt in with `--allow-private-git-hosts` or `server.allow_private_git_hosts: true` in the config file. The CLI and the MCP server (local, stdio) are unaffected. The request-time check is the early 400. The clone itself is also fenced, so a job that reached the queue some other way (another instance sharing the MariaDB database, or a job queued before a restart without the flag) is vetted by the instance that clones it: right before any network access the clone re-runs the same check (https only, public hosts only; `ssh://`, scp-form, `git://`, `file://`, `http://` and local paths are refused). A queued local-path job (one that names a folder instead of a git URL, which only the CLI and MCP create) is failed as well, so a restrictive `serve` never reads its own filesystem on a job's behalf. The policy is decided at startup, before any scan worker runs, and `serve` then replaces go-git's process-global transports for its lifetime: https goes through a transport that refuses private destinations at dial time (so redirects and DNS rebinding cannot reach them), ignores `HTTP(S)_PROXY` and refuses redirects to non-https, and the ssh, git, file and http transports refuse every connection. CLI, MCP and loopback `serve` keep the default transports.

**Endpoint scans are not restricted.** `POST /api/v1/scan/endpoint` dials the caller-supplied host:port by design (scanning internal TLS services is the point). A non-loopback `serve` therefore lets any client that can reach it probe hosts the server can reach. Protect it with `--allowed-host`, a firewall, or a reverse proxy that authenticates.

**Scan queue ownership.** A queue job carries a random claim token; heartbeat and the terminal status write (including the recorded error) require it, so a worker whose lease expired and whose job was reclaimed cannot overwrite the new owner. Results the engine persists while running (CBOM, assets, findings, progress events) are not fenced: after the lease expires a stale worker can still write them until its next heartbeat notices (at most lease/3 plus cancel latency). Endpoint report persistence is skipped once the loss is known.
