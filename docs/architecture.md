# Architecture

mirasec v0.1.0 is one Go binary, `mirasec`, with the subcommands `mcp`, `serve`, `scan` and `version`. All three working modes share one core.

```
 mirasec mcp (stdio)    mirasec serve (HTTP)    mirasec scan (CLI)
          \                     |                     /
           +-------------- internal/app --------------+
                              |
   +----------+---------+-----+-----+------------+-----------+
   | scanners | CBOM    | quantum   | job queue  | event bus | cache
   |          | engine  | classifier| (SQL)      | (in-proc) | (memory)
   +----------+---------+-----------+------------+-----------+
                              |
                    store: SQLite (default) or MariaDB
```

## Components

- **`internal/app`**: the shared core. It builds the store, CBOM engine, process manager and scanners from a config, and exposes typed methods: scan source, scan endpoint, scan status, get CBOM, list scans, quantum findings and list signatures. `mcp`, `serve` and `scan` all go through it, so the MCP path makes no HTTP calls.
- **Scanners**: the source-code scanner (local folder or git clone, regex and manifest signatures) and the TLS endpoint scanner. A network discovery package exists in the tree but is not wired into v0.1.0.
- **CBOM engine**: turns scan results into a CycloneDX 1.6 document. Every scan type produces one.
- **Quantum classifier**: applies `signatures/standards/quantum-policy.yaml` to each crypto asset and assigns vulnerable or not, a reason, a priority, a recommended target algorithm and a transition mode.
- **Job queue**: SQL-backed. In `serve`, a worker pool claims pending jobs atomically; stale running jobs are requeued after the claim lease expires, and several `serve` instances on MariaDB can share one queue. In `mcp` and `scan`, jobs are persisted but run in the process that requested them, so two AI windows sharing a data directory never run each other's jobs. Inline jobs left running by a crashed process are marked failed at the next start.
- **Event bus**: an in-process publish/subscribe (`internal/bus`). Topics are scan IDs plus one wildcard topic. Publishing never blocks: each subscriber has a bounded buffer and drops the oldest event when full. Every event is also saved to the store, so history survives restarts. The MCP scan tools turn events into progress notifications, `mirasec scan` prints them to stderr, and `serve` streams them as Server-Sent Events.
- **Cache**: an in-memory TTL cache (`internal/cache`).
- **Store**: SQLite by default in every mode, with no CGO (pure-Go driver). MariaDB is opt-in through config.

## Data directory and signatures

`mcp` and `scan` need no config. The data directory is, in order: `--data-dir`, `$MIRASEC_DATA_DIR`, `${CLAUDE_PLUGIN_DATA}`, the user cache directory plus `mirasec`. Signatures and the quantum policy are embedded in the binary; `--signatures DIR` overrides them.

## Behavior to know

- **stdout is protocol only** in `mcp`. Logs go to stderr.
- **Local path scans are read-only.** They walk the folder in place and write nothing into it. They skip `.git`, `node_modules`, `vendor` and build output.
- **`serve` has no auth** and binds to `127.0.0.1` by default.
- **Live events are per process.** Other `serve` instances read events from the database.

## Distribution

GoReleaser cross-compiles for Linux, macOS and Windows on amd64 and arm64. npm ships a launcher package, `mirasec`, plus one platform package per target, `@mirastacklabs/mirasec-<os>-<arch>`. A Docker image is published at `ghcr.io/mirastacklabs-ai/mirasec`. The Claude Code plugin lives in `plugin/`, and the repository is its own marketplace.
