mirasec CLI
===========

`mirasec` is one binary with these subcommands: `scan`, `serve`, `mcp`, `version`.

```bash
# Scan a local folder or a git URL; CBOM JSON on stdout, summary on stderr.
# Exit codes: 0 clean, 1 vulnerable findings, 2 usage error / failure / timeout.
go run ./cmd/mirasec scan source ./testdata/fixtures/cryptoapp
go run ./cmd/mirasec scan endpoint example.com:443 --out cbom.json   # --force to overwrite

# HTTP API on loopback (127.0.0.1:8020). There is NO authentication.
go run ./cmd/mirasec serve

# Another port: --addr wins; otherwise MIRASEC_PORT, then server.port from config.
MIRASEC_PORT=9000 go run ./cmd/mirasec serve
# Containers only: the API has NO authentication, so publish the port on 127.0.0.1 only.
# A non-loopback bind accepts just the bind host plus --allowed-host names.
go run ./cmd/mirasec serve --addr 0.0.0.0:8020 --allowed-host localhost
# ...and then rejects ssh and private/special-use git hosts unless --allow-private-git-hosts is given.
```

Notes:
- Storage is SQLite under `--data-dir` (or `$MIRASEC_DATA_DIR`); `config.yaml` there is optional.
- The HTTP API only clones remote git URLs (`https://`, `ssh://`, `git@host:path`); local paths are CLI/MCP only.
- `GET /api/v1/scan/{scanId}/events` streams scan events (Server-Sent Events).
- SIGINT/SIGTERM cancels running scans (they end as failed) and `serve` waits for them before exiting.
