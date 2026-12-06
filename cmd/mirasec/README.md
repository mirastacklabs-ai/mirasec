mirasec CBOM Engine
======================

Run the CBOM engine locally for development and debugging.

Quick start:

```bash
# Run with default config (uses MIRASEC_PORT=8020 by default)
go run ./cmd/mirasec-cbom-engine

# Or override the port
MIRASEC_PORT=9000 go run ./cmd/mirasec-cbom-engine
```

Notes:
- The binary reads the `MIRASEC_PORT` environment variable to set the listening port.
- The engine registers `CBOMEngine` with the ProcessManager and exposes `/api` and `/api/v1/scan`.
