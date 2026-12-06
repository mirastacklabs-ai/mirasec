---
name: quantum-scan
description: Use when the user asks whether code, a service or a network is quantum-safe, asks about cryptography inventory, CBOM, or post-quantum migration readiness.
---

# Quantum scan

Use the mirasec MCP tools to inventory cryptography and assess post-quantum readiness.

1. Choose the scan type:
   - `scan_source` (default: the current project). Inputs: `path`, `gitUrl`, `branch`, `projectName`, `waitSeconds` (all optional).
   - `scan_endpoint` for a TLS endpoint. Inputs: `target` (required), `sni`, `waitSeconds`.
2. Ask before scanning any host the user has not clearly said they own or are authorized to test. Scanning the current project needs no such confirmation.
3. If the scan returns status `running`, follow up with `get_scan_status` (`scanId`) until it finishes.
4. Present the results grouped by priority, with the location of each finding: `file:line` for source, `host:port` for endpoints. Use `get_quantum_readiness` (`scanId`) for the readiness summary.
5. Offer to save the CBOM with `get_cbom` (`scanId`, `outputPath`; `overwrite` only if the user agrees to replace an existing file).

Suggest the quantum-remediate skill when the user wants to fix findings.
