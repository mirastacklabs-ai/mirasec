---
name: quantum-scan
description: Use when the user asks whether code or a TLS endpoint is quantum-safe, asks about cryptography inventory, CBOM, or post-quantum migration readiness.
---

# Quantum scan

Use the mirasec MCP tools to inventory cryptography and assess post-quantum readiness.

1. Choose the scan type:
   - `scan_source` (default: the current project). Inputs: `path`, `gitUrl`, `branch`, `projectName`, `waitSeconds` (all optional).
   - `scan_endpoint` for a TLS endpoint. Inputs: `target` (required), `sni`, `waitSeconds`.
2. Ask before scanning any host unless the user has clearly said they own it or are authorized to test it; if unsure, ask. Confirmation is skipped only for local `path` scans, not for `gitUrl`.
3. If the scan returns status `running`, follow up with `get_scan_status` (`scanId`) until it finishes.
4. Present the results grouped by priority, with the location of each finding: `file:line` for source, `host:port` for endpoints. Use `get_quantum_readiness` (`scanId`) for the readiness summary; add `profile` (`nist-ir8547`, `us-eo14412`, `uk-ncsc`, `eu` or `ca-cccs`) only when the user asks for deadlines under a jurisdiction. Use the `scanId` from the scan you just ran, or call `list_scans` to find it.
5. Offer to save the CBOM with `get_cbom` (`scanId`, `outputPath`; `overwrite` only if the user agrees to replace an existing file).

Always report the scan status and the coverage section of the result. A result of `incomplete` is not clean: report each entry in `coverage.reasons` as given (a language with crypto-relevant files but no public-key rules, or matches dropped at the scan caps) and say those files were not checked. A language with 0 crypto-relevant files is not a gap. Never run the mirasec CLI by hand instead of the tools. Results reflect only what the scanner detected: an absence of findings is not proof of safety, because dynamic, obfuscated or unsupported-language crypto may be missed.

Suggest the quantum-remediate skill when the user wants to fix findings.
