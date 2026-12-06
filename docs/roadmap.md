# Roadmap

Plans, not promises.

| Release | Theme | Scope |
|---|---|---|
| v0.1.0 | Launch | Source and TLS endpoint scanning, CycloneDX 1.6 CBOM, quantum priorities, MCP server with 7 tools, `mirasec setup`, `mirasec scan`, `mirasec serve`, Claude Code plugin, npm and Docker distribution. |
| v0.2 | Network scanning | Scan a CIDR range or host list: discover hosts, find open ports, run the TLS endpoint scan on TLS services, and produce one CBOM. Adds the `scan_network` MCP tool and `mirasec scan network`. Needs nmap. Planned for the next release. |
| v1.1 | SBOM | Dependency inventories from lockfiles, so the CBOM links crypto libraries to the packages that bring them in. |
| v1.2 | Detection accuracy | Measure detection against reference CBOMs, publish precision and recall, and use the results to improve rules. |

### Deferred from v0.1 to v0.2 (hardening)

- Scan ownership token for queue mode (N02: at-least-once delivery today).
- Stricter `ParseRevocationList` input validation.
- Remove the unused `endpoint_matcher` code.
- Cap on concurrent SSE streams in `serve` (for example 64, then 503).
- Configurable scan ignore lists (directories and extensions) for the code scanner.
- v0.1.1 qa-review finding Q07 (beyond the dropped-matches rename): deferred to v0.2 (details in the review report).
- v0.1.1 qa-review finding Q08: deferred to v0.2 (details in the review report).
- v0.1.1 qa-review finding Q12: deferred to v0.2 (details in the review report).
- v0.1.1 qa-review finding Q13: deferred to v0.2 (details in the review report).
- v0.1.1 qa-review finding Q14: deferred to v0.2 (details in the review report).
- Opt-in flag for private-host and ssh git URLs (`--allow-private-git-hosts`, off by default on a non-loopback `--addr`).

Not planned: a hosted service, a web UI, and authentication for `serve` (v0.1 stays safe by binding to localhost).
