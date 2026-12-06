# Roadmap

Dates are targets, not promises.

| Release | Theme | Scope |
|---|---|---|
| v0.1.0 | Launch (2026-12-06) | Source and TLS endpoint scanning, CycloneDX 1.6 CBOM, quantum priorities, MCP server with 7 tools, `mirasec scan`, `mirasec serve`, Claude Code plugin, npm and Docker distribution. |
| v0.2 | Network scanning (about 2026-12-08) | Scan a CIDR range or host list: discover hosts, find open ports, run the TLS endpoint scan on TLS services, and produce one CBOM. Adds the `scan_network` MCP tool and `mirasec scan network`. Needs nmap on the host or in the Docker image. |
| v1.1 | Real SBOM | Dependency inventories from lockfiles across languages, so the CBOM links crypto libraries to the packages that bring them in. |
| v1.2 | Detection accuracy | Measure detection against reference CBOMs for Keycloak, Kafka and Flink, publish precision and recall, and use the results to improve rules. Possibly AST-based detection. |

Not planned: a hosted service, a web UI, a Homebrew tap, and authentication for `serve` (v0.1 stays safe by binding to localhost).
