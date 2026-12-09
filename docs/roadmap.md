# Roadmap

Plans, not promises.

| Release | Theme | Scope |
|---|---|---|
| v0.1.0 | Launch | Source and TLS endpoint scanning, CycloneDX 1.6 CBOM, quantum priorities, MCP server with 7 tools, `mirasec setup`, `mirasec scan`, `mirasec serve`, Claude Code plugin, npm and Docker distribution. |
| v0.1.2 | Detection beyond Java | Public-key rule packs for C, C++, Go, Python, JavaScript/TypeScript and Rust, measured against a pinned benchmark corpus; per-language coverage and an `incomplete` result (exit 3); finding scope (main, test, vendored); heuristic tier; TLS group classification; MCP instructions; Claude Code install and upgrade docs. |
| v0.1.3 | Detection precision | String literals are not findings in C/C++ (file-level lexer); C/C++, TypeScript and Rust rule fixes for false positives and missed sites left over from v0.1.2; benchmark gates unchanged. |
| v0.1.4 | Hardening | Queue claim token; on a non-loopback `serve`, git clones limited to public https hosts (checked at clone and dial time; `--allow-private-git-hosts` to opt out); `--exclude-dir`/`--exclude-ext` and config ignore lists, shown in every output; aggregate truncation reporting; CRL validation; dead code and rules removed; one-time retired-signature purge. |
| v0.2 | Network scanning | Scan a CIDR range or host list: discover hosts, find open ports, run the TLS endpoint scan on TLS services, and produce one CBOM. Adds the `scan_network` MCP tool and `mirasec scan network`. Needs nmap. Planned for the next release. |
| v1.1 | SBOM | Dependency inventories from lockfiles, so the CBOM links crypto libraries to the packages that bring them in. |
| v1.2 | Detection accuracy | Measure detection against reference CBOMs, publish precision and recall, and use the results to improve rules. |

### After v0.1.2

- Rule packs for languages without public-key rules: Ruby, PHP, C#, Swift and any other language outside C, C++, Go, Java/JVM, Python, JavaScript/TypeScript and Rust. Coverage reports them as `not-covered` and the result is `incomplete`.
- SM2 detection (`EVP_PKEY_SM2` and related APIs).
- TLS cipher-suite strings in source (`SSL_CTX_set_cipher_list`, Go `tls.TLS_*` constants, cipher strings in config) are not detected today; only key-exchange groups, contexts and certificate/key loads are. Live endpoints still report their negotiated cipher suites.
- Shell scripts that call the `openssl` CLI (shell is not a coverage language yet).
- Algorithms chosen at runtime from configuration, and data flow across files.
- A flag to gate on main-scope findings only (exit 1 counts vulnerable findings in every scope).
- Engine context for multi-line constructs RE2 can't see: a multi-line Rust `use a::{ kx_groups }` list, TypeScript multi-line unions and interfaces naming JWT algorithms, struct-field type declarations in Rust (all reported today, on the safe side).
- CI check that regenerates the generated guard regexes in the C and JS packs (`scripts/gen-prefix-guard.py`) and fails on a diff.

### Next hardening

- Stable, content-derived detection ids (UUIDv5): asset and finding ids in the CBOM change on every run today.
- Fence the engine's own result writes with the queue claim token (today a worker that lost its claim can still write for up to a third of the lease before it notices).
- MariaDB integration tests for the queue SQL (claim token, fenced finish).

Not planned: a hosted service, a web UI, and authentication for `serve` (v0.1 stays safe by binding to localhost).
