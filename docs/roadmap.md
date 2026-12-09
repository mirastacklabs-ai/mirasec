# Roadmap

Plans, not promises.

| Release | Theme | Scope |
|---|---|---|
| v0.1.0 | Launch | Source and TLS endpoint scanning, CycloneDX 1.6 CBOM, quantum priorities, MCP server with 7 tools, `mirasec setup`, `mirasec scan`, `mirasec serve`, Claude Code plugin, npm and Docker distribution. |
| v0.1.2 | Detection beyond Java | Public-key rule packs for C, C++, Go, Python, JavaScript/TypeScript and Rust, measured against a pinned benchmark corpus; per-language coverage and an `incomplete` result (exit 3); finding scope (main, test, vendored); heuristic tier; TLS group classification; MCP instructions; Claude Code install and upgrade docs. |
| v0.1.3 | Detection precision | String literals are not findings in C/C++ (file-level lexer); C/C++, TypeScript and Rust rule fixes for false positives and missed sites left over from v0.1.2; benchmark gates unchanged. |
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

### Deferred from v0.1 to v0.2 (hardening)

- Scan ownership token for queue mode (N02: at-least-once delivery today).
- Stricter `ParseRevocationList` input validation.
- Remove the unused `endpoint_matcher` code.
- Cap on concurrent SSE streams in `serve` (for example 64, then 503).
- Configurable scan ignore lists (directories and extensions) for the code scanner.
- Truncation logging: log one aggregate line per scan instead of one warning per capped pattern, and show truncated sites in SARIF.
- Build the per-file line index lazily, only when a file has a match.
- Remove the Java `import` rules that never match, and the duplicate `getInstance` patterns shared by two Java rule files.
- Classify `SHA1PRNG` and other DRBG/PRNG names as random generators, not as SHA hashes.
- Purge the retired `manifest-gradle-gav` signature once, only when it matches the old embedded version, instead of on every startup.
- Opt-in flag for private-host and ssh git URLs (`--allow-private-git-hosts`, off by default on a non-loopback `--addr`).

Not planned: a hosted service, a web UI, and authentication for `serve` (v0.1 stays safe by binding to localhost).
