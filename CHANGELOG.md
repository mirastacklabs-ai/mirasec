# Changelog

## v0.1.5

### Added

- **Ruby, PHP, C# and Swift public-key detection.** Each language has rule packs measured on a pinned benchmark repository with the v0.1.2 method (ground truth written first; recall ≥ 0.95, precision ≥ 0.90, no unlabelled false positives):

  | Language | Benchmark repository | Main-scope sites | Recall | Precision |
  |---|---|---|---|---|
  | Ruby (OpenSSL, X.509, TLS groups, JOSE, RbNaCl) | `jwt/ruby-jwt` v3.4.0 | 47 | 1.000 | 1.000 |
  | PHP (`openssl_*`, sodium, phpseclib, stream contexts, JOSE) | `firebase/php-jwt` v7.3.0 | 36 | 1.000 | 1.000 |
  | C# (.NET `System.Security.Cryptography`, BouncyCastle, `SslStream`, `SecurityAlgorithms`, JOSE) | `jwt-dotnet/jwt` | 28 | 1.000 | 1.000 |
  | Swift (CryptoKit / swift-crypto, Security framework, swift-certificates, JOSE) | `vapor/jwt-kit` 5.9.1 | 85 (2 post-quantum) | 1.000 | 1.000 |

  Post-quantum types are reported as post-quantum, not vulnerable: .NET `MLDsa`, `SlhDsa`, `MLKem`, `CompositeMLDsa`; CryptoKit `MLKEM768`/`MLKEM1024`, `XWingMLKEM768X25519`, `MLDSA65`/`MLDSA87`.
- **Shell scripts:** `openssl` key and parameter generation (`genrsa`, `genpkey -algorithm`, `ecparam -name`, `req -newkey`, `dhparam`, `dsaparam`), signing keys (`req -x509 -key`, `x509 -signkey`), `rsautl`, and `ssh-keygen -t`, also when the command is `$OPENSSL`. `pkeyutl`, `dgst -sign` and `ssh-keygen` without `-t` are heuristics. Shell files are `.sh`, `.bash`, `.zsh`, `.ksh` and scripts with a shell shebang.
- **SM2** in C and C++ (OpenSSL `EVP_PKEY_SM2`/`NID_sm2`, Tongsuo and GmSSL 2 `SM2_*`, GmSSL 3 `sm2_*`), classed like ECDSA (quantum-vulnerable, P0).
- **`--fail-on main`** for `mirasec scan source`: exit 1 only when a vulnerable finding is in main (production) scope. Test and vendored findings are still reported, and the CLI says how many did not fail the gate. An incomplete result still exits 3. The GitHub Action input is `fail-scope: main` (default `any`), because `fail-on` already sets the priority threshold; the Action passes the flag only for `main`, so a pinned older `version:` keeps working.

### Changed

- **Every language that has a rule pack is always scanned.** The `source_code_languages` list used to be read from a `config.yaml` in the current directory, so a scanned repository's own `config.yaml` could switch languages off (in the GitHub Action, the current directory is the scanned repository). The list is now read only from mirasec's own config, can only add languages, and a list that omits a covered language logs a warning.
- **Test scope** also recognises `.`-separated project directories (`Foo.Tests/`, `Foo.UnitTests/`), directories ending in `Tests` (`FuzzTests/`, `JWTKitTests/`) and a top-level `Snippets/`. The `test` directory prefix now matches only whole test names (`test`, `tests`, `testing`, `testdata`, `testutils`, ...), so `Testimonials/` and `testssl/` are main again. When a path is ambiguous it stays main, so `--fail-on main` never hides production code.
- PHP `#` comment lines are no longer scanned (`#[...]` attributes still are).
- Benchmark ground truth gained shell-script sites in certbot, grpc and valkey (valkey's main-scope count goes from 17 to 24: `utils/gen-test-certs.sh` generates RSA keys). All 12 benchmark repositories pass every gate.

### Known limits

- `.SignData`/`.VerifyData`/`Import*` on .NET `MLDsa`, `SlhDsa` and `MLKem` objects, and `openssl pkeyutl` with an ML-DSA key, are also reported as heuristic classical public-key sites. mirasec prefers this over-report to a file-level exclusion that could hide real RSA calls in mixed migration code.
- Not covered yet: Ruby `=begin`/`=end` blocks and files without `.rb` (`Rakefile`, `.gemspec`), PHP `.phtml`/`.inc`, .NET TLS through `HttpClientHandler`/Kestrel, Swift TLS configuration. See the roadmap.

## v0.1.4

### Security

- **`serve` on a non-loopback address limits git clones.** Unless `--allow-private-git-hosts` (config `server.allow_private_git_hosts`) is set, scan requests accept only `https` git URLs whose host resolves to public addresses; `ssh://`, scp-form, `http`, `git://`, `file://` and local paths are refused. The policy is enforced again when the clone runs: every connection is vetted at dial time (so redirects and DNS rebinding to private addresses fail), proxies are not used, and the other go-git transports are disabled for the process. Loopback `serve`, the CLI and `mirasec mcp` are unchanged. Endpoint (TLS) scans still reach any host the server can reach; restrict who can call a non-loopback `serve` (see `docs/setup.md`).
- **Queue mode: a claim token fences each job.** A worker whose job was re-queued after its lease expired can no longer heartbeat, record an error or finish the job another worker now owns. Existing SQLite and MariaDB databases are migrated in place.
- **CRL checks** (not yet wired into scans) verify the CRL signature against the issuer, its `thisUpdate`/`nextUpdate` window (5 minutes of clock skew) and the PEM block type.

### Added

- **Ignore lists for source scans:** repeatable `--exclude-dir <name>` and `--exclude-ext <.ext>` on `mirasec scan source`, and `scan.excludeDirs` / `scan.excludeExts` in mirasec's own config (never a file in the scanned tree). Exclusions never make a scan look clean silently: skipped files are listed in the CBOM (`mirasec:walk.skippedExcluded`, `mirasec:scan.excludeDirs`, `mirasec:scan.excludeExts`), SARIF (`run.properties.exclusions`), the CLI summary and the coverage reasons that `get_quantum_readiness` returns. An exclusion that matched nothing is warned about.
- **Truncation reporting:** one log line per scan instead of one warning per capped pattern; SARIF `run.properties.truncation` and CBOM `mirasec:walk.truncatedPatterns` / `mirasec:walk.truncatedFiles`.

### Changed

- `mirasec:walk.files` no longer counts files the built-in skips drop (Markdown/reStructuredText, `.github`, `.gitlab`); they are counted in the new `mirasec:walk.skippedBuiltin`. What is scanned is unchanged.
- The retired `manifest-gradle-gav` signature is purged only while it is exactly the one v0.1.0 shipped, so an edited copy is kept, and the purge no longer runs on every start.
- Removed dead code (`internal/signatures/endpoint_matcher.go`) and six Java `import` rules that could never match.
- The per-file line index is built only for files with a match.

Detection results are unchanged: the benchmark gives the same sites on all 8 repositories.

## v0.1.3

### Fixed

- **C/C++: text inside string literals is no longer a finding.** A log or error message such as `"RSA_new() failed"` used to count as an RSA call. C/C++ files are now lexed once, whole (comments, escapes, line continuations, char literals, digit separators, C++ raw strings across lines), and a match inside a string literal is dropped. Calls on lines that close a multi-line string or comment are still reported. Rule packs opt in with the new `skipInStrings` field (C/C++ only).
- **C/C++ rules:** OpenSSL group-list calls with a spaced or nested first argument (`SSL_CTX_set1_groups_list( ctx , ...)`, `((ssl), ...)`) are classified like the plain form. NSS `CKM_*` names on continuation lines of multi-line lists, last list elements and call arguments are found; enum declarations are not sites. Heuristic names that only manage a key's lifecycle (`free_rsa_key(`, `FreeRsaKey(`, `rsa_key_new(`) and error-library codes (`ERR_LIB_RSA`) are not sites; names that do something with the algorithm (`init_rsa_sign(`, `rsa_keygen_new(`) still are.
- **TypeScript:** JWT algorithm literals inside type-only declarations (`type Alg = 'RS256' | 'ES256'`, `interface H { alg: 'RS256' }`) are not sites; value uses on the same line after the declaration still are.
- **Rust (rustls):** `kx_groups` in destructuring patterns (`if let`, `for`, `let`, match guards, `matches!`), `use` lists and field type declarations is no longer reported. Constructions are found in more shapes: turbofish values (`collect::<Vec<_>>()`), deeper nesting, several fields per line, trailing comments, and `Vec::from(&[...])` lists are captured whole.
- **TLS group expressions:** a Rust lifetime (`&'a`) no longer opens a "literal", and `#` comments are stripped in Python, Ruby, shell and YAML, so comment text can't turn a classical list into a hybrid one. Rust-specific placeholder handling (`DEFAULT_KX_GROUPS`) applies to Rust only.

### Known limits

A multi-line Rust `use a::{\n kx_groups,\n};` list is still reported (as configurable); some TypeScript multi-line unions and interfaces are still reported. Both err towards reporting, never towards a clean result. See `docs/roadmap.md`.

## v0.1.2

### Fixed

- **Public-key detection outside the JVM.** New rule packs for C, C++, Go, Python, JavaScript/TypeScript and Rust (RSA, ECDSA, ECDH, DH, Ed25519, X25519, X.509 and key loading, TLS contexts and group lists), measured against a pinned benchmark corpus. Closes #11.
- **Language detection.** Files with an unknown extension (`.proto`, `.json`, ...) are no longer guessed by content and get only `generic` rules; content heuristics apply only to files without an extension. This removes false findings such as `.proto` read as Go and JOSE names in JSON. Closes #13.

### Added

- **Coverage.** Every source scan reports per-language file counts, crypto-relevant files, whether public-key rules exist, and the rule packs used (CLI summary, CBOM `mirasec:coverage`, SARIF `run.properties.coverage`, MCP `coverage`). A language with crypto-relevant files and no public-key rules makes the result `incomplete`, so a missing rule set is never reported as clean. Closes #12.
- **Scope.** Findings are tagged `main`, `test` or `vendored` from the file path (CLI `by scope:` line, MCP `byScope`, SARIF `scope`).
- **Heuristic tier.** Name-matched custom code (for example `rsa_sign`) is reported with confidence at most 0.6 and the `heuristic` tag.
- **TLS group classification.** Literal TLS group lists are classified (classical, hybrid, post-quantum); non-literal lists are reported as configurable, and contexts with no groups site as library default.
- **Benchmark.** A reproducible corpus benchmark with per-repository recall and precision gates.
- **MCP instructions** spell out the workflow (scan, poll `get_scan_status`, `get_quantum_readiness`, `get_cbom` with `outputPath`), forbid falling back to the CLI and ask models to report coverage gaps. Closes #14.
- **Docs**: "Claude Code: install, upgrade, verify" in `docs/setup.md` (pinned plugin and `claude mcp add` routes, upgrade steps, verification). Closes #16.

### Changed

- **Exit codes:** a new exit code **3** means `incomplete` (no vulnerable findings, but coverage gaps or dropped matches). Exit 1 counts vulnerable findings in any scope. 0 is now only a complete, clean scan; 2 is unchanged. The GitHub Action treats exit 3 like 0 for `fail-on` and warns.
- **Result values:** one vocabulary, `vulnerable | incomplete | no-vulnerable-findings`. The `mirasec:quantum-readiness` `score` and the `get_quantum_readiness` `score` use it and replace `resistant-or-unknown` and `unknown`; consumers parsing the old values must be updated.
- Files with an unknown extension get only `generic` rules.
- `vendor/` directories are now scanned and findings are tagged `vendored`; `node_modules`, virtualenvs and build outputs stay skipped.
- New output properties: CBOM `mirasec:coverage`, `usage` on `mirasec:cryptographic-assets` entries and schema-valid `cryptoProperties` on certificate, protocol and key components; SARIF `run.properties.coverage` and `.result`, and `result.properties.scope`, `.heuristic`, `.confidence`; MCP `summaryView` gains `result`, `byScope` and `coverage`, and `get_quantum_readiness` rows gain `asset`, `location`, `scope`, `heuristic` and `confidence`.
- JOSE algorithm names are P1 in every language (`EdDSA` stays P0). Import lines are never sites, so a few v0.1.1 findings on Python imports disappear.
- **Removed rule ids:** `go-crypto-imports` pattern `rsa-encrypt-oaep` (RSA-OAEP; `rsa.EncryptOAEP` is now matched by `go-pk-stdlib`), and in `go-quantum-algos` the `rsa-generatekey` and `ecdsa-generatekey` patterns (now in `go-pk-stdlib`; the file keeps only post-quantum APIs). `python-quantum-algos` patterns lost their `name: RSA` and `name: EC` (import-style matches are hints; `python-pk` reports the calls). `cpp-crypto-symbols` pattern `openssl-rsa-public-encrypt` (the RSA capture for `RSA_public_encrypt`) is removed; the C and C++ packs (`c-openssl-pk`, `c-pk-libs`, `cpp-pk-libs` and others) match it instead. No other rule ids are removed or renamed by the C/C++ packs, and no `openssl-pk-literal-*` or X509_CRL rules shipped. A `--signatures DIR` copied from v0.1.1 keeps the old rules.
- **CI:** the npm publish step passes tarballs as `./npm-dist/...` so npm no longer reads them as GitHub shorthand. Closes #15. Releases now stage the 7 npm packages (`npm stage publish`, trusted publishing with provenance) from the protected `release` environment; they go live when the maintainer approves them on npmjs.com.

### Not detected

Algorithms chosen at runtime from config files or flags, data flow across files, and compiled code. See Limitations in the README.

## v0.1.1

### Fixed

- **MCP**: tool calls no longer fail with "mirasec failed to start: timeout" after the server has been up for 20 seconds. A ready backend now always wins over the expired startup timer.
- **Source scans report every site.** The detector kept one match per signature per file and stopped at the first matching pattern, so findings collapsed (for example only the first of several `KeyPairGenerator.getInstance(...)` calls in a file). Every match of every pattern is now one finding with its own `file:line` (at most 200 matches per pattern per file; the excess is counted in `mirasec:walk.truncatedMatches`). Findings and components are sorted, so their order is deterministic (scan ids and bom-refs still differ per scan). A scan keeps at most 50,000 detections; dropped matches are counted in the summary line and `mirasec:walk.truncatedMatches`.
- **Comment lines are skipped** (a line starting with `//`, `/*`, `* ` or, in Python, Ruby, shell and YAML, `#`); this is a line-prefix check only, see `docs/signatures.md`.
- **Evidence snippets are the source line** of the match (a window of at most 200 characters around the match on long lines). A call at the end of a line no longer picks up the next line.
- **Scala, Kotlin and Groovy files are scanned** with the Java rules. Scala files starting with `package` used to be read as Go and skipped, and `.kt` files never matched.
- **New detections**: `Signature`, `KeyFactory`, `KeyAgreement` and `KeyGenerator` `getInstance` calls (including a provider argument, for example `getInstance("RSA", "BC")`), `new ECGenParameterSpec("secp256r1")`, `SecureRandom.getInstance(...)`, and exact quoted JWS algorithm names (`"RS256"`, `"ES256"`, `"PS256"`, ...; not `"EdDSA"`). The JWS names are classified quantum-vulnerable with priority P1 (confidence 0.6). Go `rsa.GenerateKey` and `ecdsa.GenerateKey` in one file, and Python `rsa`/`ec` imports and `generate_private_key` calls, are reported separately.
- **CBOM components carry locations.** Source-scan components are built from the crypto assets: one `cryptographic-asset` component per algorithm, with every site in `evidence.occurrences` (`location`, `line`, `offset`, `additionalContext`).

### Changed (output contract)

- **Breaking:** the CBOM property `mirasec:file-languages` (every walked file mapped to its language, up to 780 KB on a large repository) is removed. `mirasec:languages` replaces it: a JSON object with the file count per language, for example `{"go":2,"java":3,"python":1}` (`unknown` for files without a detected language). New property `mirasec:walk.truncatedMatches`.
- Source-scan CBOM components: the noise components named after signatures (`pqc-hints`, `manifest-gradle-gav`, `bouncycastle-algorithms`, `java-crypto-*`, ...) and call-site names such as `new SecureRandom())` are gone; `description: "codescan"` is gone; `mirasec:language` can list several languages (`java,scala`); components are sorted by type and name. Names follow the algorithm (`RSA`, not `RSA-GENERATEKEY`).
- Findings: one per site instead of one per signature per file, so scans report more findings and exit 1 more often. New asset names appear (`SHA256WITHRSA`, `EC`, `RS256`, ...), and a P1 bucket for JWS names.
- SARIF: more results and new rule ids. Snippets are the full trimmed source line, so result fingerprints change; code scanning closes and reopens existing alerts once.
- Signature rule schema: optional `patterns[].name` and `patterns[].assetType`. A regex pattern without a capture group and without `name` is now a hint (recorded, never reported); custom rule sets that relied on the pattern id as the name need `name`. See `docs/signatures.md`.
- Signatures: `manifest-gradle-gav`, `bouncycastle-cipher-getinstance` and `tls-hybrid-hint` are removed (the first is also deleted from existing data directories when the embedded set is used); `jose-algorithms` is new. A `--signatures DIR` copied from v0.1.0 keeps the old rules.

## Unreleased (v0.1.0)

- CBOMs now validate against the CycloneDX 1.6 JSON schema (checked in tests with the vendored schema).
  - The root carries `bomFormat: "CycloneDX"`.
  - mirasec extras moved from root `x-mirasec-*` keys to `metadata.properties` as `mirasec:*` entries whose values are JSON strings: `mirasec:cryptographic-assets`, `mirasec:quantum-readiness`, `mirasec:file-languages`, `mirasec:tls-handshake`, `mirasec:certificate-chain`. The duplicate `x-mirasec-quantum-properties` was dropped.
  - Component `language` moved to `properties` as `mirasec:language`.
  - Algorithm components use one shared mapping (source and endpoint scans) with only CycloneDX 1.6 enum values: `primitive` (for example `block-cipher`, `ae`, `kem`, `key-agree`, `signature`) and `cryptoFunctions` (for example `sign`, `verify`, `encrypt`, `keyderive`). Ed25519/Ed448 get their OIDs, and post-quantum algorithms (ML-KEM, ML-DSA, SLH-DSA, Falcon) are mapped.
