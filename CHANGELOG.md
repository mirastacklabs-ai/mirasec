# Changelog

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
