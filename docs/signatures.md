# Signatures

Source scans are driven by signatures: YAML rule files that describe which crypto usage to look for. Detection is rule-based (regex and manifest patterns), so expect false positives and misses.

## Where they live

- `signatures/codescan/<language>/...`: detection rules for C, C++, Go, Java, Python and Rust, plus `crypto/`, `quantum/` and manifest rules.
- `signatures/standards/quantum-policy.yaml`: the policy that classifies a detected algorithm as quantum-vulnerable or not.
- `signatures/codescan/rules.schema.json`: the JSON Schema every rule file must satisfy.

The default set is embedded in the `mirasec` binary, so a binary run through `npx` needs no files on disk. Use `--signatures DIR` to run with your own set. Use the `list_signatures` MCP tool to see what is loaded.

## Rule format

```yaml
signatureId: go-crypto-imports
version: 1.0.0
language: go
description: Detect Go crypto imports and common patterns
tags: [crypto, go, imports]
patterns:
  - signatureId: aes-newcipher
    type: regex
    value: 'aes\.NewCipher\s*\('
    scope: file
    evidence:
      snippetLines: 3
    confidence: 0.95
```

- `signatureId`: unique, kebab-case. `language` and `patterns` are required.
- `patterns[].type`: `regex` or `manifest` are the types used in v0.1.
- `patterns[].scope`: `file`, `project` or `manifest`.
- `patterns[].confidence`: a number from 0 to 1 (default 0.5). It becomes the confidence of the finding.
- `patterns[].evidence`: how much context to attach to a finding.
- `patterns[].name`: the algorithm or library name for a `regex` pattern without a capture group, for example `name: RSA`.
- `patterns[].assetType`: `algorithm` (default), `library`, `protocol`, `key` or `certificate`.
- `patterns[].usage`: `signature`, `key_exchange`, `encryption`, `hash`, `mac`, `rng` or `kdf`. It sets the asset's usage, which selects the migration deadline category.
- `patterns[].heuristic`: `true` marks name-matched custom code (a function called `rsa_sign`, say). The pattern's `confidence` must be 0.6 or lower, and findings carry the `heuristic` tag (CLI Top lines end in ` (heuristic)`).
- `patterns[].role`: `tls-context` or `tls-groups`. The engine post-pass classifies TLS group lists (`tls-groups` needs capture group 1 to be the group-list expression). The pattern's `name` is ignored.
- File level: `tags` must include `public-key` for a pack that detects public-key crypto (coverage keys on it), and an optional `prefilter: [string, ...]` lists literal substrings; a file containing none of them skips the signature's regex patterns (a speed-up, for example `["SSL_", "EVP_", "RSA_"]`). Packs written for v0.1.2 use `version: "0.1.2"`. `language` is one of `c`, `cpp`, `go`, `python`, `javascript`, `typescript`, `rust`, `java`, `generic`.

Not rule fields, by design: the scope of a finding (`main`, `test`, `vendored`) comes from the file path; whether an algorithm is post-quantum comes from the policy's reading of the name; the class is the pattern's `usage`.

Authoring rules: anchor each regex at the API identifier (the reported line is where the match starts); cross lines with `\s*`, `[^)]*` or `[^}]*`, never `(?s).*`; exclude lifecycle and type-only forms in the regex itself; one pattern per canonical name.

### Language detection

Files are classified by extension. A file with an unknown extension gets only `generic` rules; content-based guessing applies only to files with no extension. `vendor/` directories are scanned and their findings tagged `vendored` (`node_modules`, virtualenvs and build outputs are still skipped). Test, example, benchmark and fuzz code is tagged `test`; everything else is `main`.

### Coverage

After a source scan mirasec reports, per language, the number of files, the crypto-relevant files, whether public-key rules exist (a loaded signature tagged `public-key` for that language), and the rule packs (`signatureId@version`). `overall` is `incomplete` when a language without public-key rules has crypto-relevant files in main or vendored code, or when matches were dropped at the scan caps; shell scripts are not a coverage language yet. The result is then `incomplete` instead of `no-vulnerable-findings` (CLI exit 3). Endpoint scans carry no coverage section.

### What a match reports

- Every match of every pattern is reported (at most 200 matches per pattern per file; the excess is counted in the `mirasec:walk.truncatedMatches` CBOM property). Each match is one site with its own file and line.
- The name of the asset is the first capture group of the regex, or else the pattern's `name`. Put the algorithm in a capture group when the source spells it (`Cipher.getInstance("AES/GCM/NoPadding")`), and use `name` when the pattern itself identifies it (`rsa\.GenerateKey\s*\(` is RSA).
- A pattern with neither a capture group nor a `name` is a **hint**: the match is recorded but it never becomes an asset, a finding or a CBOM component. Manifest and filename matches are hints too. Custom rule sets written before v0.1.1 that relied on the pattern's `signatureId` as the name now produce hints until they add `name`.
- Matches on comment lines are skipped: a line whose first non-blank characters are `//`, `/*` or a block-comment continuation (`* `, `*/`) in C-like languages (Java, Kotlin, Scala, Groovy, Go, C, C++, Rust, JavaScript, TypeScript, C#, Swift, PHP), or `#` in Python, Ruby, shell and YAML. This is a line-prefix check, not comment parsing: a trailing comment after code, and the interior lines of a block comment that do not start with `*`, are still scanned. `#` is not a comment marker in C-like languages, so `#include` rules keep working.
- The evidence snippet is the trimmed source line of the match (at most 200 characters).

### JVM language family

A signature with `language: java` also applies to Kotlin (`.kt`, `.kts`), Scala (`.scala`, `.sc`) and Groovy (`.groovy`) files, because they call the same JCA APIs.

### JOSE algorithm names

`jose-algorithms` detects exact quoted literals of JWS algorithm names (`"RS256"`, `"ES256"`, `"PS512"`, ...) in JVM files, with confidence 0.6. The policy classifies the RSA, ECDSA and RSASSA-PSS JWS names as quantum-vulnerable with priority **P1**, one below a direct JCA call (P0): the signature is made by the JWT library, the literal only names the configured algorithm. `"EdDSA"` is not matched as a literal; a direct `Signature.getInstance("EdDSA")` or `("Ed25519")` is a JCA call and stays P0. Unquoted names, longer tokens (`"RS2560"`) and non-JVM files are not matched; JavaScript and TypeScript rules come later.

## Quantum policy

`quantum-policy.yaml` maps algorithm names to a classification: whether it is vulnerable, the reason (for example `public_key_shor` for RSA and elliptic-curve algorithms), a priority, and a recommended target by usage (for example ML-KEM-768 for key exchange and ML-DSA-65 for signatures). The default transition mode is hybrid. Policy references are NIST FIPS 203, 204 and 205.

## Adding or changing a rule

1. Edit or add a YAML file under `signatures/codescan/`.
2. Validate it against `signatures/codescan/rules.schema.json`.
3. Add a fixture that should match and one that should not, and a test that covers both.
4. Open a pull request. See [CONTRIBUTING.md](../CONTRIBUTING.md).
