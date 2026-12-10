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
- File level: `tags` must include `public-key` for a pack that detects public-key crypto (coverage keys on it), and an optional `prefilter: [string, ...]` lists literal substrings; a file containing none of them skips the signature's regex patterns (a speed-up, for example `["SSL_", "EVP_", "RSA_"]`). An optional `skipInStrings: true` drops a match whose start lies inside a string literal, so text such as `"RSA_new() failed"` is not a site. It applies to C and C++ files only and is ignored in every other language (no other pack sets it). Each file is lexed once as a whole, so literals and comments that span lines are seen: `//` comments (a backslash-newline continues one), `/* */` comments, `"..."` with backslash escapes and backslash-newline continuation, encoding prefixes (`u8`, `u`, `U`, `L`), raw strings `R"delim(...)delim"` (also `u8R`, `uR`, `UR`, `LR`; C++ files and `.h` headers only, since in C `R"(` is a macro `R` then a plain literal), char literals (`'"'`, `'\''`, `'ab'`) and digit separators (`1'000'000` is a number, not a char literal). A plain literal still open at a newline closes there, and a raw string that never closes is read as a plain literal, so a lexing error never spreads past its line. A match is dropped only when its literal opens before the match start and closes at or after the match end; a match that starts with a quote is kept. Matches inside comments are not affected by the flag. The guard runs before the per-pattern match cap, so dropped matches never use it. Set it only on API-call packs where no pattern means to match inside a literal. Packs written for v0.1.2 use `version: "0.1.2"`. `language` is one of `c`, `cpp`, `go`, `python`, `javascript`, `typescript`, `rust`, `java`, `generic`.

Not rule fields, by design: the scope of a finding (`main`, `test`, `vendored`) comes from the file path; whether an algorithm is post-quantum comes from the policy's reading of the name; the class is the pattern's `usage`.

Authoring rules: anchor each regex at the API identifier (the reported line is where the match starts); cross lines with `\s*`, `[^)]*` or `[^}]*`, never `(?s).*`; exclude lifecycle and type-only forms in the regex itself; one pattern per canonical name.

### Language detection

Files are classified by extension. A file with an unknown extension gets only `generic` rules; content-based guessing applies only to files with no extension. `vendor/` directories are scanned and their findings tagged `vendored` (`node_modules`, virtualenvs and build outputs are still skipped). Test, example, benchmark and fuzz code is tagged `test`; everything else is `main`, and when in doubt a path stays `main` (so `--fail-on main` never hides production code). Directory names are matched as follows. Case-insensitive: the whole name is `test`, `tests`, `testing`, `testdata`, `testutil(s)`, `testlib`, `testsuite`, `testcases`, `testhelpers` or `testfixtures` (a bare `test` prefix is not enough: `Testimonials` and `testssl` stay main); or it is one of `__tests__`, `__mocks__`, `mock(s)`, `spec(s)`, `fixture(s)`, `e2e`, `bogo`, `conformance`, `ci`; or, split on `-`, `_` and `.`, it has a token `test(s)`, `testing`, `bench(es)`, `benchmark(s)`, `fuzz`, `fuzzing`, `example(s)`, `sample(s)`, `mock(s)` or `ci` (`Foo.Tests`, `my-benches`). Case-sensitive: the name ends in `Tests` (`FuzzTests`, `UnitTests`) or is exactly `UnitTest` or `IntegrationTest`; `SpeedTest/` and `latest/` stay main. A top-level `Snippets/` directory is test (`app/snippets/` is not). File names: `*_test.go`, `test_*`/`*_test`/`*_unittest` for Python, C and C++, `*_tests.py`, `conftest.py`, `*.test.*`/`*.spec.*` for JS/TS, `*Test.java`, `*Tests.java`, `*Test.kt`, `*Spec.scala`, `*Suite.scala`, and `test.rs`/`tests.rs`/`*_test.rs`. There are no C# or Ruby file-name rules: test projects sit in `Foo.Tests/`, `spec/` or `test/`. `scripts/` stays main.

### Coverage

After a source scan mirasec reports, per language, the number of files, the crypto-relevant files, whether public-key rules exist (a loaded signature tagged `public-key` for that language), and the rule packs (`signatureId@version`). `overall` is `incomplete` when a language without public-key rules has crypto-relevant files in main or vendored code, or when matches were dropped at the scan caps; shell scripts (`.sh`, `.bash`, `.zsh`, `.ksh` and extension-less files with a shell shebang) are a coverage language since v0.1.5, covered by the `shell-openssl-cli` pack.

### Shell scripts

The pack looks for the command word (`openssl`, `$OPENSSL`, `${OPENSSL}`, `"$OPENSSL"`, `ssh-keygen`) followed by a key-generating or key-using subcommand, on one line or on backslash-continued lines (LF or CRLF). Reported as sites: `genrsa`, `gendsa`, `dsaparam` and `dhparam` with a bit count, `ecparam -genkey` or `-name`, `genpkey -algorithm` with a literal algorithm, `req -newkey`, `req -x509 -key`, `x509 -signkey`, `rsautl`, `ssh-keygen -t rsa|dsa|ecdsa|ed25519`. Heuristic (confidence 0.6 or lower): `pkeyutl` and `dgst -sign`, whose key type is not visible, so an ML-DSA or other post-quantum key is over-reported as a vulnerable `PUBLIC-KEY`/`PRIVATE-KEY`; and `ssh-keygen -N` without `-t`, whose default key type depends on the OpenSSH version.

What shell scanning cannot see: `genpkey -algorithm "$var"` (the variable may hold a post-quantum algorithm), `dgst -verify`, other variable names for the command (`$OPENSSL_BIN`), commands assembled in strings or generated by heredocs, `openssl req` with neither `-key` nor `-newkey` (it generates a default RSA key), `openssl` mentioned in `echo` text (reported as a false positive), and arguments passed through variables. Reads of existing material (`ecparam -list_curves`, `-in` reads, `dhparam -check`, `x509 -req`, `pkcs8`) are not sites. The result is then `incomplete` instead of `no-vulnerable-findings` (CLI exit 3). Endpoint scans carry no coverage section.

### What a match reports

- Every match of every pattern is reported (at most 200 matches per pattern per file; the excess is counted in the `mirasec:walk.truncatedMatches` CBOM property). Each match is one site with its own file and line.
- The name of the asset is the first capture group of the regex, or else the pattern's `name`. Put the algorithm in a capture group when the source spells it (`Cipher.getInstance("AES/GCM/NoPadding")`), and use `name` when the pattern itself identifies it (`rsa\.GenerateKey\s*\(` is RSA).
- A pattern with neither a capture group nor a `name` is a **hint**: the match is recorded but it never becomes an asset, a finding or a CBOM component. Manifest and filename matches are hints too. Custom rule sets written before v0.1.1 that relied on the pattern's `signatureId` as the name now produce hints until they add `name`.
- Matches on comment lines are skipped: a line whose first non-blank characters are `//`, `/*` or a block-comment continuation (`* `, `*/`) in C-like languages (Java, Kotlin, Scala, Groovy, Go, C, C++, Rust, JavaScript, TypeScript, C#, Swift, PHP), or `#` in Python, Ruby, shell and YAML. This is a line-prefix check, not comment parsing: a trailing comment after code, and the interior lines of a block comment that do not start with `*`, are still scanned. `#` is not a comment marker in C-like languages, so `#include` rules keep working.
- The evidence snippet is the trimmed source line of the match (at most 200 characters).

### What counts as a site

The rule packs and the benchmark ground truth use one definition. A site is one non-comment source line that holds:

- a call to a public-key API (function, method, constructor), including a call with a non-literal algorithm such as Java `KeyFactory.getInstance(var)` (a `PUBLIC-KEY` finding, confidence 0.6);
- a reference to an algorithm constant or a string literal that names a public-key algorithm, curve or TLS group (`x509.SHA256WithRSA`, `"RS256"`, `NID_X9_62_prime256v1`);
- a TLS context creation, group or curve configuration, DH/ECDH parameter setup, or a certificate or private-key load;
- the definition or header prototype of a custom public-key routine, or a provider object, named after an algorithm (`pgp_rsa_encrypt`, rustls `pub static X25519`);
- a standalone string literal or static list that names TLS groups outside a groups call (grpc `"X25519MLKEM768:X25519:P-256"`, rustls `DEFAULT_KX_GROUPS`), anchored at its first line.

Not sites: import, include and `use` lines; comments; type-only references (`*rsa.PublicKey`, `EVP_PKEY *`, `isinstance` checks); lifecycle calls (`*_free`, `*_up_ref`, a context `*_init`, `*_new()` without an algorithm); size getters (`RSA_size`); protocol code-point constants; log and error strings; and CLI or config option vocabulary (a `"rsa"` choice string, `key_type == "ecdsa"`): the keygen or load call the value feeds is the site. One line is one site, a multi-line call is one site at its API identifier, and a multi-step operation counts once at its init call. Certificate loads, CSR loaders and truststore loads are `X.509`; private-key and keystore loads are `PRIVATE-KEY`; public-key decodes are `PUBLIC-KEY`; a keystore type selection alone is not a site.

### Name vocabulary

Rules may emit only names the policy classifies:

| Names | Classification |
|---|---|
| `RSA`, `RSA-OAEP`, `RSA-PSS`, `SHA256withRSA` style, `DSA`, `ECDSA`, `EdDSA`, `Ed25519`, `Ed448`, `ECDH`, `X25519`, `X448`, `DH`, `FFDHE*`, `ElGamal`, `EC` and curve names (`P-256`, `secp256r1`, `prime256v1`, `brainpoolP256r1`), `X.509`, `PRIVATE-KEY`, `PUBLIC-KEY` | vulnerable, P0 |
| JOSE `RS256`..`RS512`, `PS256`..`PS512`, `ES256`..`ES512`, `ES256K` | vulnerable, P1, in every language (`EdDSA` stays P0) |
| `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM*`, `ML-KEM-*`, `ML-DSA-*`, `SLH-DSA-*` | post-quantum, P3 |

### TLS group outcomes

Rules with `role: tls-groups` and `role: tls-context` feed a per-file post-pass that reports one of four protocol assets (usage `key_exchange`, key-establishment deadline):

| Name | When | Result |
|---|---|---|
| `TLS-KEX-CLASSICAL` | A literal group list with only classical groups (`X25519`, `P-256`, `secp384r1`, `FFDHE*`) | vulnerable, P0 |
| `TLS-KEX-HYBRID-MLKEM` | A literal list with a hybrid group (`X25519MLKEM768`) | PQC-ready, P3 |
| `TLS-KEX-CONFIGURABLE` | The groups call or field takes a variable or config value | vulnerable, P1: make sure the deployed value starts with `X25519MLKEM768` |
| `TLS-KEX-LIBRARY-DEFAULT` | A context creation (`SSL_CTX_new`, `tls.Config{`, `ssl.create_default_context(`) in a file with no groups site | vulnerable, P1: depends on library defaults |

A quoted literal that holds no known group is dropped, and in a file with a groups site context creations are not reported. The classification is per file: groups set in another file leave a library-default finding. DH/ECDH setup calls (`SSL_CTX_set_tmp_dh`, `PEM_read_DHparams`, `SSL_CTX_set_ecdh_auto`) are separate P0 `DH`/`ECDH` sites. TLS cipher-suite strings are not detected in source; see Limitations in the README.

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
