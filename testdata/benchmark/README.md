# Benchmark ground truth

Each `<name>.yaml` here pins a real open-source repository at a commit and lists, by `path:line`, the
public-key cryptography sites a correct scanner must report. `make benchmark` (see `scripts/benchmark.sh`)
clones the pinned commits in a container, scans them with the built binary and scores the CBOM against these
files (`internal/benchmark`). Ground truth stores `path:line` and a short note, never source text.
Gates (per repo): recall >= 0.95, precision >= 0.90 with no unlabelled false positives, no false clean,
PQC-ready sites never reported vulnerable, kafka baseline kept, `expect` values, scan time <= 15 min.
Scope (`main` / `test` / `vendored`) is derived from the path by `scanner.Scope`.

## B.1 File format (FROZEN): `testdata/benchmark/<name>.yaml`

```yaml
name: postgres                      # = file name
repo: postgres/postgres             # GitHub owner/name
commit: e130c1ddb1fa93a66f491afb90773590521519c0   # 40 hex, validated
license: PostgreSQL
extensions: [.c, .h]                # files scored (both GT sites and findings), lowercase, with dot
expect:                             # all optional; checked when present
  coverage: complete                # complete | incomplete (mirasec:coverage.overall)
  exitCode: 1
baseline: kafka.baseline-v0.1.1.tsv # optional (kafka only): v0.1.1 findings that must not be lost
dirs:                               # informational, from §A
  main: [src/backend, src/interfaces/libpq, contrib]
  test: [src/test]
  vendored: []
  generated: []
method:
  apiList: "§E C/C++ list as of v012-plan + additions below"
  greps:                            # every regex run over the clone, verbatim, for reproducibility
    - '\b(RSA_[a-z0-9_]+|EVP_PKEY_(RSA|EC|DH|DSA|ED25519|X25519)\b|...)'
  candidates: 112                   # grep hit lines reviewed (all scopes)
decisions:                          # group decisions over candidate lines (§B.2); one entry per group
  - id: d-free
    match: '\b(DH|RSA|EC_KEY|DSA)_free\b'
    verdict: not-a-site             # site | not-a-site
    why: lifecycle call
sites:
  - path: src/backend/libpq/be-secure-openssl.c   # repo-relative, forward slashes
    line: 1546                      # 1-based, the anchor line (§B.3)
    asset: DH                       # canonical vocabulary name (§D.3); several: "RSA, EC"
    class: key-establishment        # key-establishment | signature | pke | kem | symmetric | hash | config
    quantumVulnerable: true
    pqcReady: false                 # true only for a PQC or hybrid site (then quantumVulnerable: false)
    scope: main                     # main | test | vendored, MUST equal scanner.Scope(path) (B.4)
    heuristic: false                # true when only a name heuristic can find it (decision 5)
    decision: d-pem                 # optional: the group decision that admitted it
    note: PEM_read_DHparams loads the DH parameter file
rejected:                           # individually judged candidates that are not sites (optional; groups go in decisions)
  - {path: contrib/pgcrypto/pgp.h, line: 68, why: enum definition of a code point}
falsePositives:                     # findings judged wrong, filled after the first benchmark run
  - {path: src/x.c, line: 10, asset: EC, reason: "EC_ in a macro name unrelated to crypto"}
```

## B.2 Method (every lane, per repo)

1. **Clone** in a named volume: `docker volume create mirasec-bench-<name>`; fetch `--depth 1` at the pinned SHA inside
   `golang:1.26.11`; verify `git rev-parse HEAD`. Remove the volume when the lane finishes.
2. **Broad grep, BEFORE writing any rule**: run the §E API regexes for the language over the whole clone (all scopes),
   `grep -rnE --include=<ext>`; also grep for repo-specific wrappers you discover while reading (e.g. smallstep
   `keyutil\.Generate`, pgcrypto `PGP_PUB_(RSA|ELG|DSA)`); a wrapper that accounts for ≥ 3 main-scope sites gets a
   pack pattern. Candidate lists with source context go to the worktree's gitignored `.superpowers/v012-gt/` only
   (scratch; delete at lane end). Record every regex in `method.greps`.
3. **Review**: group candidates by (identifier, syntactic form), decide each group once (`decisions`), then read every
   line of every group for exceptions (`rejected` or an explicit site). Every main-scope candidate line is decided.
   Test/vendored candidates: recording sites is optional (only main is gated), but never record a wrong one.
4. **Commit the GT first** (commit "test(benchmark): ground truth for <repo>") before the pack commit, so review can
   see the GT was not fitted to the rules. The reviewer spot-checks 10 random `not-a-site` candidates per repo.
5. After the first benchmark run: every unmatched main-scope vulnerable finding is either a missing GT site (add it,
   note why the grep missed it) or a labelled `falsePositives` entry. Never delete a GT site to pass a gate.

## B.3 What counts as a site (FROZEN rules, all languages)

A **site** is one source line (outside comments) that holds at least one occurrence of:
- (a) a **call** to a listed public-key API (function, method, constructor) from §E or a recorded wrapper;
- (b) a **reference to a listed algorithm constant / enum value, or a string literal naming a public-key algorithm,
  curve or TLS group** (`x509.SHA256WithRSA`, `jose.ES256`, `"RS256"`, `NID_X9_62_prime256v1`, `SignatureScheme::ED25519`,
  `PGP_PUB_RSA_SIGN` in a `case`) that selects or compares an algorithm;
- (c) a **TLS** context creation, group/curve configuration, DH/ECDH parameter setup, or certificate/private-key load;
- (d) the **definition or declaration of a custom public-key routine or provider object named after an algorithm**
  (`pgp_rsa_encrypt` definition and its header prototype; rustls `pub static X25519: &dyn SupportedKxGroup`).

Not sites: import/include/`use` lines; comments and doc comments; type-only references (a type used in a declaration,
parameter, field, generic argument, type assertion or type switch: `*rsa.PublicKey`, `isinstance(k, rsa.RSAPrivateKey)`,
`EVP_PKEY *`, `SigningKey` trait); lifecycle-only calls (`*_free`, `*_up_ref`, `*_init` of a context, `*_new()` without
an algorithm argument); size/length getters (`RSA_size`, `.Size()`, `key_size` checks); definitions of protocol
code-point enums/constants (`RSA_PKCS1_SHA256 => 0x0401`, `PGP_PUB_RSA_SIGN = 1`); strings in log/error messages.

Anchoring and counting:
- **One site per line.** Several names on one line (`['RS256','RS384','RS512']`) are one site (`asset: "RS256, RS384, RS512"`).
- **Multi-line call or composite literal = one site at the line of the API identifier** (the call name, the field name
  `CurvePreferences`, the `static`/`const` name). Continuation lines are never separate sites unless they contain
  another listed API *call*.
- **Multi-step operations count once**, at the init or one-shot call (`EVP_DigestSignInit` is a site;
  `EVP_DigestSignUpdate/Final` are not).
- **TLS** (decisions 6, 7; engine semantics in §D.4):
  - a group/curve configuration call or field is one site: classical-only literal list → `TLS-KEX-CLASSICAL`
    (P0, key-establishment); list containing a hybrid/PQC group → `TLS-KEX-HYBRID-MLKEM` (`pqcReady: true`,
    `quantumVulnerable: false`); non-literal argument (variable, config value) → `TLS-KEX-CONFIGURABLE` (P1, vulnerable);
  - a string literal / static list that names groups and is not inside such a call (grpc `"X25519MLKEM768:X25519:P-256..."`,
    rustls `DEFAULT_KX_GROUPS = &[...]`) is a groups site of the same three kinds, anchored at its first line;
  - a TLS context creation (`SSL_CTX_new`, `tls.Config{`, `ssl.create_default_context(`, `SSLContext.getInstance(`,
    `tls.createServer(`, `ClientConfig::builder(`...) is a `TLS-KEX-LIBRARY-DEFAULT` site (P1) **only in a file that has
    no groups site**; in a file with a groups site, context creations are not sites;
  - DH/ECDH setup (`SSL_CTX_set_tmp_dh`, `set_dh_auto`, `PEM_read_DHparams`, `SSL_CTX_set_ecdh_auto`) is a site of its
    own (`DH` / `ECDH`, P0), whether or not the file configures groups;
  - certificate load/use = `X.509` (signature); private-key load/use = `PRIVATE-KEY` (or the algorithm when the API
    names it, e.g. `SSL_CTX_use_RSAPrivateKey` → `RSA`). Both P0 vulnerable ("algorithm chosen by the operator" note).
- Maintainer-listed misses are sites (postgres `X509_get_signature_info`, rule (a)). Valkey `config.c:3725`
  `"tls-dh-params-file"` is NOT a gated site (config-option declaration; the gated DH site is `tls.c` `SSL_CTX_set_tmp_dh`),
  record it under `rejected` with that reason (Ruling R3).
- Generated files keep their path scope and are judged like any file.
