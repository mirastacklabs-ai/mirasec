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
- `patterns[].confidence`: a number from 0 to 1.
- `patterns[].evidence`: how much context to attach to a finding.

## Quantum policy

`quantum-policy.yaml` maps algorithm names to a classification: whether it is vulnerable, the reason (for example `public_key_shor` for RSA and elliptic-curve algorithms), a priority, and a recommended target by usage (for example ML-KEM-768 for key exchange and ML-DSA-65 for signatures). The default transition mode is hybrid. Policy references are NIST FIPS 203, 204 and 205.

## Adding or changing a rule

1. Edit or add a YAML file under `signatures/codescan/`.
2. Validate it against `signatures/codescan/rules.schema.json`.
3. Add a fixture that should match and one that should not, and a test that covers both.
4. Open a pull request. See [CONTRIBUTING.md](../CONTRIBUTING.md).
