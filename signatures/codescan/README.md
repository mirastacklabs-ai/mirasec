# Detectors — Rule format and loader

This folder contains rule artifacts and guidance for the scanners used by the Go scanning engine.

Loader semantics

- Rule discovery: recursive glob under `signatures/codescan`.
- Validation: validate against `rules.schema.json` before compiling.
- Compilation: pre-compile regexes; prepare AST queries (Tree-sitter) if present.
- Runtime: detectors use compiled rules; changes can be hot-reloaded if `RuleLoader` watches FS and rules are versioned.

Best practices

- Keep rules small and focused (one behavior per rule).
- Add `tags`, `priority`, and `metadata.author` for governance.
- Provide golden examples for each rule to exercise false-positive and true-positive cases.

# API Structure
Rules Engine APIs:
- Create
- Modify/Delete
- List & Search

Grouping of Rules by Language:
- C
- C++
- Golang
- Java
- Python
- Rust

# Operator Guide

Overview
- Signatures are the source-of-truth for the codescan detector and are stored in the configured backend (Weaviate by default).
- Rules are authored as YAML files under `signatures/codescan/` and must validate against `dev/scanning-engine/rules.schema.json` before being seeded.

Rule Authoring
- Minimal required fields: `signatureId`, `language` and `patterns`.
- Patterns may be of type `regex` or `manifest`.

Example rule (YAML)
```yaml
signatureId: sig-crypto-1
language: go
version: "1.0"
description: Detects import of weak crypto algorithms
tags:
	- crypto
	- insecure
priority: 5
patterns:
	- signatureId: p1
		type: regex
		value: "import \"crypto/md5\""
	- signatureId: p2
		type: manifest
		value: "go.mod"
```

Seeding and Loader
- On startup the service runs the SignaturesLoader which:
	- discovers YAML files under `signatures/codescan` (recursive glob),
	- validates each file against `dev/scanning-engine/rules.schema.json`, and
	- upserts signatures into the store via `CreateSignature`/`UpdateSignature`.
- The loader skips unchanged signatures and updates only when the rule has changed.

Operator Notes
- To run seeding in a local dev environment without a Weaviate instance, run the loader unit tests which exercise the loader logic.
- For production, ensure the configured Weaviate endpoint is healthy; the service will refuse to start if seeding is required but Weaviate is unreachable.

Governance
- Use `tags` and `priority` to categorize and prioritize signatures.
- Maintain a changelog for signature updates using the `version` field.

Testing
- Unit tests are present for the loader and detector.
- Integration tests using `testcontainers-go` are optional and gated by an environment variable (see `internal/scan/integration_test.go`).

CI Recommendations
- Add a CI job that validates all YAML signatures with the JSON schema in `dev/scanning-engine/rules.schema.json`:
	- `go run ./cmd/...` or `python -m jsonschema` can be used depending on tooling.
- Optionally run the integration test in a dedicated integration pipeline that supports Docker.

Examples
- A minimal `patterns` list may include simple regex lines or manifest tokens prefixed with `manifest:` when expressed as raw string lists in the store (the loader converts YAML to JSON patterns).

Contact
- For questions about rule format or governance, contact the project maintainers.
