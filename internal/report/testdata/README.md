# SARIF schema (fetched, not vendored)

The OASIS SARIF 2.1.0 JSON schema is not stored in this repository. The schema test in `sarif_test.go` reads it from the path in env `MIRASEC_SARIF_SCHEMA` and is skipped when that is unset.

- Source: https://github.com/oasis-tcs/sarif-spec, path `sarif-2.1/schema/sarif-schema-2.1.0.json`
- Pinned ref: commit `1742a253eb654bf8a4ed7c60eaef7412b2c23553`
- SHA-256: `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` (checked by the test)
- Locally: `make sarif-schema` downloads it to `.cache/` (gitignored); `make test` then passes it into the container.
- CI: `.github/workflows/ci.yml` downloads it in every test job.
