# License Policy & Exceptions

mirasec is licensed under Apache-2.0 (see [LICENSE](../LICENSE)). This document describes the policy for dependencies and records every exception.

## Policy

- Prefer Apache-2.0 libraries for compatibility and patent grant clarity.
- MIT, BSD, ISC and similar permissive licenses are acceptable.
- MPL-2.0 is acceptable for unmodified library use, and each use is recorded here.
- Avoid GPL-style copyleft licenses for runtime libraries. If unavoidable, document the exception and discuss it with the maintainers.
- Any non-Apache license must be listed here with a reason.

## Direct dependencies with notes

| Dependency | License | Notes |
|---|---|---|
| `github.com/go-git/go-git/v5` | Apache-2.0 | Repository scanning. There is no stable alternative in Go. |
| `github.com/go-sql-driver/mysql` | MPL-2.0 | MariaDB store. Approved by the maintainer on 2026-12-06 for unmodified library use. |
| `github.com/hashicorp/golang-lru/v2` | MPL-2.0 | In-memory TTL cache. Approved by the maintainer on 2026-12-06 for unmodified library use. |
| `github.com/santhosh-tekuri/jsonschema/v6` | Apache-2.0 | JSON Schema validator, used in tests only to validate CBOMs against the vendored CycloneDX 1.6 schema. |
| `github.com/Ullaakut/nmap` (vendored as `internal/thirdparty/nmap`) | MIT | Go bindings for nmap, kept for the network scanner planned for v0.2. Vendored for offline builds. Its `LICENSE` is kept in the vendored directory. |

All other direct dependencies are under Apache-2.0, MIT, BSD or ISC licenses. CI runs a license check that fails on anything else unless it is on the reviewed allowlist.

## nmap binary

The nmap binary is not bundled in v0.1.0. It is not part of the npm packages or the Docker image. When network scanning arrives, nmap will be used as an external program. nmap is under the Nmap Public Source License, so that distribution decision needs maintainer review first.

## How to request an exception

1. Open a pull request that adds the dependency and a section here explaining why it is needed.
2. Add a test or smoke example showing how the library is used.
3. Tag a maintainer as reviewer.
4. Add the dependency to the license-check allowlist in CI once approved.
