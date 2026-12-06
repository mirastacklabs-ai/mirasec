# License Policy & Exceptions

This document describes the project's default license policy for dependencies and how to request or document exceptions. The preference is to use Apache-2.0 licensed libraries unless the team explicitly authorizes another license.

Default policy
- Prefer Apache-2.0 licensed libraries for compatibility and patent grant clarity.
- Avoid GPL-style copyleft licenses for runtime libraries; if unavoidable, document the exception and discuss with legal.

Exceptions
- BSD or MIT dependencies may be accepted but should be documented and flagged for reviewer attention.
- Any non-Apache license must be listed in this document and an explicit reason must be added.

Currently-approved exceptions
- `github.com/go-git/go-git/v5` — BSD-2-Clause. Approved for repository scanning since there is no stable production supported Go alternative that meets project requirements. If a replacement is identified, consider migrating.
- `github.com/Ullaakut/nmap` (vendored as `internal/thirdparty/nmap`) — MIT License. Approved for network discovery scanner functionality as it provides reliable nmap integration with stable Go bindings. Vendored to ensure offline builds and license compliance.

How to request an exception
1. Open a PR adding the dependency and include a `docs/licenses.md` section describing why it is necessary.
2. Add a test or smoke example showing the library's usage and trade-offs.
3. Tag a `legal` or `security` reviewer with the dependency and the PR.
4. If required, add a license-check CI step to maintainers' approval.

CI license-check integration
- See `dev/backend-implementation-doc.md` for recommended GitHub Actions steps to validate licenses automatically. The CI step should warn/failed on non-approved licenses.
