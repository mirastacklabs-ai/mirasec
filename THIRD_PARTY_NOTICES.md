# Third-party notices

mirasec is Apache-2.0 (see LICENSE). The release binary statically links the Go modules below (runtime dependencies of `./cmd/mirasec`; test-only and build-only tools are not listed). Each module's full licence text is in its source repository, and in the Go module cache when you build from source (`go mod download`). Source for every module is at `https://<module path>` (or pkg.go.dev for the module path).

Modules marked (MPL) are under the Mozilla Public License 2.0. mirasec uses them unmodified. Their source code is available from the URLs above and from the Go module proxy (`https://proxy.golang.org/<module>/@v/<version>.zip`). The MPL-2.0 use is maintainer-approved (2026-12-06), see docs/licenses.md. `filepath-securejoin` is dual-licensed per file (BSD-3-Clause and MPL-2.0).

| Module | Version | Licence | Source |
|---|---|---|---|
| dario.cat/mergo | v1.0.0 | BSD-3-Clause | https://pkg.go.dev/dario.cat/mergo |
| filippo.io/edwards25519 | v1.2.0 | BSD-3-Clause | https://pkg.go.dev/filippo.io/edwards25519 |
| github.com/KyleBanks/depth | v1.2.1 | MIT | https://github.com/KyleBanks/depth |
| github.com/ProtonMail/go-crypto | v1.1.6 | BSD-3-Clause | https://github.com/ProtonMail/go-crypto |
| github.com/beorn7/perks | v1.0.1 | MIT | https://github.com/beorn7/perks |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT | https://github.com/cespare/xxhash |
| github.com/cloudflare/circl | v1.6.3 | BSD-3-Clause | https://github.com/cloudflare/circl |
| github.com/cyphar/filepath-securejoin | v0.6.1 | BSD-3-Clause AND MPL-2.0 (MPL) | https://github.com/cyphar/filepath-securejoin |
| github.com/dustin/go-humanize | v1.0.1 | MIT | https://github.com/dustin/go-humanize |
| github.com/emirpasic/gods | v1.18.1 | BSD-2-Clause | https://github.com/emirpasic/gods |
| github.com/go-git/gcfg | v1.5.1-0.20230307220236-3a3c6141e376 | BSD-3-Clause | https://github.com/go-git/gcfg |
| github.com/go-git/go-billy/v5 | v5.9.2 | Apache-2.0 | https://github.com/go-git/go-billy |
| github.com/go-git/go-git/v5 | v5.19.4 | Apache-2.0 | https://github.com/go-git/go-git |
| github.com/go-openapi/jsonpointer | v0.21.0 | Apache-2.0 | https://github.com/go-openapi/jsonpointer |
| github.com/go-openapi/jsonreference | v0.21.0 | Apache-2.0 | https://github.com/go-openapi/jsonreference |
| github.com/go-openapi/spec | v0.21.0 | Apache-2.0 | https://github.com/go-openapi/spec |
| github.com/go-openapi/swag | v0.23.0 | Apache-2.0 | https://github.com/go-openapi/swag |
| github.com/go-sql-driver/mysql | v1.10.0 | MPL-2.0 (MPL) | https://github.com/go-sql-driver/mysql |
| github.com/gofrs/uuid/v5 | v5.1.0 | MIT | https://github.com/gofrs/uuid |
| github.com/golang/groupcache | v0.0.0-20241129210726-2c02b8208cf8 | Apache-2.0 | https://github.com/golang/groupcache |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | https://github.com/google/uuid |
| github.com/hashicorp/golang-lru/v2 | v2.0.7 | MPL-2.0 (MPL) | https://github.com/hashicorp/golang-lru |
| github.com/jbenet/go-context | v0.0.0-20150711004518-d14ea06fba99 | MIT | https://github.com/jbenet/go-context |
| github.com/josharian/intern | v1.0.0 | MIT | https://github.com/josharian/intern |
| github.com/kevinburke/ssh_config | v1.2.0 | MIT | https://github.com/kevinburke/ssh_config |
| github.com/klauspost/compress | v1.20.5 | BSD-3-Clause, Apache-2.0, MIT (per subpackage) | https://github.com/klauspost/compress |
| github.com/mailru/easyjson | v0.7.7 | MIT | https://github.com/mailru/easyjson |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause | https://github.com/munnerz/goautoneg |
| github.com/pjbgf/sha1cd | v0.8.0 | Apache-2.0 | https://github.com/pjbgf/sha1cd |
| github.com/prometheus/client_golang | v1.20.5 | Apache-2.0 | https://github.com/prometheus/client_golang |
| github.com/prometheus/client_model | v0.6.2 | Apache-2.0 | https://github.com/prometheus/client_model |
| github.com/prometheus/common | v0.65.0 | Apache-2.0 | https://github.com/prometheus/common |
| github.com/prometheus/procfs | v0.15.1 | Apache-2.0 | https://github.com/prometheus/procfs |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause | https://github.com/remyoudompheng/bigfft |
| github.com/sergi/go-diff | v1.4.0 | MIT | https://github.com/sergi/go-diff |
| github.com/skeema/knownhosts | v1.3.1 | Apache-2.0 | https://github.com/skeema/knownhosts |
| github.com/swaggo/files | v0.0.0-20220610200504-28940afbdbfe | MIT | https://github.com/swaggo/files |
| github.com/swaggo/http-swagger | v1.3.4 | MIT | https://github.com/swaggo/http-swagger |
| github.com/swaggo/swag | v1.16.6 | MIT | https://github.com/swaggo/swag |
| github.com/xanzy/ssh-agent | v0.3.3 | Apache-2.0 | https://github.com/xanzy/ssh-agent |
| github.com/xeipuuv/gojsonpointer | v0.0.0-20180127040702-4e3ac2762d5f | Apache-2.0 | https://github.com/xeipuuv/gojsonpointer |
| github.com/xeipuuv/gojsonreference | v0.0.0-20180127040603-bd5ef7bd5415 | Apache-2.0 | https://github.com/xeipuuv/gojsonreference |
| github.com/xeipuuv/gojsonschema | v1.2.0 | Apache-2.0 | https://github.com/xeipuuv/gojsonschema |
| go.uber.org/multierr | v1.10.0 | MIT | https://pkg.go.dev/go.uber.org/multierr |
| go.uber.org/zap | v1.27.1 | MIT | https://pkg.go.dev/go.uber.org/zap |
| golang.org/x/crypto | v0.60.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/crypto |
| golang.org/x/mod | v0.42.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/mod |
| golang.org/x/net | v0.63.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/net |
| golang.org/x/sync | v0.25.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/sync |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/sys |
| golang.org/x/tools | v0.52.0 | BSD-3-Clause | https://pkg.go.dev/golang.org/x/tools |
| google.golang.org/protobuf | v1.36.10 | BSD-3-Clause | https://pkg.go.dev/google.golang.org/protobuf |
| gopkg.in/warnings.v0 | v0.1.2 | BSD-2-Clause | https://pkg.go.dev/gopkg.in/warnings.v0 |
| gopkg.in/yaml.v3 | v3.0.1 | MIT AND Apache-2.0 | https://pkg.go.dev/gopkg.in/yaml.v3 |
| modernc.org/libc | v1.74.4 | BSD-3-Clause | https://pkg.go.dev/modernc.org/libc |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause | https://pkg.go.dev/modernc.org/mathutil |
| modernc.org/memory | v1.11.0 | BSD-3-Clause | https://pkg.go.dev/modernc.org/memory |
| modernc.org/sqlite | v1.57.0 | BSD-3-Clause | https://pkg.go.dev/modernc.org/sqlite |

Generated from `go list -deps ./cmd/mirasec` at the versions in go.mod. Regenerate when dependencies change.
