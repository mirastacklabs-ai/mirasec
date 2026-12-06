# All tooling runs in containers; nothing is installed on the host.
GO_IMAGE       ?= golang:1.26.11
LINT_IMAGE     ?= golangci/golangci-lint:v2.15.0
GITLEAKS_IMAGE ?= ghcr.io/gitleaks/gitleaks:v8.30.1
TEST_IMAGE     ?= mirasec-test:local
PKG            ?= ./...
RUN            ?=

CACHES = -v mirasec-gomod:/go/pkg/mod -v mirasec-gocache:/root/.cache/go-build
DOCKER = docker run --rm -v "$(CURDIR)":/src $(CACHES) -w /src

PLATFORMS = linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

# fmt and fmt-check share this list (only existing dirs)
GOFMT_DIRS = $(wildcard cmd internal pkg tools)

.PHONY: deps tidy test integration lint fmt secrets cross

deps: ## fetch the modules the build needs into the cache volume (needs network)
	$(DOCKER) $(GO_IMAGE) sh -c "go build ./... && go vet ./..."

tidy: ## go mod tidy (needs network)
	$(DOCKER) $(GO_IMAGE) go mod tidy

SARIF_SCHEMA     = .cache/sarif-schema-2.1.0.json
SARIF_SCHEMA_REF = 1742a253eb654bf8a4ed7c60eaef7412b2c23553
SARIF_SCHEMA_SHA = c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e

.PHONY: sarif-schema
sarif-schema: ## download the OASIS SARIF schema (not vendored) for the schema test; needs network
	mkdir -p .cache
	$(DOCKER) $(GO_IMAGE) sh -c 'curl -fsSL --retry 3 -o $(SARIF_SCHEMA) https://raw.githubusercontent.com/oasis-tcs/sarif-spec/$(SARIF_SCHEMA_REF)/sarif-2.1/schema/sarif-schema-2.1.0.json && echo "$(SARIF_SCHEMA_SHA)  $(SARIF_SCHEMA)" | sha256sum -c -'

test: ## unit tests, no network (uses .cache/sarif-schema when `make sarif-schema` was run)
	$(DOCKER) --network none $(if $(wildcard $(SARIF_SCHEMA)),-e MIRASEC_SARIF_SCHEMA=/src/$(SARIF_SCHEMA))  $(GO_IMAGE) go test -race -count=1 $(PKG) $(if $(RUN),-run '$(RUN)')

integration: ## tests tagged `integration` (need nmap and network)
	docker build -q -t $(TEST_IMAGE) -f Dockerfile.test .
	$(DOCKER) $(TEST_IMAGE) go test -tags integration -count=1 $(PKG) $(if $(RUN),-run '$(RUN)')

lint:
	$(DOCKER) $(LINT_IMAGE) golangci-lint run $(PKG)

fmt:
	$(DOCKER) $(GO_IMAGE) gofmt -w $(GOFMT_DIRS)

.PHONY: fmt-check
fmt-check: ## fail if any Go file is not gofmt-clean
	@out=$$($(DOCKER) $(GO_IMAGE) gofmt -l $(GOFMT_DIRS)); \
	  if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi; echo "gofmt: clean"

secrets:
	docker run --rm -v "$(CURDIR)":/src -w /src $(GITLEAKS_IMAGE) git --no-banner /src

cross: ## build for all release platforms
	@for p in $(PLATFORMS); do \
	  os=$${p%/*}; arch=$${p#*/}; echo "== $$os/$$arch"; \
	  $(DOCKER) -e CGO_ENABLED=0 -e GOOS=$$os -e GOARCH=$$arch $(GO_IMAGE) go build -o /dev/null ./... || exit 1; \
	done

.PHONY: vuln
vuln: ## govulncheck, fails on reachable vulns (needs network)
	$(DOCKER) $(GO_IMAGE) go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...

.PHONY: plugin-validate skills-check

plugin-validate:
	./scripts/validate-plugin.sh

skills-check:
	./scripts/check-skills-mirror.sh

.PHONY: snapshot npm-test docker-build version-test

GORELEASER_IMAGE ?= goreleaser/goreleaser:v2.20.4
NODE_IMAGE       ?= node:22

snapshot: ## GoReleaser snapshot build into dist/
	docker run --rm -v "$(CURDIR)":/src $(CACHES) -w /src --entrypoint goreleaser $(GORELEASER_IMAGE) release --snapshot --clean --skip=sign,publish

npm-test: ## npm packaging tests (build script and launcher shim)
	docker run --rm -v "$(CURDIR)":/src -w /src $(NODE_IMAGE) node --test "npm/test/*.test.mjs"

docker-build: ## build the runtime image as mirasec:dev
	docker build -t mirasec:dev .

version-test: ## bump/verify scripts agree
	docker run --rm -v "$(CURDIR)":/src -w /src $(NODE_IMAGE) ./scripts/test-versioning.sh

.PHONY: mcp-interop

# Second, independent MCP client: the official Inspector CLI in a node
# container against the linux build (needs network for npx the first time).
# The binary lands in dist/interop (git-ignored).
mcp-interop: ## tools/list + tools/call through the MCP Inspector CLI
	mkdir -p dist/interop
	$(DOCKER) -e CGO_ENABLED=0 -e GOOS=linux $(GO_IMAGE) go build -o dist/interop/mirasec ./cmd/mirasec
	docker run --rm -v "$(CURDIR)":/src -w /src $(NODE_IMAGE) sh scripts/mcp-interop.sh

# Benchmark: clone the pinned corpus, scan, score (plan v0.1.2 section C). REPO=<name> runs one repo and
# keeps its clone in the named volume mirasec-bench-<REPO> (remove it with `docker volume rm` when done).
BENCH_GT ?= testdata/benchmark
.PHONY: benchmark
export REPO
benchmark: ## clone the pinned corpus in a container, scan, score (needs network, ~20-30 min)
	@if [ -n "$$REPO" ]; then printf '%s' "$$REPO" | grep -Eq '^[a-z0-9][a-z0-9._-]*$$' || { echo "benchmark: REPO must match ^[a-z0-9][a-z0-9._-]*$$" >&2; exit 2; }; fi
	mkdir -p .cache/benchmark
	@vol=""; if [ -n "$$REPO" ]; then vol="-v mirasec-bench-$$REPO:/work/$$REPO"; fi; \
	set -x; docker run --rm -v "$(CURDIR)":/src:ro -v "$(CURDIR)/.cache/benchmark":/out -v mirasec-gomod:/go/pkg/mod -v mirasec-gocache:/root/.cache/go-build \
		--tmpfs /work:size=8g,exec $$vol \
		-e REPO="$$REPO" -e GT_DIR=/src/$(BENCH_GT) -w /src $(GO_IMAGE) sh scripts/benchmark.sh

.PHONY: action-test action-lint
ACTIONLINT_IMAGE ?= rhysd/actionlint:1.7.12

action-test: ## offline tests of the GitHub Action helper scripts
	docker build -q -t mirasec-action-test:local -f scripts/action/Dockerfile.test scripts/action
	$(DOCKER) --network none mirasec-action-test:local bash scripts/action/test.sh

action-lint: ## shellcheck the action scripts, actionlint a workflow that uses ./ (checks action.yml inputs)
	docker run --rm -v "$(CURDIR)":/repo -w /repo --entrypoint shellcheck $(ACTIONLINT_IMAGE) scripts/action/*.sh
	docker run --rm -v "$(CURDIR)":/repo -w /repo $(ACTIONLINT_IMAGE) scripts/action/lint-workflow.yml
