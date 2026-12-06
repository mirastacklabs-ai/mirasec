# Contributing

Thanks for helping. Please read [AGENTS.md](AGENTS.md) first. It holds the project rules for every contributor, human or automated, including the license policy, testing rules and pull request format. Also read the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development

Builds, tests and linters run in containers through the Makefile, so you need Docker and nothing else.

```bash
make deps          # fetch Go modules into a cache volume (needs network, once)
make test          # unit tests, offline
make test PKG=./internal/cache RUN=TestName   # one package or test
make lint          # golangci-lint
make fmt           # gofmt
make secrets       # gitleaks
make cross         # build for all release platforms
```

## Pull requests

- Keep each pull request focused, and explain why the change is needed.
- Include tests. New code must pass `gofmt` and `golangci-lint`.
- Do not commit secrets. Keep them in a gitignored `.env.local`.
- A new dependency must be Apache-2.0, or be flagged for maintainer review and added to [docs/licenses.md](docs/licenses.md).
- Changes to detection rules go under `signatures/`, with a test. See [docs/signatures.md](docs/signatures.md).
- Do not describe detection as more than it is. It is rule-based.

## Reporting bugs and security issues

Open an issue for bugs. For security problems, follow [SECURITY.md](SECURITY.md) instead.
