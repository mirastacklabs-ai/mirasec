#!/usr/bin/env bash
# Validate the marketplace (.) and the plugin (./plugin).
# Uses the host `claude` CLI if present; otherwise a pinned CLI in Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
for dir in . ./plugin; do
  echo "== claude plugin validate $dir"
  if command -v claude >/dev/null 2>&1; then
    claude plugin validate "$dir"
  else
    docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD":/w:ro -w /w node:22 \
      npx -y @anthropic-ai/claude-code@2.1.337 plugin validate "$dir"
  fi
done
