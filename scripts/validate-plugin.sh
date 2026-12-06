#!/usr/bin/env bash
# Validate the marketplace (.) and the plugin (./plugin) with the Claude Code CLI, in Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
for dir in . ./plugin; do
  echo "== claude plugin validate $dir"
  docker run --rm -v "$PWD":/w -w /w node:22 npx -y @anthropic-ai/claude-code plugin validate "$dir"
done
