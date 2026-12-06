#!/usr/bin/env bash
# Fail if the portable skills mirror drifts from plugin/skills.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! diff -r plugin/skills .agents/skills; then
  echo "ERROR: .agents/skills differs from plugin/skills" >&2
  exit 1
fi
echo "OK: skills mirror in sync"
