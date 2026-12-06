#!/usr/bin/env bash
# Fail if the portable skills mirror drifts from plugin/skills.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! diff -r plugin/skills .agents/skills; then
  echo "ERROR: .agents/skills differs from plugin/skills" >&2
  exit 1
fi
for d in .agents/skills/*/; do
  n=$(basename "$d")
  if ! [[ "$n" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
    echo "ERROR: skill directory '$n' is not kebab-case" >&2
    exit 1
  fi
  if ! grep -qx "name: $n" "$d/SKILL.md"; then
    echo "ERROR: $d/SKILL.md frontmatter name does not equal the directory name '$n'" >&2
    exit 1
  fi
done
echo "OK: skills mirror in sync"
