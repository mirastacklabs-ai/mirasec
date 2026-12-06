#!/usr/bin/env bash
# bump-version.sh and verify-versions.sh must agree on the five version-bearing files.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/plugin/.claude-plugin" "$tmp/.claude-plugin" "$tmp/npm/mirasec" "$tmp/scripts"
cp plugin/.claude-plugin/plugin.json "$tmp/plugin/.claude-plugin/"
cp plugin/.mcp.json "$tmp/plugin/"
cp .claude-plugin/marketplace.json "$tmp/.claude-plugin/"
cp server.json "$tmp/"
cp npm/mirasec/package.json.tmpl "$tmp/npm/mirasec/"
cp scripts/bump-version.sh scripts/verify-versions.sh "$tmp/scripts/"

(cd "$tmp" && ./scripts/bump-version.sh 9.9.9 >/dev/null)
(cd "$tmp" && ./scripts/verify-versions.sh v9.9.9 >/dev/null) || { echo "FAIL: verify v9.9.9 should pass"; exit 1; }

out=$(cd "$tmp" && ./scripts/verify-versions.sh v9.9.8 2>&1) && { echo "FAIL: verify v9.9.8 should fail"; exit 1; }
for f in plugin/.claude-plugin/plugin.json plugin/.mcp.json .claude-plugin/marketplace.json server.json npm/mirasec/package.json.tmpl; do
  grep -qF "$f" <<<"$out" || { echo "FAIL: mismatch output does not name $f"; echo "$out"; exit 1; }
done
# '+' build metadata is not a valid Docker tag: reject it.
(cd "$tmp" && ./scripts/bump-version.sh 1.0.0+build >/dev/null 2>&1) && { echo "FAIL: bump should reject +"; exit 1; }
# No mirasec@ arg: verify must fail, not pass vacuously.
sed -i.bak 's/mirasec@/other@/' "$tmp/plugin/.mcp.json"
(cd "$tmp" && ./scripts/verify-versions.sh v9.9.9 >/dev/null 2>&1) && { echo "FAIL: verify should fail without a mirasec@ arg"; exit 1; }
echo "OK: versioning"
