#!/usr/bin/env bash
# Usage: scripts/bump-version.sh <semver>
# Sets the version in every release file. Needs node (run it via `docker run node:22` on the host).
set -euo pipefail
v="${1:-}"
v="${v#v}"
[[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || { echo "usage: $0 <semver>" >&2; exit 2; }
cd "$(dirname "$0")/.."
VERSION="$v" node -e '
const fs = require("fs");
const v = process.env.VERSION;
const edit = (f, fn) => { const j = JSON.parse(fs.readFileSync(f, "utf8")); fn(j); fs.writeFileSync(f, JSON.stringify(j, null, 2) + "\n"); };
edit("plugin/.claude-plugin/plugin.json", (j) => { j.version = v; });
edit("plugin/.mcp.json", (j) => { j.mirasec.args = j.mirasec.args.map((a) => a.replace(/^mirasec@.*/, "mirasec@" + v)); });
edit(".claude-plugin/marketplace.json", (j) => { j.plugins.forEach((p) => { p.version = v; }); });
edit("server.json", (j) => {
  j.version = v;
  j.packages[0].version = v;
  j.packages[1].identifier = j.packages[1].identifier.replace(/:[^:/]*$/, ":" + v);
});
edit("npm/mirasec/package.json.tmpl", (j) => {
  j.version = v;
  for (const k of Object.keys(j.optionalDependencies)) j.optionalDependencies[k] = v;
});
'
echo "bumped to $v"
