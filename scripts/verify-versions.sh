#!/usr/bin/env bash
# Usage: scripts/verify-versions.sh <tag>   (leading "v" is stripped)
# Exits non-zero and lists every release file whose version differs from the tag.
set -euo pipefail
v="${1:-}"
v="${v#v}"
[ -n "$v" ] || { echo "usage: $0 <tag>" >&2; exit 2; }
cd "$(dirname "$0")/.."
VERSION="$v" node -e '
const fs = require("fs");
const want = process.env.VERSION;
const rd = (f) => JSON.parse(fs.readFileSync(f, "utf8"));
const bad = [];
const check = (f, got) => { const wrong = got.filter(([, x]) => x !== want); if (wrong.length) bad.push(f + ": " + wrong.map(([k, x]) => k + "=" + x).join(", ") + " (want " + want + ")"); };
check("plugin/.claude-plugin/plugin.json", [["version", rd("plugin/.claude-plugin/plugin.json").version]]);
const pinned = rd("plugin/.mcp.json").mirasec.args.filter((a) => a.startsWith("mirasec@")).map((a) => ["args", a.slice(8)]);
if (pinned.length === 0) bad.push("plugin/.mcp.json: no mirasec@<version> arg found");
check("plugin/.mcp.json", pinned);
check(".claude-plugin/marketplace.json", rd(".claude-plugin/marketplace.json").plugins.map((p) => [p.name, p.version]));
const s = rd("server.json");
const sn = s.packages.find((p) => p.registryType === "npm");
const so = s.packages.find((p) => p.registryType === "oci");
if (!sn || !so) bad.push("server.json: needs an npm and an oci package");
else check("server.json", [["version", s.version], ["npm.version", sn.version], ["oci.tag", so.identifier.replace(/^.*:/, "")]]);
const n = rd("npm/mirasec/package.json.tmpl");
check("npm/mirasec/package.json.tmpl", [["version", n.version], ...Object.entries(n.optionalDependencies)]);
if (bad.length) { console.error("version mismatch:\n  " + bad.join("\n  ")); process.exit(1); }
console.log("all versions are " + want);
'
