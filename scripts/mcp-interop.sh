#!/bin/sh
# Drives dist/interop/mirasec (linux build) with the MCP Inspector CLI.
# Runs inside a node container: see `make mcp-interop`.
set -e
BIN=/src/dist/interop/mirasec
WORK=$(mktemp -d)
INSPECT="npx -y @modelcontextprotocol/inspector@0.17.2 --cli $BIN mcp --data-dir $WORK/data"

$INSPECT --method tools/list > "$WORK/list.json"
cat "$WORK/list.json"
for t in scan_source scan_endpoint get_scan_status get_cbom get_quantum_readiness list_scans list_signatures; do
  grep -q "\"name\": \"$t\"" "$WORK/list.json" || { echo "missing tool $t"; exit 1; }
done
test "$(grep -c '"name": "' "$WORK/list.json")" -eq 7

$INSPECT --method tools/call --tool-name scan_source \
  --tool-arg path=/src/testdata/fixtures/cryptoapp --tool-arg wait_seconds=50 > "$WORK/call.json"
cat "$WORK/call.json"
grep -q scanId "$WORK/call.json"
if grep -q '"isError": true' "$WORK/call.json"; then echo "tool returned isError"; exit 1; fi
echo "mcp-interop OK"
