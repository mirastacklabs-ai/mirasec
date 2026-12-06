#!/bin/sh
# Drives dist/interop/mirasec (linux build) with the MCP Inspector CLI.
# Runs inside a node container: see `make mcp-interop`.
set -e
BIN=/src/dist/interop/mirasec
INSPECT="npx -y @modelcontextprotocol/inspector@0.17.2 --cli $BIN mcp --data-dir /tmp/mirasec-interop"

$INSPECT --method tools/list > /tmp/list.json
cat /tmp/list.json
test "$(grep -c '"name": "' /tmp/list.json)" -ge 7
grep -q scan_source /tmp/list.json

$INSPECT --method tools/call --tool-name scan_source \
  --tool-arg path=/src/testdata/fixtures/cryptoapp --tool-arg wait_seconds=50 > /tmp/call.json
cat /tmp/call.json
grep -q scanId /tmp/call.json
if grep -q '"isError": true' /tmp/call.json; then echo "tool returned isError"; exit 1; fi
echo "mcp-interop OK"
