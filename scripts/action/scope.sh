#!/usr/bin/env bash
# Normalise the fail-scope input: trim, lowercase, empty means any. Prints any or main; exits 2 on anything else.
# usage: scope.sh [value]
set -euo pipefail
v="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
case "${v:-any}" in
  any | main) echo "${v:-any}" ;;
  *)
    echo "fail-scope must be any or main (got ${1})" >&2
    exit 2
    ;;
esac
