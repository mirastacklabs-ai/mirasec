#!/usr/bin/env bash
# Decide the action's exit status from mirasec's exit code and the SARIF file.
# usage: gate.sh <scan-exit-code> <fail-on: P0|P1|P2|none> <sarif-file>
# mirasec exits 0 clean, 1 vulnerable findings (any priority), 2 usage/failure.
set -euo pipefail
code="${1:?scan exit code}"
fail_on="$(echo "${2:?fail-on}" | tr '[:lower:]' '[:upper:]')"
sarif="${3:?sarif file}"

case "$fail_on" in P0 | P1 | P2 | NONE) ;; *)
  echo "fail-on must be P0, P1, P2 or none (got ${2})" >&2
  exit 2
  ;; esac

case "$code" in
  0) exit 0 ;;
  1) ;;
  *) echo "mirasec scan failed (exit ${code})" >&2; exit 1 ;;
esac
[[ "$fail_on" == NONE ]] && exit 0

case "$fail_on" in
  P0) re='"priority": "P0"' ;;
  P1) re='"priority": "P[01]"' ;;
  P2) re='"priority": "P[012]"' ;;
esac
n="$(grep -cE "$re" "$sarif" || true)"
if [[ "$n" -gt 0 ]]; then
  echo "mirasec found ${n} finding(s) at ${fail_on} or higher" >&2
  exit 1
fi
echo "no findings at ${fail_on} or higher" >&2
