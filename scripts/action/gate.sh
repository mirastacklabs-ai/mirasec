#!/usr/bin/env bash
# Decide the action's exit status from mirasec's exit code and the SARIF file.
# usage: gate.sh <scan-exit-code> <fail-on: P0|P1|P2|none> <sarif-file> [fail-scope: any|main]
# fail-scope main counts only results whose properties.scope is main (default any: every scope).
# mirasec exits 0 (no vulnerable findings, coverage complete), 1 (vulnerable findings, any priority),
# 2 (usage/failure), 3 (no vulnerable findings but coverage incomplete: warns, never fails).
# Needs jq (preinstalled on GitHub-hosted runners).
set -euo pipefail
code="${1:?scan exit code}"
fail_on="$(echo "${2:?fail-on}" | tr '[:lower:]' '[:upper:]')"
sarif="${3:?sarif file}"
scope="$(printf '%s' "${4:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
scope="${scope:-any}"

case "$fail_on" in P0 | P1 | P2 | NONE) ;; *)
  echo "fail-on must be P0, P1, P2 or none (got ${2})" >&2
  exit 2
  ;; esac

case "$scope" in any | main) ;; *)
  echo "fail-scope must be any or main (got ${4})" >&2
  exit 2
  ;; esac

case "$code" in
  0)
    if [[ "$scope" == main ]]; then
      # best effort: say how many findings in other scopes did not fail the gate (never fails)
      n="$(jq '[.runs[]?.results[]? | select((.properties.scope // "") != "" and .properties.scope != "main")] | length' "$sarif" 2>/dev/null || echo 0)"
      if [[ "${n:-0}" -gt 0 ]]; then
        echo "--fail-on main: ${n} vulnerable finding(s) in test/vendored scope did not fail the gate" >&2
      fi
    fi
    exit 0
    ;;
  3)
    echo "::warning::coverage incomplete: mirasec found no vulnerable findings, but some languages in this repository have no public-key rules (or matches were dropped). This is not a clean result; see the scan summary." >&2
    exit 0
    ;;
  1) ;;
  *) echo "mirasec scan failed (exit ${code})" >&2; exit 1 ;;
esac
[[ "$fail_on" == NONE ]] && exit 0

case "$fail_on" in
  P0) re='^p0$' ;;
  P1) re='^p[01]$' ;;
  P2) re='^p[012]$' ;;
esac
if ! n="$(jq --arg re "$re" --arg scope "$scope" '[.runs[]?.results[]? | select(($scope == "any" or (.properties.scope // "") == $scope) and ((.properties.priority // "" | ascii_downcase) | test($re)))] | length' "$sarif")"; then
  echo "cannot read ${sarif}; failing closed" >&2
  exit 1
fi
if [[ "$n" -gt 0 ]]; then
  echo "mirasec found ${n} finding(s) at ${fail_on} or higher (scope: ${scope})" >&2
  exit 1
fi
echo "no findings at ${fail_on} or higher (scope: ${scope})" >&2
