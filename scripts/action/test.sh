#!/usr/bin/env bash
# Offline tests for install.sh and gate.sh (a fake release served over file://).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# --- fake release for linux/amd64 and darwin/arm64
rel="$tmp/rel"; mkdir -p "$rel" "$tmp/stage"
printf '#!/bin/sh\necho fake-mirasec\n' > "$tmp/stage/mirasec"; chmod +x "$tmp/stage/mirasec"
for t in linux_amd64 darwin_arm64; do
  tar -czf "$rel/mirasec_0.1.0_${t}.tar.gz" -C "$tmp/stage" mirasec
done
(cd "$rel" && sha256sum ./*.tar.gz | sed 's# \./# #' > checksums.txt)
run_install() { # os arch version
  RUNNER_OS="$1" RUNNER_ARCH="$2" MIRASEC_VERSION="$3" MIRASEC_BASE_URL="file://$rel" DEST="$tmp/d$RANDOM" "$here/install.sh" 2>"$tmp/err"
}

bin="$(run_install Linux X64 v0.1.0)" || fail "linux x64 install: $(cat "$tmp/err")"
[[ "$("$bin")" == fake-mirasec ]] || fail "binary not runnable"
run_install macOS ARM64 0.1.0 >/dev/null || fail "macos arm64 install: $(cat "$tmp/err")"
run_install Linux ARM64 v0.1.0 >/dev/null 2>&1 && fail "missing archive must fail"
run_install FreeBSD X64 v0.1.0 >/dev/null 2>&1 && fail "unsupported OS must fail"
run_install Linux X86 v0.1.0 >/dev/null 2>&1 && fail "unsupported arch must fail"

# tampered archive -> checksum mismatch
echo tamper >> "$rel/mirasec_0.1.0_linux_amd64.tar.gz"
run_install Linux X64 v0.1.0 >/dev/null 2>&1 && fail "tampered archive must fail"
grep -q "checksum mismatch" "$tmp/err" || fail "no mismatch message: $(cat "$tmp/err")"
# archive absent from checksums.txt
grep -v linux_amd64 "$rel/checksums.txt" > "$tmp/c" && mv "$tmp/c" "$rel/checksums.txt"
run_install Linux X64 v0.1.0 >/dev/null 2>&1 && fail "unlisted archive must fail"

# duplicate checksum lines for one archive (head -n1): still installs
rel2="$tmp/rel2"; mkdir -p "$rel2"; cp "$rel/mirasec_0.1.0_darwin_arm64.tar.gz" "$rel2/"
(cd "$rel2" && h="$(sha256sum mirasec_0.1.0_darwin_arm64.tar.gz | cut -d' ' -f1)" && printf '%s  mirasec_0.1.0_darwin_arm64.tar.gz\n%s  mirasec_0.1.0_darwin_arm64.tar.gz\n' "$h" "$h" > checksums.txt)
RUNNER_OS=macOS RUNNER_ARCH=ARM64 MIRASEC_VERSION=v0.1.0 MIRASEC_BASE_URL="file://$rel2" DEST="$tmp/dup" "$here/install.sh" >/dev/null 2>"$tmp/err" || fail "duplicate checksum lines: $(cat "$tmp/err")"

# fallback to latest emits a notice; a pinned version does not
RUNNER_OS=macOS RUNNER_ARCH=ARM64 MIRASEC_VERSION=abc1234 MIRASEC_LATEST_TAG=v0.1.0 MIRASEC_BASE_URL="file://$rel2" DEST="$tmp/lat" "$here/install.sh" >/dev/null 2>"$tmp/err" || fail "latest fallback: $(cat "$tmp/err")"
grep -q '^::notice::' "$tmp/err" || fail "no ::notice:: on fallback to latest: $(cat "$tmp/err")"
RUNNER_OS=macOS RUNNER_ARCH=ARM64 MIRASEC_VERSION=v0.1.0 MIRASEC_BASE_URL="file://$rel2" DEST="$tmp/pin" "$here/install.sh" >/dev/null 2>"$tmp/err" || fail "pinned: $(cat "$tmp/err")"
grep -q '^::notice::' "$tmp/err" && fail "pinned version must not emit a notice"

# --- gate (reads result.properties.priority with jq, case-insensitive)
mk() { # priority... -> sarif file
  local f="$tmp/g$RANDOM.sarif" r="" p
  for p in "$@"; do r="${r:+$r,}{\"ruleId\":\"x\",\"properties\":{\"priority\":\"$p\"}}"; done
  printf '{"version":"2.1.0","runs":[{"results":[%s]}]}' "$r" > "$f"; echo "$f"
}
gate() { "$here/gate.sh" "$@" 2>/dev/null; }
s13="$(mk P1 P3)"; s3="$(mk P3)"; slow="$(mk p1)"
gate 0 P0 "$s13" || fail "exit 0 must pass"
gate 3 P0 "$s13" || fail "exit 3 must pass (treated like 0)"
gate 3 P0 "$tmp/none.sarif" || fail "exit 3 must not read the SARIF"
"$here/gate.sh" 3 P1 "$s13" 2>&1 >/dev/null | grep -q "^::warning::coverage incomplete" || fail "exit 3 must print ::warning::coverage incomplete"
gate 2 none "$s13" && fail "exit 2 must fail even with none"
gate 1 none "$s13" || fail "none must pass on exit 1"
gate 1 P0 "$s13" || fail "P1 finding must not trip P0"
gate 1 P1 "$s13" && fail "P1 finding must trip P1"
gate 1 p2 "$s13" && fail "P1 finding must trip P2 (case-insensitive fail-on)"
gate 1 P1 "$slow" && fail "lower-case priority in SARIF must count"
gate 1 P2 "$s3" || fail "P3 only must not trip P2"
gate 1 bogus "$s13" && fail "bad fail-on must fail"
printf '{ "note": "priority": "P0" }' > "$tmp/odd.sarif"
gate 1 P0 "$tmp/odd.sarif" && fail "unparseable SARIF with exit 1 must fail closed"

# --- fail-scope (4th argument): main counts only results whose properties.scope is main
mks() { # priority:scope... -> sarif file
  local f="$tmp/s$RANDOM.sarif" r="" e p sc
  for e in "$@"; do p="${e%%:*}"; sc="${e#*:}"; r="${r:+$r,}{\"ruleId\":\"x\",\"properties\":{\"priority\":\"$p\",\"scope\":\"$sc\"}}"; done
  printf '{"version":"2.1.0","runs":[{"results":[%s]}]}' "$r" > "$f"; echo "$f"
}
sm="$(mks P0:main P0:test)"; st="$(mks P0:test P0:vendored)"; sl="$(mks P3:main P0:test)"
gate 1 P1 "$sm" any && fail "any: main finding must trip"
gate 1 P1 "$st" any && fail "any: test finding must trip"
gate 1 P1 "$sm" main && fail "main: main finding must trip"
gate 1 P1 "$st" main || fail "main: test/vendored only must pass"
gate 1 P1 "$sl" main || fail "main: P0 in test must not trip, P3 in main is below P1"
gate 1 P1 "$sm" && fail "default scope is any: finding must trip"
gate 1 P1 "$s13" main || fail "main: results without scope must not count"
gate 1 P1 "$sm" bogus && fail "bad fail-scope must fail"
gate 0 P1 "$sm" main || fail "exit 0 must pass under main"
# whitespace and case in fail-scope; empty means any; the exit-0 note counts non-main results
gate 1 P1 "$st" " MAIN " || fail "fail-scope ' MAIN ' must act as main"
gate 1 P1 "$sm" "" && fail "empty fail-scope must act as any (main finding trips)"
gate 1 P1 "$st" "" && fail "empty fail-scope must act as any (test finding trips)"
"$here/gate.sh" 0 P1 "$st" main 2>&1 >/dev/null | grep -q "^--fail-on main: 2 vulnerable finding(s) in test/vendored scope did not fail the gate" || fail "exit 0 under main must say how many non-main findings did not fail the gate"
"$here/gate.sh" 0 P1 "$st" any 2>&1 | grep -q "did not fail the gate" && fail "no note under any"
"$here/gate.sh" 0 P1 "$tmp/none.sarif" main >/dev/null 2>&1 || fail "exit 0 must pass even when the SARIF is unreadable"
[[ "$("$here/scope.sh")" == any ]] || fail "scope.sh: no argument must print any"
[[ "$("$here/scope.sh" "")" == any ]] || fail "scope.sh: empty must print any"
[[ "$("$here/scope.sh" "  Main
")" == main ]] || fail "scope.sh: must trim and lowercase"
[[ "$("$here/scope.sh" ANY)" == any ]] || fail "scope.sh: ANY"
"$here/scope.sh" bogus >/dev/null 2>&1 && fail "scope.sh: bogus must fail"
echo "OK: action scripts"
