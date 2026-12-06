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

# --- gate
printf '        "priority": "P1"\n        "priority": "P3"\n' > "$tmp/s.sarif"
gate() { "$here/gate.sh" "$@" 2>/dev/null; }
gate 0 P0 "$tmp/s.sarif" || fail "exit 0 must pass"
gate 2 none "$tmp/s.sarif" && fail "exit 2 must fail even with none"
gate 1 none "$tmp/s.sarif" || fail "none must pass on exit 1"
gate 1 P0 "$tmp/s.sarif" || fail "P1 finding must not trip P0"
gate 1 P1 "$tmp/s.sarif" && fail "P1 finding must trip P1"
gate 1 p2 "$tmp/s.sarif" && fail "P1 finding must trip P2 (case-insensitive)"
printf '        "priority": "P3"\n' > "$tmp/s3.sarif"
gate 1 P2 "$tmp/s3.sarif" || fail "P3 only must not trip P2"
gate 1 bogus "$tmp/s.sarif" && fail "bad fail-on must fail"
echo "OK: action scripts"
