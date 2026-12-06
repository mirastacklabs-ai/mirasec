#!/bin/sh
# Benchmark gate: clone pinned corpus repos, scan with the built binary, score against
# ground truth (testdata/benchmark/*.yaml). Runs inside golang:1.26.11 (see `make benchmark`).
# Env: REPO=<name> (one repo), GT_DIR (default /src/testdata/benchmark), OUT (default /out),
#      SCAN_TIMEOUT (default 20m). A repo may be pre-cloned: /work/<name> is reused when its
#      HEAD already equals the pinned commit (the Makefile mounts volume mirasec-bench-<REPO> there).
# The last line is exactly BENCHMARK OK or BENCHMARK FAIL.
GT_DIR=${GT_DIR:-/src/testdata/benchmark}
OUT=${OUT:-/out}
SCAN_TIMEOUT=${SCAN_TIMEOUT:-20m}
export GOFLAGS=-buildvcs=false

fail() { echo "ERROR: $*"; echo "BENCHMARK FAIL"; exit 1; }

if [ -n "$REPO" ]; then
  case "$REPO" in
    [a-z0-9]*) ;;
    *) fail "REPO must match ^[a-z0-9][a-z0-9._-]*\$" ;;
  esac
  case "$REPO" in
    *[!a-z0-9._-]*) fail "REPO must match ^[a-z0-9][a-z0-9._-]*\$" ;;
  esac
fi

mkdir -p "$OUT" /work || fail "cannot create $OUT or /work"
rm -f "$OUT"/report.md "$OUT"/report.json

names=""
if [ -n "$REPO" ]; then
  [ -f "$GT_DIR/$REPO.yaml" ] || fail "no ground truth $GT_DIR/$REPO.yaml"
  names=$REPO
else
  for f in "$GT_DIR"/*.yaml; do
    [ -f "$f" ] || continue
    names="$names $(basename "$f" .yaml)"
  done
fi
[ -n "$names" ] || fail "no ground-truth files in $GT_DIR"

echo "building mirasec"
(cd /src && go build -trimpath -o /work/mirasec ./cmd/mirasec) || fail "go build failed"

for name in $names; do
  f="$GT_DIR/$name.yaml"
  repo=$(awk '/^repo:/{print $2; exit}' "$f")
  commit=$(awk '/^commit:/{print $2; exit}' "$f")
  [ -n "$repo" ] && [ -n "$commit" ] || fail "$name: repo or commit missing in $f"
  d=/work/$name
  mkdir -p "$d"
  head=$(git -C "$d" rev-parse HEAD 2>/dev/null)
  if [ "$head" != "$commit" ]; then
    echo "cloning $repo@$commit"
    if [ ! -d "$d/.git" ]; then git -C "$d" init -q || fail "$name: git init"; fi
    git -C "$d" remote get-url origin >/dev/null 2>&1 || git -C "$d" remote add origin "https://github.com/$repo.git"
    git -C "$d" fetch -q --depth 1 origin "$commit" || fail "$name: fetch $commit failed"
    git -C "$d" checkout -q --force FETCH_HEAD || fail "$name: checkout failed"
    [ "$(git -C "$d" rev-parse HEAD)" = "$commit" ] || fail "$name: HEAD does not match pinned commit"
  else
    echo "reusing $d at $commit"
  fi
  # the scored tree must be exactly the pinned commit: drop edits and untracked files, then verify
  # shellcheck disable=SC2015
  git -C "$d" reset -q --hard && git -C "$d" clean -ffdxq || fail "$name: cannot clean the clone"
  [ -z "$(git -C "$d" status --porcelain)" ] || fail "$name: clone is dirty"
  echo "scanning $name"
  start=$(date +%s)
  rm -rf "/work/$name.data" "$OUT/$name.cbom.json"
  /work/mirasec scan source "$d" --data-dir "/work/$name.data" --out "$OUT/$name.cbom.json" --force --timeout "$SCAN_TIMEOUT" 2>"$OUT/$name.scan.log"
  code=$?
  echo "$code" >"$OUT/$name.exit"
  echo $(($(date +%s) - start)) >"$OUT/$name.secs"
  echo "  $name: exit $code in $(cat "$OUT/$name.secs")s"
  rm -rf "/work/$name.data"
  case $code in 0|1|3) ;; *) fail "$name: scan exited $code (crash or timeout); see $name.scan.log" ;; esac
  [ -s "$OUT/$name.cbom.json" ] || fail "$name: no CBOM written (exit $code); see $name.scan.log"
done

echo "scoring"
cd /src || fail "cd /src"
MIRASEC_BENCH_OUT=$OUT MIRASEC_BENCH_GT=$GT_DIR MIRASEC_BENCH_REPO=$REPO \
  go test -tags benchmark -count=1 -v -run TestBenchmark ./internal/benchmark
rc=$?
# shellcheck disable=SC2016
[ -f "$OUT/report.md" ] && sed -n '/^```$/,/^```$/p' "$OUT/report.md"
if [ $rc -eq 0 ]; then echo "BENCHMARK OK"; exit 0; fi
echo "BENCHMARK FAIL"
exit 1
