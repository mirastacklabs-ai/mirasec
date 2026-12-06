//go:build benchmark

package benchmark

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestBenchmark scores the scans written by scripts/benchmark.sh.
// Input: $MIRASEC_BENCH_OUT/<name>.{cbom.json,exit,secs}; optional $MIRASEC_BENCH_REPO.
func TestBenchmark(t *testing.T) {
	out := os.Getenv("MIRASEC_BENCH_OUT")
	if out == "" {
		t.Skip("MIRASEC_BENCH_OUT not set")
	}
	gtDir := os.Getenv("MIRASEC_BENCH_GT")
	if gtDir == "" {
		gtDir = "../../testdata/benchmark"
	}
	files, err := filepath.Glob(filepath.Join(gtDir, "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	only := os.Getenv("MIRASEC_BENCH_REPO")
	var results []Result
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".yaml")
		if only != "" && only != name {
			continue
		}
		gt, err := Load(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		findings, cov, err := LoadFindingsRoot(filepath.Join(out, name+".cbom.json"), "/work/"+name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		exit := readInt(t, filepath.Join(out, name+".exit"))
		secs := readInt(t, filepath.Join(out, name+".secs"))
		opts := []Option{WithCoverage(cov)}
		if gt.Baseline != "" {
			b, err := LoadBaseline(filepath.Join(filepath.Dir(f), gt.Baseline))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			opts = append(opts, WithBaseline(b))
		}
		results = append(results, Score(gt, findings, exit, secs, opts...))
	}
	if len(results) == 0 {
		t.Fatal("no ground-truth file scored")
	}
	t.Log("\n" + Table(results))
	if err := os.WriteFile(filepath.Join(out, "report.md"), []byte(Markdown(results)), 0o644); err != nil { //nolint:gosec // report artifact
		t.Error(err)
	}
	if b, err := json.MarshalIndent(results, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(out, "report.json"), b, 0o644) //nolint:gosec // report artifact
	}
	for _, r := range results {
		for _, g := range r.Gates() {
			if !g.Pass {
				t.Errorf("%s: gate %s FAIL: %s", r.Name, g.Name, g.Detail)
			}
		}
	}
}

func readInt(t *testing.T, p string) int {
	t.Helper()
	b, err := os.ReadFile(p) //nolint:gosec // test input
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return n
}
