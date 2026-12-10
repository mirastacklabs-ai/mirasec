package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
)

const rsaGoSrc = "package x\n\nimport \"crypto/rsa\"\nimport \"crypto/rand\"\n\nfunc f() { _, _ = rsa.GenerateKey(rand.Reader, 2048) }\n"

// failOnTree writes rsa.GenerateKey files at the given repo-relative paths.
func failOnTree(t *testing.T, rels ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, rel := range rels {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(rsaGoSrc), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCLI_FailOn_MainIgnoresTestScope(t *testing.T) {
	root := failOnTree(t, "tests/x.go")
	if code, _, errs := runArgs("scan", "source", root, "--data-dir", t.TempDir()); code != 1 {
		t.Fatalf("default: code=%d stderr=%s", code, errs)
	}
	code, _, errs := runArgs("scan", "source", root, "--fail-on", "main", "--data-dir", t.TempDir())
	if code != 0 {
		t.Fatalf("--fail-on main, test-only: code=%d stderr=%s", code, errs)
	}
	// still reported
	if !strings.Contains(errs, "by scope: main=0 test=1") {
		t.Fatalf("stderr lacks the test-scope count: %s", errs)
	}
	if !strings.Contains(errs, "--fail-on main: 1 vulnerable finding(s) in test/vendored scope did not fail the gate") {
		t.Fatalf("stderr lacks the gate line: %s", errs)
	}
}

func TestCLI_FailOn_MainFailsOnMain(t *testing.T) {
	root := failOnTree(t, "tests/x.go", "src/y.go")
	for _, v := range []string{"main", "any"} {
		if code, _, errs := runArgs("scan", "source", root, "--fail-on", v, "--data-dir", t.TempDir()); code != 1 {
			t.Fatalf("--fail-on %s: code=%d stderr=%s", v, code, errs)
		}
	}
}

// One end-to-end case on a language that has no rule packs (Lua); the
// precedence itself is unit-tested below on synthetic summaries.
func TestCLI_FailOn_MainKeepsIncompleteExit3(t *testing.T) {
	root := failOnTree(t, "tests/x.go")
	if err := os.WriteFile(filepath.Join(root, "sign.lua"), []byte("local rsa = require('openssl').pkey\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runArgs("scan", "source", root, "--fail-on", "main", "--data-dir", t.TempDir())
	if code != 3 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
}

func TestScanExitCode(t *testing.T) {
	incomplete := &scanner.Coverage{Overall: scanner.CoverageIncomplete}
	complete := &scanner.Coverage{Overall: scanner.CoverageComplete}
	sum := func(vuln int, byScope map[string]int, cov *scanner.Coverage) *app.ScanSummary {
		return &app.ScanSummary{Vulnerable: vuln, ByScope: byScope, Coverage: cov, Result: scanner.Result(vuln, cov)}
	}
	for _, tc := range []struct {
		name   string
		s      *app.ScanSummary
		failOn string
		want   int
	}{
		{"any: test finding fails", sum(1, map[string]int{"test": 1}, complete), "any", 1},
		{"main: test finding passes", sum(1, map[string]int{"test": 1}, complete), "main", 0},
		{"main: vendored finding passes", sum(2, map[string]int{"vendored": 2}, complete), "main", 0},
		{"main: main finding fails", sum(2, map[string]int{"main": 1, "test": 1}, complete), "main", 1},
		{"main: test finding, incomplete coverage is 3", sum(1, map[string]int{"test": 1}, incomplete), "main", 3},
		{"main: main finding beats incomplete", sum(1, map[string]int{"main": 1}, incomplete), "main", 1},
		{"any: finding beats incomplete", sum(1, map[string]int{"test": 1}, incomplete), "any", 1},
		{"main: clean", sum(0, nil, complete), "main", 0},
		{"main: clean but incomplete", sum(0, nil, incomplete), "main", 3},
		{"main: nil coverage (endpoint) is complete", sum(1, map[string]int{"test": 1}, nil), "main", 0},
	} {
		if got := scanExitCode(tc.s, tc.failOn); got != tc.want {
			t.Errorf("%s: exit %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestCLI_FailOn_Invalid(t *testing.T) {
	root := failOnTree(t, "src/y.go")
	code, _, errs := runArgs("scan", "source", root, "--fail-on", "p0", "--data-dir", t.TempDir())
	if code != 2 || !strings.Contains(errs, "--fail-on") {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
}

func TestCLI_FailOn_EndpointRejectsMain(t *testing.T) {
	code, _, errs := runArgs("scan", "endpoint", "127.0.0.1:1", "--fail-on", "main", "--data-dir", t.TempDir())
	if code != 2 || !strings.Contains(errs, "--fail-on main only applies to source scans") {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
}

func TestCLI_UsageMentionsFailOn(t *testing.T) {
	if !strings.Contains(scanUsage, "--fail-on") {
		t.Fatal("usage lacks --fail-on")
	}
}
