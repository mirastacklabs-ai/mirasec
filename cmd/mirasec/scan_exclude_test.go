package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/app"
)

// excludeTree holds one vulnerable file under gen/ and nothing else.
func excludeTree(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("../../testdata/fixtures/cryptoapp/Crypto.java")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "gen"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "gen", "Crypto.java"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestCLI_ScanSource_ExcludeFlags(t *testing.T) {
	root := excludeTree(t)
	if code, _, errs := runArgs("scan", "source", root, "--data-dir", t.TempDir()); code != 1 {
		t.Fatalf("baseline code=%d stderr=%s", code, errs)
	}
	for name, args := range map[string][]string{
		"dir":        {"--exclude-dir", "gen"},
		"ext":        {"--exclude-ext", ".java"},
		"ext no dot": {"--exclude-ext", "JAVA"},
		"repeated":   {"--exclude-dir", "nope", "--exclude-dir", "gen"},
	} {
		a := append([]string{"scan", "source", root, "--data-dir", t.TempDir()}, args...)
		if code, _, errs := runArgs(a...); code != 0 {
			t.Errorf("%s: code=%d stderr=%s", name, code, errs)
		}
	}
}

func TestCLI_ScanSource_ExcludeFromConfig(t *testing.T) {
	root := excludeTree(t)
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "config.yaml"), []byte("scan:\n  excludeDirs: [gen]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runArgs("scan", "source", root, "--data-dir", data); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	// a config.yaml inside the scanned tree changes nothing
	if err := os.WriteFile(filepath.Join(root, "config.yaml"), []byte("scan:\n  excludeDirs: [gen]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runArgs("scan", "source", root, "--data-dir", t.TempDir()); code != 1 {
		t.Fatalf("tree config applied: code=%d stderr=%s", code, errs)
	}
}

func TestCLI_ScanSource_ExcludeUsageErrors(t *testing.T) {
	root := excludeTree(t)
	for _, args := range [][]string{
		{"--exclude-dir", "a/b"},
		{"--exclude-dir", ""},
		{"--exclude-ext", ".a/b"},
	} {
		a := append([]string{"scan", "source", root, "--data-dir", t.TempDir()}, args...)
		if code, _, errs := runArgs(a...); code != 2 {
			t.Errorf("%v: code=%d stderr=%s", args, code, errs)
		}
	}
	if code, _, _ := runArgs("scan", "endpoint", "127.0.0.1:1", "--exclude-dir", "x", "--data-dir", t.TempDir()); code != 2 {
		t.Errorf("endpoint scans reject --exclude-dir: code=%d", code)
	}
}

func TestWriteSummary_ReportsExclusions(t *testing.T) {
	var b strings.Builder
	writeSummary(&b, &app.ScanSummary{Status: "completed", ExcludedFiles: 9, ExcludeDirs: []string{"gen"}, ExcludeExts: []string{".pb.go"}, UnmatchedExcludes: []string{"dir ghost"}})
	out := b.String()
	if !strings.Contains(out, "exclusions: 9 files skipped (dirs [gen], exts [.pb.go])") || !strings.Contains(out, "matched nothing: dir ghost") {
		t.Fatalf("summary: %q", out)
	}
	b.Reset()
	writeSummary(&b, &app.ScanSummary{Status: "completed"})
	if strings.Contains(b.String(), "exclusions") {
		t.Fatalf("no exclusions, no line: %q", b.String())
	}
}

func TestCLI_ScanSource_SarifShowsExclusions(t *testing.T) {
	root := excludeTree(t)
	code, out, errs := runArgs("scan", "source", root, "--data-dir", t.TempDir(), "--exclude-dir", "gen", "--format", "sarif")
	if code != 0 || !strings.Contains(out, `"exclusions"`) || !strings.Contains(errs, "exclusions: 1 files skipped") {
		t.Fatalf("code=%d stderr=%s sarif=%.400s", code, errs, out)
	}
}

func TestCLI_ScanSource_WarnsWhenConfigInsideTree(t *testing.T) {
	root := excludeTree(t)
	cfg := filepath.Join(root, "mirasec.yaml")
	if err := os.WriteFile(cfg, []byte("scan:\n  excludeDirs: [nope]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, errs := runArgs("scan", "source", root, "--data-dir", t.TempDir(), "--config", cfg)
	if !strings.Contains(errs, "inside the scanned tree") {
		t.Fatalf("stderr: %s", errs)
	}
	_, _, errs = runArgs("scan", "source", root, "--data-dir", t.TempDir())
	if strings.Contains(errs, "inside the scanned tree") {
		t.Fatalf("false warning: %s", errs)
	}
}
