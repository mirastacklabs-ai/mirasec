package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad_ScanExcludeLists(t *testing.T) {
	cfg, err := Load(writeCfg(t, "scan:\n  excludeDirs: [gen, \" third_party \"]\n  excludeExts: [.pb.go, TXT]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Scan.ExcludeDirs, ","); got != "gen,third_party" {
		t.Fatalf("dirs = %q", got)
	}
	if got := strings.Join(cfg.Scan.ExcludeExts, ","); got != ".pb.go,.txt" {
		t.Fatalf("exts = %q (want leading dot, lower case)", got)
	}
	if d := Default(); len(d.Scan.ExcludeDirs) != 0 || len(d.Scan.ExcludeExts) != 0 {
		t.Fatal("excludes must be empty by default")
	}
}

func TestLoad_ScanExcludeRejectsPaths(t *testing.T) {
	for _, body := range []string{
		"scan:\n  excludeDirs: [a/b]\n",
		"scan:\n  excludeDirs: ['..']\n",
		"scan:\n  excludeExts: ['.a/b']\n",
	} {
		if _, err := Load(writeCfg(t, body)); err == nil {
			t.Errorf("%q: want an error", body)
		}
	}
}

func TestNormalizeExcludes(t *testing.T) {
	d, e, err := NormalizeExcludes([]string{"gen", "gen", ""}, []string{"md", ".MD", ""})
	if err != nil || strings.Join(d, ",") != "gen" || strings.Join(e, ",") != ".md" {
		t.Fatalf("%v %v %v", d, e, err)
	}
}

func TestNormalizeExcludes_RejectsGlobCharsInDirs(t *testing.T) {
	for _, d := range []string{"gen*", "a?", "[ab]"} {
		if _, _, err := NormalizeExcludes([]string{d}, nil); err == nil || !strings.Contains(err.Error(), "exact") {
			t.Errorf("%q: err = %v", d, err)
		}
	}
}
