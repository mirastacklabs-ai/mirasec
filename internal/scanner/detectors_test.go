package scanner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParseGoModuleName(t *testing.T) {
	content := "module github.com/example/project"
	if name := parseGoModuleName(content); name != "github.com/example/project" {
		t.Fatalf("unexpected module name: %s", name)
	}
}

func TestParsePythonProjectName(t *testing.T) {
	content := `[tool.poetry]
name = "my-py-lib"
version = "1.0"
`
	if name := parsePythonProjectName([]byte(content)); name != "my-py-lib" {
		t.Fatalf("unexpected python project name: %s", name)
	}
}

func TestDetectors_IgnoreSymlinkedManifest(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("module evil.example/leak\nname = \"leaked-name\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	for _, n := range []string{"go.mod", "requirements.txt"} {
		if err := os.Symlink(outside, filepath.Join(ws, n)); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	if c, err := NewGoDetector().Detect(context.Background(), ws); err != nil || len(c) != 0 {
		t.Fatalf("go: symlinked go.mod must be ignored, got %v %v", c, err)
	}
	if c, err := NewPythonDetector().Detect(context.Background(), ws); err != nil || len(c) != 0 {
		t.Fatalf("python: symlinked requirements.txt must be ignored, got %v %v", c, err)
	}
}

func TestDetectors_IgnoreSpecialFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/zero on windows")
	}
	ws := t.TempDir()
	if err := os.Symlink("/dev/zero", filepath.Join(ws, "go.mod")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if c, err := NewGoDetector().Detect(context.Background(), ws); err != nil || len(c) != 0 {
		t.Fatalf("go.mod -> /dev/zero must be ignored, got %v %v", c, err)
	}
}

func TestReadManifest_TruncatesOversized(t *testing.T) {
	p := filepath.Join(t.TempDir(), "go.mod")
	if err := os.WriteFile(p, make([]byte, maxWalkFileSize+4096), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := readManifest(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != maxWalkFileSize {
		t.Fatalf("read %d bytes, want cap %d", len(b), maxWalkFileSize)
	}
}
