package scanner

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestManagerDetect(t *testing.T) {
	tmp := t.TempDir()
	goMod := "module github.com/example/project\n"
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	py := "[project]\nname = \"py-example\"\n"
	if err := os.WriteFile(filepath.Join(tmp, "pyproject.toml"), []byte(py), 0o644); err != nil {
		t.Fatalf("write pyproject: %v", err)
	}
	mgr := NewManager(NewGoDetector(), NewPythonDetector())
	comps, err := mgr.Detect(context.Background(), tmp)
	if err != nil {
		t.Fatalf("Detect returned error: %v", err)
	}
	if len(comps) != 2 {
		t.Fatalf("expected 2 components, got %d", len(comps))
	}
	seen := make(map[string]struct{})
	for _, comp := range comps {
		seen[comp.Language] = struct{}{}
	}
	if _, ok := seen["go"]; !ok {
		t.Fatalf("go component missing: %+v", comps)
	}
	if _, ok := seen["python"]; !ok {
		t.Fatalf("python component missing: %+v", comps)
	}
}
