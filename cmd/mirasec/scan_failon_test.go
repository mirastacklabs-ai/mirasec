package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
}

func TestCLI_FailOn_MainFailsOnMain(t *testing.T) {
	root := failOnTree(t, "tests/x.go", "src/y.go")
	for _, v := range []string{"main", "any"} {
		if code, _, errs := runArgs("scan", "source", root, "--fail-on", v, "--data-dir", t.TempDir()); code != 1 {
			t.Fatalf("--fail-on %s: code=%d stderr=%s", v, code, errs)
		}
	}
}

func TestCLI_FailOn_MainKeepsIncompleteExit3(t *testing.T) {
	root := failOnTree(t, "tests/x.go")
	if err := os.WriteFile(filepath.Join(root, "signer.rb"), []byte("require 'openssl'\nOpenSSL::PKey::RSA.new(2048)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Ruby has no public-key rules in this build (the Ruby lane may change that): skip when it does.
	if code, _, _ := runArgs("scan", "source", "../../testdata/fixtures/uncovered", "--data-dir", t.TempDir()); code != 3 {
		t.Skip("fixture no longer incomplete")
	}
	code, _, errs := runArgs("scan", "source", root, "--fail-on", "main", "--data-dir", t.TempDir())
	if code != 3 {
		t.Fatalf("code=%d stderr=%s", code, errs)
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
