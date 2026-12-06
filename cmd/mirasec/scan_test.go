package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_ScanSource_Exit1AndCBOMOnStdout(t *testing.T) {
	code, out, errs := runArgs("scan", "source", "../../testdata/fixtures/cryptoapp", "--data-dir", t.TempDir())
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout is not one JSON document: %v\n%.300s", err, out)
	}
	if doc["specVersion"] != "1.6" {
		t.Fatalf("specVersion=%v", doc["specVersion"])
	}
	if !strings.Contains(errs, "vulnerable") {
		t.Fatalf("stderr lacks summary: %s", errs)
	}
}

func TestCLI_ScanSource_Exit0WhenClean(t *testing.T) {
	code, _, errs := runArgs("scan", "source", "../../testdata/fixtures/clean", "--data-dir", t.TempDir())
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
}

func TestCLI_ScanSource_OutFile(t *testing.T) {
	tmp := t.TempDir()
	outFile := filepath.Join(tmp, "c.json")
	code, out, errs := runArgs("scan", "source", "../../testdata/fixtures/clean", "--data-dir", tmp, "--out", outFile)
	if code != 0 || out != "" {
		t.Fatalf("code=%d out=%q err=%s", code, out, errs)
	}
	b, err := os.ReadFile(outFile)
	if err != nil || !json.Valid(b) {
		t.Fatalf("out file invalid: %v", err)
	}
}

func TestCLI_UsageErrorsExit2(t *testing.T) {
	for _, args := range [][]string{{}, {"scan"}, {"scan", "source"}, {"scan", "endpoint"}, {"scan", "network", "10.0.0.0/24"}, {"bogus"}} {
		code, _, errs := runArgs(args...)
		if code != 2 || errs == "" {
			t.Errorf("%v: code=%d stderr=%q", args, code, errs)
		}
	}
}

func TestCLI_ScanSource_BadPathExit2(t *testing.T) {
	code, _, _ := runArgs("scan", "source", "/nonexistent/zzz", "--data-dir", t.TempDir())
	if code != 2 {
		t.Fatalf("code=%d", code)
	}
}
