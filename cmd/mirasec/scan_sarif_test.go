package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func validateSARIF(t *testing.T, doc string) {
	t.Helper()
	p := os.Getenv("MIRASEC_SARIF_SCHEMA") // fetched, not vendored; see `make sarif-schema`
	if p == "" {
		t.Log("MIRASEC_SARIF_SCHEMA not set: skipping schema validation")
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sch, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("sarif.json", sch); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("sarif.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("schema: %v", err)
	}
}

func TestCLI_ScanSource_FormatSARIF(t *testing.T) {
	code, out, errs := runArgs("scan", "source", "../../testdata/fixtures/cryptoapp", "--format", "sarif", "--data-dir", t.TempDir())
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	validateSARIF(t, out)
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				Locations []struct {
					P struct {
						A struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil || log.Version != "2.1.0" {
		t.Fatalf("bad sarif: %v", err)
	}
	if len(log.Runs[0].Results) == 0 {
		t.Fatal("no results for vulnerable fixture")
	}
	for _, r := range log.Runs[0].Results {
		u := r.Locations[0].P.A.URI
		if strings.HasPrefix(u, "/") || strings.Contains(u, "..") || strings.Contains(u, "testdata") {
			t.Errorf("location not relative to the scan root: %q", u)
		}
	}
}

func TestCLI_ScanSource_FormatSARIFCleanExit0(t *testing.T) {
	code, out, errs := runArgs("scan", "source", "../../testdata/fixtures/clean", "--format", "sarif", "--data-dir", t.TempDir())
	if code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	validateSARIF(t, out)
}

func TestCLI_FormatErrors(t *testing.T) {
	code, _, errs := runArgs("scan", "source", "../../testdata/fixtures/clean", "--format", "xml", "--data-dir", t.TempDir())
	if code != 2 || !strings.Contains(errs, "format") {
		t.Fatalf("unknown format: code=%d err=%s", code, errs)
	}
	code, _, errs = runArgs("scan", "endpoint", "127.0.0.1:1", "--format", "sarif", "--data-dir", t.TempDir())
	if code != 2 || !strings.Contains(errs, "sarif") {
		t.Fatalf("endpoint sarif: code=%d err=%s", code, errs)
	}
}

func TestCLI_ScanSource_FormatSARIFOutFile(t *testing.T) {
	tmp := t.TempDir()
	f := tmp + "/r.sarif"
	code, out, errs := runArgs("scan", "source", "../../testdata/fixtures/cryptoapp", "--format", "sarif", "--out", f, "--data-dir", tmp)
	if code != 1 || out != "" {
		t.Fatalf("code=%d out=%q err=%s", code, out, errs)
	}
	b, _ := os.ReadFile(f)
	validateSARIF(t, string(b))
}
