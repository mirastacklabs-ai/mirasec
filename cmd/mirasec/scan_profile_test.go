package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/profile"
)

const cryptoapp = "../../testdata/fixtures/cryptoapp"

func TestCLI_Profile_EO14412ShowsDeadlines(t *testing.T) {
	code, out, errs := runArgs("scan", "source", cryptoapp, "--profile", "us-eo14412", "--data-dir", t.TempDir())
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	if !strings.Contains(errs, "Applies to US federal HVAs and high impact systems (excl. NSS).") {
		t.Errorf("scope caveat missing:\n%s", errs)
	}
	if !strings.Contains(errs, "deadline: 2030-12-31 (Executive Order 14412)") {
		t.Errorf("deadline missing:\n%s", errs)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout must stay a pure CBOM: %v", err)
	}
}

func TestCLI_Profile_NoFlagUnchanged(t *testing.T) {
	_, _, errs := runArgs("scan", "source", cryptoapp, "--data-dir", t.TempDir())
	if strings.Contains(errs, "deadline") || strings.Contains(errs, "profile") {
		t.Fatalf("no --profile must not mention deadlines:\n%s", errs)
	}
}

func TestCLI_Profile_InvalidExit2(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "source", cryptoapp, "--profile", "bogus", "--data-dir", t.TempDir()},
		{"scan", "endpoint", "127.0.0.1:1", "--profile", "cnsa2", "--data-dir", t.TempDir()},
	} {
		code, out, errs := runArgs(args...)
		if code != 2 || out != "" {
			t.Fatalf("%v: code=%d out=%q", args, code, out)
		}
		for _, id := range profile.IDs() {
			if !strings.Contains(errs, id) {
				t.Errorf("stderr lacks valid id %s: %s", id, errs)
			}
		}
	}
}

func TestCLI_Profile_SARIFProperties(t *testing.T) {
	code, out, errs := runArgs("scan", "source", cryptoapp, "--format", "sarif", "--profile", "uk-ncsc", "--data-dir", t.TempDir())
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	validateSARIF(t, out)
	var log struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
			Results    []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatal(err)
	}
	if rp := log.Runs[0].Properties; rp["profile"] != "uk-ncsc" || !strings.Contains(rp["profileScope"].(string), "UK NCSC guidance") {
		t.Fatalf("run properties = %v", rp)
	}
	for _, r := range log.Runs[0].Results {
		p := r.Properties
		if !strings.Contains(p["deadlineScope"].(string), "not law") || p["deadlineSource"] != "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines" {
			t.Fatalf("scope/source = %v", p)
		}
		if p["profile"] != "uk-ncsc" || p["deadline"] != "2035" || p["deadlineInstrument"] != "UK NCSC PQC migration timelines" {
			t.Fatalf("properties = %v", p)
		}
	}
}

func TestWriteSummary_ProfileLines(t *testing.T) {
	p, _ := profile.Get("nist-ir8547")
	var sb strings.Builder
	writeSummaryProfile(&sb, &app.ScanSummary{Status: "COMPLETED", Vulnerable: 2, Top: []app.FindingRef{
		{Priority: "P0", Asset: "RSA", Location: "a.go:1", Reason: "public_key_shor"},
		{Priority: "P2", Asset: "AES-128", Location: "b.go:1", Reason: "symmetric_margin"},
	}}, &p)
	s := sb.String()
	for _, want := range []string{
		"Deprecate/disallow within NIST standards and guidelines.",
		"deadline: after 2035 (disallowed; deprecated after 2030) (NIST IR 8547)",
		"no deadline in nist-ir8547",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}
