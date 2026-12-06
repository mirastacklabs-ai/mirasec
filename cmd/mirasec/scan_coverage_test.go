package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
)

func TestCLI_ScanSource_UncoveredExit3(t *testing.T) {
	code, out, errs := runArgs("scan", "source", "../../testdata/fixtures/uncovered", "--data-dir", t.TempDir())
	if code != 3 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	if !strings.Contains(errs, "result: incomplete") {
		t.Fatalf("stderr lacks result: %s", errs)
	}
	if !strings.Contains(errs, "ruby: 1 crypto-relevant files, no public-key rules") {
		t.Fatalf("stderr lacks the ruby reason: %s", errs)
	}
	if !strings.Contains(errs, "coverage: incomplete") {
		t.Fatalf("stderr lacks coverage line: %s", errs)
	}
	// the CBOM is still written, and carries the coverage property
	var doc struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range doc.Metadata.Properties {
		if p.Name == "mirasec:coverage" {
			var c struct{ Overall string }
			if err := json.Unmarshal([]byte(p.Value), &c); err != nil || c.Overall != "incomplete" {
				t.Fatalf("coverage property = %s (%v)", p.Value, err)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("no mirasec:coverage property in the CBOM")
	}
}

func TestCLI_ScanSource_CleanSaysNoVulnerableFindings(t *testing.T) {
	code, _, errs := runArgs("scan", "source", "../../testdata/fixtures/clean", "--data-dir", t.TempDir())
	if code != 0 || !strings.Contains(errs, "result: no-vulnerable-findings") {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
}

func TestCLI_ScanSource_VulnerableResultAndScopes(t *testing.T) {
	code, _, errs := runArgs("scan", "source", "../../testdata/fixtures/cryptoapp", "--data-dir", t.TempDir())
	if code != 1 {
		t.Fatalf("code=%d", code)
	}
	if !strings.Contains(errs, "result: vulnerable") || !strings.Contains(errs, "by scope: main=") {
		t.Fatalf("stderr: %s", errs)
	}
}

func TestCLI_ScanSource_SarifExit3AndProperties(t *testing.T) {
	code, out, errs := runArgs("scan", "source", "../../testdata/fixtures/uncovered", "--format", "sarif", "--data-dir", t.TempDir())
	if code != 3 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	var doc struct {
		Runs []struct {
			Properties struct {
				Result   string
				Coverage struct{ Overall string }
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Runs[0].Properties.Result != "incomplete" || doc.Runs[0].Properties.Coverage.Overall != "incomplete" {
		t.Fatalf("run properties = %+v", doc.Runs[0].Properties)
	}
}

func TestCLI_UsageMentionsExitCode3(t *testing.T) {
	if !strings.Contains(scanUsage, "3 no vulnerable findings but coverage incomplete") {
		t.Fatalf("usage: %s", scanUsage)
	}
}

func TestWriteSummary_ResultCoverageScopeHeuristic(t *testing.T) {
	var b strings.Builder
	writeSummary(&b, &app.ScanSummary{Status: "completed", Vulnerable: 2, Result: "vulnerable",
		ByScope: map[string]int{"main": 1, "test": 1},
		Coverage: &scanner.Coverage{Overall: "incomplete", Reasons: []string{"ruby: 14 crypto-relevant files, no public-key rules"},
			Languages: []scanner.LanguageCoverage{
				{Language: "c", Files: 2562, PublicKeyRules: true, RulePacks: []string{"a@0.1.2", "b@0.1.2"}, Status: "covered"},
				{Language: "ruby", Files: 20, CryptoRelevantFiles: 14, Status: "not-covered"}}},
		Top: []app.FindingRef{{Priority: "P1", Asset: "RSA", Location: "a.c:1", Reason: "r", Heuristic: true}}})
	s := b.String()
	for _, want := range []string{"result: vulnerable", "by scope: main=1 test=1 vendored=0",
		"  c  2562 files  public-key rules: yes  packs: a@0.1.2,b@0.1.2",
		"  ruby  20 files  public-key rules: no",
		"coverage: incomplete", "- ruby: 14 crypto-relevant files, no public-key rules", "(heuristic)"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if strings.Contains(line, "RSA at a.c:1") && !strings.HasSuffix(line, " (heuristic)") {
			t.Errorf("heuristic Top line must end in (heuristic): %q", line)
		}
	}
}
