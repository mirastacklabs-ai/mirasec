package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/fixturemarks"
)

// The SARIF of the JVM fixture has one result per marked site, each with its
// own file and line, and the scan exits 1 (vulnerable findings).
func TestCLI_ScanSource_SarifEverySite(t *testing.T) {
	t.Chdir("../..")
	const root = "testdata/fixtures/jvmcrypto"
	marks, err := fixturemarks.Load(root)
	if err != nil || len(marks) == 0 {
		t.Fatalf("markers: %d, %v", len(marks), err)
	}
	var want []string
	for _, m := range fixturemarks.Vulnerable(marks) {
		want = append(want, fmt.Sprintf("%s/%s:%d %s", root, m.Path, m.Line, strings.ReplaceAll(strings.ToLower(m.Name), ".", "-")))
	}
	code, out, errs := runArgs("scan", "source", root, "--format", "sarif", "--data-dir", t.TempDir())
	if code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errs)
	}
	validateSARIF(t, out)
	var log struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					P struct {
						A struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						R struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil || len(log.Runs) == 0 {
		t.Fatalf("bad sarif: %v", err)
	}
	var got []string
	for _, r := range log.Runs[0].Results {
		p := r.Locations[0].P
		// the rule id ends in the algorithm: mirasec/public-key-shor/<algorithm>
		got = append(got, fmt.Sprintf("%s:%d %s", p.A.URI, p.R.StartLine, r.RuleID[strings.LastIndex(r.RuleID, "/")+1:]))
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("SARIF sites (file:line algorithm) differ.\n got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
