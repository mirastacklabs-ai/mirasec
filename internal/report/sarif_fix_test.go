package report

import (
	"encoding/json"
	"strings"
	"testing"
)

type parsed struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Version string `json:"version"`
				Rules   []struct {
					ID      string         `json:"id"`
					HelpURI string         `json:"helpUri"`
					Props   map[string]any `json:"properties"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID  string            `json:"ruleId"`
			Fingerp map[string]string `json:"partialFingerprints"`
			Locs    []struct {
				P struct {
					A struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

func parse(t *testing.T, fs []Finding, ver string) parsed {
	t.Helper()
	doc, err := SARIF(fs, ver)
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	var p parsed
	if err := json.Unmarshal(doc, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func fp(t *testing.T, f Finding) string {
	t.Helper()
	return parse(t, []Finding{f}, "1").Runs[0].Results[0].Fingerp[fingerprintKey]
}

func TestFingerprintIgnoresLineButTracksSnippet(t *testing.T) {
	f := Finding{Asset: "RSA", Reason: "public_key_shor", Priority: "P0", File: "a.go", Line: 10, Snippet: "rsa.GenerateKey(r, 2048)"}
	base := fp(t, f)
	moved := f
	moved.Line, moved.EndLine = 25, 25
	if fp(t, moved) != base {
		t.Error("inserting lines above must keep the fingerprint")
	}
	ws := f
	ws.Snippet = "  rsa.GenerateKey(r,\t2048)  "
	if fp(t, ws) != base {
		t.Error("whitespace-only snippet changes must keep the fingerprint")
	}
	changed := f
	changed.Snippet = "rsa.GenerateKey(r, 4096)"
	if fp(t, changed) == base {
		t.Error("changed snippet must change the fingerprint")
	}
	other := f
	other.File = "b.go"
	if fp(t, other) == base {
		t.Error("different file must change the fingerprint")
	}
}

func TestFingerprintOccurrenceCounter(t *testing.T) {
	f := Finding{Asset: "RSA", Reason: "r", Priority: "P0", File: "a.go", Line: 1, Snippet: "x"}
	g := f
	g.Line = 9
	r := parse(t, []Finding{f, g}, "1").Runs[0].Results
	if r[0].Fingerp[fingerprintKey] == r[1].Fingerp[fingerprintKey] {
		t.Fatal("same triple at two lines needs distinct fingerprints")
	}
	// Order-independent of line numbers: shifting both keeps both.
	f.Line, g.Line = 100, 200
	r2 := parse(t, []Finding{f, g}, "1").Runs[0].Results
	if r[0].Fingerp[fingerprintKey] != r2[0].Fingerp[fingerprintKey] || r[1].Fingerp[fingerprintKey] != r2[1].Fingerp[fingerprintKey] {
		t.Fatal("fingerprints must not depend on line numbers")
	}
}

func TestRuleIDTruncationKeepsDistinctRules(t *testing.T) {
	long := strings.Repeat("abcdefghij_", 10)
	a := Finding{Asset: "RSA", Reason: long + "one", Priority: "P1", File: "a.go", Line: 1}
	b := Finding{Asset: "RSA", Reason: long + "two", Priority: "P1", File: "a.go", Line: 2}
	p := parse(t, []Finding{a, b}, "1")
	if len(p.Runs[0].Tool.Driver.Rules) != 2 {
		t.Fatalf("truncated reasons must stay distinct rules: %+v", p.Runs[0].Tool.Driver.Rules)
	}
	for _, r := range p.Runs[0].Tool.Driver.Rules {
		if len(r.ID) > 120 {
			t.Errorf("rule id too long: %q", r.ID)
		}
	}
	short := Finding{Asset: "RSA", Reason: "public_key_shor", Priority: "P1", File: "a.go", Line: 1}
	if id := parse(t, []Finding{short}, "1").Runs[0].Tool.Driver.Rules[0].ID; id != "mirasec/public-key-shor/rsa" {
		t.Errorf("short key must stay unhashed: %q", id)
	}
}

func TestRuleSecuritySeverityIsMax(t *testing.T) {
	lo := Finding{Asset: "RSA", Reason: "r", Priority: "P3", File: "a.go", Line: 1}
	hi := Finding{Asset: "RSA", Reason: "r", Priority: "P0", File: "a.go", Line: 2}
	for _, in := range [][]Finding{{lo, hi}, {hi, lo}} {
		p := parse(t, in, "1")
		if got := p.Runs[0].Tool.Driver.Rules[0].Props["security-severity"]; got != "9.5" {
			t.Errorf("security-severity=%v want 9.5 (max), input order %s/%s", got, in[0].Priority, in[1].Priority)
		}
	}
}

func TestArtifactURIColonFirstSegment(t *testing.T) {
	if got := artifactURI("a:b/c.go"); got != "./a:b/c.go" {
		t.Errorf("got %q", got)
	}
	if got := artifactURI("dir/a:b.go"); got != "dir/a:b.go" {
		t.Errorf("colon in later segment is fine: %q", got)
	}
}

func TestVersionDefaultAndHelpURI(t *testing.T) {
	f := Finding{Asset: "RSA", Reason: "r", Priority: "P1", File: "a.go", Line: 1}
	for _, v := range []string{"", "dev"} {
		p := parse(t, []Finding{f}, v)
		if got := p.Runs[0].Tool.Driver.Version; got != "0.0.0-dev" {
			t.Errorf("version %q -> %q", v, got)
		}
	}
	p := parse(t, []Finding{f}, "1.2.3")
	if p.Runs[0].Tool.Driver.Version != "1.2.3" {
		t.Error("real version must pass through")
	}
	if p.Runs[0].Tool.Driver.Rules[0].HelpURI != "https://github.com/mirastacklabs-ai/mirasec" {
		t.Errorf("helpUri: %q", p.Runs[0].Tool.Driver.Rules[0].HelpURI)
	}
}
