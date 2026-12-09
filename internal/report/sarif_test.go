package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

const schemaSHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"

// schemaEnv names the env var holding the path of the OASIS SARIF 2.1.0 schema.
// The schema is fetched (see `make sarif-schema` and ci.yml), not vendored.
const schemaEnv = "MIRASEC_SARIF_SCHEMA"

// validate checks doc against the fetched schema; without it, it is a no-op
// (TestSARIFValidatesAgainstSchema reports the skip).
func validate(t *testing.T, doc []byte) {
	t.Helper()
	p := os.Getenv(schemaEnv)
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != schemaSHA256 {
		t.Fatalf("vendored schema checksum changed: %x", sum)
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
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if err := s.Validate(inst); err != nil {
		t.Fatalf("SARIF schema validation failed: %v\n%s", err, doc)
	}
}

func sample() []Finding {
	return []Finding{
		{Asset: "RSA-2048", Usage: "signature", Reason: "RSA is broken by Shor's algorithm", Priority: "P0", RecommendedTarget: "ML-DSA-65", TransitionMode: "hybrid", File: "src/a.go", Line: 12, EndLine: 12, Snippet: "rsa.GenerateKey(rand.Reader, 2048)"},
		{Asset: "RSA-2048", Usage: "signature", Reason: "RSA is broken by Shor's algorithm", Priority: "P0", RecommendedTarget: "ML-DSA-65", File: `src\b.go`, Line: 7},
		{Asset: "SHA-1", Reason: "SHA-1 is weak", Priority: "P2", RecommendedTarget: "SHA-256", File: "./c d.go", Line: 3},
		{Asset: "AES-128", Reason: "Grover halves key strength", Priority: "P3", RecommendedTarget: "AES-256"},
	}
}

func TestSARIFValidatesAgainstSchema(t *testing.T) {
	if os.Getenv(schemaEnv) == "" {
		t.Skipf("%s not set: run `make sarif-schema` and `make test`, or see ci.yml", schemaEnv)
	}
	doc, err := SARIF(sample(), "1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	empty, err := SARIF(nil, "dev")
	if err != nil {
		t.Fatal(err)
	}
	validate(t, empty)
	if !strings.Contains(string(empty), `"results": []`) {
		t.Fatalf("empty run must have results []: %s", empty)
	}
}

func TestSARIFContent(t *testing.T) {
	doc, _ := SARIF(sample(), "1.2.3")
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID   string `json:"id"`
						Help struct {
							Text string `json:"text"`
						} `json:"help"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string            `json:"ruleId"`
				RuleIndex int               `json:"ruleIndex"`
				Level     string            `json:"level"`
				Fingerp   map[string]string `json:"partialFingerprints"`
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(doc, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad envelope: %s", doc)
	}
	d := log.Runs[0].Tool.Driver
	if d.Name != "mirasec" || d.Version != "1.2.3" {
		t.Fatalf("driver: %+v", d)
	}
	if len(d.Rules) != 3 {
		t.Fatalf("want 3 rules (one per reason+asset), got %d", len(d.Rules))
	}
	for _, r := range d.Rules {
		if r.Help.Text == "" || strings.ContainsAny(r.ID, " '") {
			t.Fatalf("bad rule %+v", r)
		}
	}
	res := log.Runs[0].Results
	if len(res) != 4 {
		t.Fatalf("results: %d", len(res))
	}
	wantLevels := []string{"error", "error", "warning", "note"}
	for i, r := range res {
		if r.Level != wantLevels[i] {
			t.Errorf("result %d level %q want %q", i, r.Level, wantLevels[i])
		}
		if d.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("result %d ruleIndex mismatch", i)
		}
		if r.Fingerp["mirasec/v1"] == "" {
			t.Errorf("result %d missing fingerprint", i)
		}
	}
	if res[0].Locations[0].Physical.Artifact.URI != "src/a.go" || res[0].Locations[0].Physical.Region.StartLine != 12 {
		t.Errorf("loc0 %+v", res[0].Locations[0])
	}
	if res[1].Locations[0].Physical.Artifact.URI != "src/b.go" {
		t.Errorf("backslash not normalised: %+v", res[1].Locations[0])
	}
	if res[2].Locations[0].Physical.Artifact.URI != "c%20d.go" {
		t.Errorf("uri not escaped/cleaned: %+v", res[2].Locations[0])
	}
	if res[3].Locations[0].Physical.Artifact.URI != "." || res[3].Locations[0].Physical.Region != nil {
		t.Errorf("no-location finding must use repo root without region: %+v", res[3].Locations[0])
	}
	if res[0].Fingerp["mirasec/v1"] == res[1].Fingerp["mirasec/v1"] {
		t.Error("distinct locations must have distinct fingerprints")
	}
}

func TestSARIFStableAndDeduplicated(t *testing.T) {
	a, _ := SARIF(sample(), "1")
	b, _ := SARIF(sample(), "1")
	if !bytes.Equal(a, b) {
		t.Fatal("output not deterministic")
	}
	// Same rule, file and line twice: fingerprints must still differ.
	dup := []Finding{sample()[0], sample()[0]}
	doc, _ := SARIF(dup, "1")
	var l struct {
		Runs []struct {
			Results []struct {
				F map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	_ = json.Unmarshal(doc, &l)
	if l.Runs[0].Results[0].F["mirasec/v1"] == l.Runs[0].Results[1].F["mirasec/v1"] {
		t.Fatal("duplicate fingerprints")
	}
}

func TestSARIFProfileProperties(t *testing.T) {
	in := []Finding{
		{Asset: "RSA", Reason: "r", Priority: "P0", File: "a.go", Line: 1, Profile: "eu", Deadline: "2030-12-31", DeadlineInstrument: "EU roadmap", DeadlineScope: "scope text", DeadlineSource: "https://example.org/src"},
		{Asset: "AES", Reason: "s", Priority: "P2", File: "b.go", Line: 1, Profile: "eu"},
	}
	doc, err := SARIFWithOptions(in, "t", Options{Profile: "eu", ProfileScope: "scope text"})
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	var log struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
			Results    []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(doc, &log); err != nil {
		t.Fatal(err)
	}
	rp := log.Runs[0].Properties
	if rp["profile"] != "eu" || rp["profileScope"] != "scope text" {
		t.Errorf("run properties = %v", rp)
	}
	r := log.Runs[0].Results
	if r[0].Properties["deadlineScope"] != "scope text" || r[0].Properties["deadlineSource"] != "https://example.org/src" {
		t.Errorf("scope/source missing: %v", r[0].Properties)
	}
	if r[0].Properties["profile"] != "eu" || r[0].Properties["deadline"] != "2030-12-31" || r[0].Properties["deadlineInstrument"] != "EU roadmap" {
		t.Errorf("props0 = %v", r[0].Properties)
	}
	if r[1].Properties["profile"] != "eu" {
		t.Errorf("props1 = %v", r[1].Properties)
	}
	if _, has := r[1].Properties["deadline"]; has {
		t.Errorf("finding without deadline must omit it: %v", r[1].Properties)
	}
}

func TestSARIFNoProfileUnchanged(t *testing.T) {
	doc, _ := SARIF(sample(), "t")
	if strings.Contains(string(doc), "deadline") || strings.Contains(string(doc), `"profile"`) {
		t.Fatal("no profile: output must not mention deadlines")
	}
}

func TestSARIFNoOptionsHasNoRunProperties(t *testing.T) {
	doc, _ := SARIF(sample(), "t")
	if strings.Contains(string(doc), "profileScope") {
		t.Fatal("run properties must be absent without a profile")
	}
}

func TestSARIF_CoverageResultAndScopeProperties(t *testing.T) {
	cov := map[string]any{"overall": "incomplete", "reasons": []string{"ruby: 3 crypto-relevant files, no public-key rules"}}
	out, err := SARIFWithOptions([]Finding{
		{Asset: "RSA", Reason: "public_key_shor", Priority: "P1", File: "a.go", Line: 3, Scope: "vendored", Heuristic: true, Confidence: 0.6},
		{Asset: "ECDSA", Reason: "public_key_shor", Priority: "P1", File: "b.go", Line: 4},
	}, "1.2.3", Options{Result: "vulnerable", Coverage: cov})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
			Results    []struct {
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	rp := doc.Runs[0].Properties
	if rp["result"] != "vulnerable" || rp["coverage"].(map[string]any)["overall"] != "incomplete" {
		t.Fatalf("run properties = %v", rp)
	}
	r0, r1 := doc.Runs[0].Results[0].Properties, doc.Runs[0].Results[1].Properties
	if r0["scope"] != "vendored" || r0["heuristic"] != true || r0["confidence"] != 0.6 {
		t.Fatalf("result 0 properties = %v", r0)
	}
	if _, ok := r1["scope"]; ok || r1["heuristic"] != false {
		t.Fatalf("result 1 properties = %v", r1)
	}
	// no options, no run properties
	out, _ = SARIF(nil, "1.2.3")
	if strings.Contains(string(out), `"properties": {`) && strings.Contains(string(out), `"coverage"`) {
		t.Fatalf("unexpected run properties: %s", out)
	}
}

func TestSARIF_TruncationProperty(t *testing.T) {
	doc, err := SARIFWithOptions(sample(), "1.0.0", Options{Truncation: &Truncation{Patterns: 3, Files: 2, DroppedMatches: 41}})
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	var log struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(doc, &log); err != nil {
		t.Fatal(err)
	}
	tr, _ := log.Runs[0].Properties["truncation"].(map[string]any)
	if tr["patterns"] != float64(3) || tr["files"] != float64(2) || tr["droppedMatches"] != float64(41) {
		t.Fatalf("truncation = %v", log.Runs[0].Properties)
	}
	for _, o := range []Options{{}, {Truncation: &Truncation{}}} {
		doc, _ = SARIFWithOptions(sample(), "1.0.0", o)
		if strings.Contains(string(doc), "truncation") {
			t.Fatalf("no drops, no truncation property: %s", doc)
		}
	}
}

func TestSARIF_ExclusionsProperty(t *testing.T) {
	doc, err := SARIFWithOptions(sample(), "1.0.0", Options{Exclusions: &Exclusions{Dirs: []string{"gen"}, Exts: []string{".pb.go"}, SkippedFiles: 12}})
	if err != nil {
		t.Fatal(err)
	}
	validate(t, doc)
	var log struct {
		Runs []struct {
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(doc, &log); err != nil {
		t.Fatal(err)
	}
	ex, _ := log.Runs[0].Properties["exclusions"].(map[string]any)
	if ex["skippedFiles"] != float64(12) || len(ex["dirs"].([]any)) != 1 || ex["exts"].([]any)[0] != ".pb.go" {
		t.Fatalf("exclusions = %v", log.Runs[0].Properties)
	}
	doc, _ = SARIFWithOptions(sample(), "1.0.0", Options{Exclusions: &Exclusions{}})
	if strings.Contains(string(doc), "exclusions") {
		t.Fatalf("empty exclusions must be omitted: %s", doc)
	}
}
