package benchmark

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func site(path string, line int, vuln bool) Site {
	return Site{Path: path, Line: line, Asset: "RSA", Class: "signature", QuantumVulnerable: vuln, Scope: "main", Note: "n"}
}

func fs(path string, line int, vuln bool) FindingSite {
	return FindingSite{Path: path, Line: line, Vulnerable: vuln, Scope: "main", Priority: "P1"}
}

func gtOf(sites ...Site) GroundTruth {
	return GroundTruth{Name: "t", Repo: "o/t", Commit: strings.Repeat("a", 40), Extensions: []string{".c"}, Sites: sites}
}

func gate(t *testing.T, r Result, name string) GateResult {
	t.Helper()
	for _, g := range r.Gates() {
		if g.Name == name {
			return g
		}
	}
	t.Fatalf("no gate %q", name)
	return GateResult{}
}

func TestMatchExactAndPlusMinusOne(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true), site("src/a.c", 20, true))
	r := Score(gt, []FindingSite{fs("src/a.c", 10, true), fs("src/a.c", 21, true)}, 1, 1)
	if r.Recall != 1 || r.Precision != 1 {
		t.Fatalf("recall=%v precision=%v", r.Recall, r.Precision)
	}
	r = Score(gt, []FindingSite{fs("src/a.c", 12, true)}, 1, 1)
	if r.Recall != 0 || len(r.Misses) != 2 {
		t.Fatalf("distance 2 must not match: %+v", r)
	}
}

func TestMatchOneToOne(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true), site("src/a.c", 11, true))
	// one finding cannot satisfy two sites
	r := Score(gt, []FindingSite{fs("src/a.c", 10, true)}, 1, 1)
	if r.Matched != 1 || r.Recall != 0.5 {
		t.Fatalf("one-to-one broken: %+v", r)
	}
	// exact pairs first: finding 11 takes site 11, finding 10 takes site 10
	r = Score(gt, []FindingSite{fs("src/a.c", 10, true), fs("src/a.c", 11, true)}, 1, 1)
	if r.Recall != 1 {
		t.Fatalf("exact first broken: %+v", r)
	}
}

func TestRecallPrecisionMath(t *testing.T) {
	var sites []Site
	var fnd []FindingSite
	for i := 0; i < 10; i++ {
		sites = append(sites, site("src/a.c", 100*(i+1), true))
	}
	for i := 0; i < 9; i++ { // 9 of 10 found
		fnd = append(fnd, fs("src/a.c", 100*(i+1), true))
	}
	fnd = append(fnd, fs("src/a.c", 5000, true)) // unlabelled FP
	r := Score(gtOf(sites...), fnd, 1, 1)
	if r.Recall != 0.9 {
		t.Fatalf("recall %v", r.Recall)
	}
	if r.Precision != 0.9 {
		t.Fatalf("precision %v", r.Precision)
	}
	if len(r.UnlabelledFPs) != 1 {
		t.Fatalf("unlabelled %v", r.UnlabelledFPs)
	}
	if gate(t, r, "recall").Pass || gate(t, r, "precision").Pass {
		t.Fatal("gates should fail")
	}
}

func TestUnlabelledFPFailsPrecisionEvenAbove90(t *testing.T) {
	var sites []Site
	var fnd []FindingSite
	for i := 0; i < 30; i++ {
		sites = append(sites, site("src/a.c", 100*(i+1), true))
		fnd = append(fnd, fs("src/a.c", 100*(i+1), true))
	}
	fnd = append(fnd, fs("src/a.c", 9999, true))
	r := Score(gtOf(sites...), fnd, 1, 1)
	if r.Precision < 0.9 {
		t.Fatalf("precision %v", r.Precision)
	}
	if gate(t, r, "precision").Pass {
		t.Fatal("unlabelled FP must fail the precision gate")
	}
	// labelled: passes
	gt := gtOf(sites...)
	gt.FalsePositives = []FalsePositive{{Path: "src/a.c", Line: 9999, Asset: "EC", Reason: "macro"}}
	r = Score(gt, fnd, 1, 1)
	if !gate(t, r, "precision").Pass || len(r.LabelledFPs) != 1 {
		t.Fatalf("labelled FP should pass: %+v", gate(t, r, "precision"))
	}
}

func TestSmallRepoZeroMissesRequired(t *testing.T) {
	var sites []Site
	var fnd []FindingSite
	for i := 0; i < 19; i++ {
		sites = append(sites, site("src/a.c", 100*(i+1), true))
		if i > 0 {
			fnd = append(fnd, fs("src/a.c", 100*(i+1), true))
		}
	}
	r := Score(gtOf(sites...), fnd, 1, 1)
	if gate(t, r, "recall").Pass { // 18/19 = 0.947 < 0.95
		t.Fatal("one miss on 19 sites must fail")
	}
}

func TestFalseClean(t *testing.T) {
	r := Score(gtOf(site("src/a.c", 10, true)), nil, 0, 1)
	if gate(t, r, "no-false-clean").Pass {
		t.Fatal("expected false clean failure")
	}
	r = Score(gtOf(site("src/a.c", 10, true)), []FindingSite{fs("src/a.c", 10, true)}, 3, 1)
	if gate(t, r, "no-false-clean").Pass {
		t.Fatal("exit 3 with GT vulnerable sites must fail")
	}
	r = Score(gtOf(site("src/a.c", 10, true)), []FindingSite{fs("src/a.c", 10, true)}, 1, 1)
	if !gate(t, r, "no-false-clean").Pass {
		t.Fatal("should pass")
	}
}

func TestPQCGate(t *testing.T) {
	p := Site{Path: "src/k.c", Line: 50, Asset: "TLS-KEX-HYBRID-MLKEM", Class: "key-establishment", PQCReady: true, Scope: "main", Note: "n"}
	gt := gtOf(site("src/a.c", 10, true), p)
	pqc := FindingSite{Path: "src/k.c", Line: 50, PQC: true, Scope: "main"}
	good := Score(gt, []FindingSite{fs("src/a.c", 10, true), pqc}, 1, 1)
	if !gate(t, good, "pqc-ready").Pass {
		t.Fatalf("should pass: %+v", gate(t, good, "pqc-ready"))
	}
	missed := Score(gt, []FindingSite{fs("src/a.c", 10, true)}, 1, 1)
	if gate(t, missed, "pqc-ready").Pass {
		t.Fatal("hit rate 0 must fail")
	}
	bad := Score(gt, []FindingSite{fs("src/a.c", 10, true), fs("src/k.c", 50, true)}, 1, 1)
	if gate(t, bad, "pqc-ready").Pass {
		t.Fatal("PQC site reported vulnerable must fail")
	}
	// repos without pqc sites: gate passes trivially
	if !gate(t, Score(gtOf(site("src/a.c", 10, true)), []FindingSite{fs("src/a.c", 10, true)}, 1, 1), "pqc-ready").Pass {
		t.Fatal("no pqc sites: pass")
	}
}

func TestExtensionFilter(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	fnd := []FindingSite{fs("src/a.c", 10, true), fs("scripts/x.py", 3, true), fs("docs/y.java", 4, true)}
	r := Score(gt, fnd, 1, 1)
	if r.Precision != 1 || len(r.UnlabelledFPs) != 0 {
		t.Fatalf("out-of-extension findings must be ignored: %+v", r)
	}
}

func TestEngineScopeRestrictsPrecision(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	test := fs("test/x.c", 3, true)
	test.Scope = "test"
	vend := fs("deps/x.c", 3, true)
	vend.Scope = "vendored"
	r := Score(gt, []FindingSite{fs("src/a.c", 10, true), test, vend}, 1, 1)
	if r.Precision != 1 {
		t.Fatalf("non-main findings must not count against precision: %+v", r)
	}
}

func TestMisclassifiedIsFP(t *testing.T) {
	p := Site{Path: "src/k.c", Line: 50, Asset: "TLS-KEX-HYBRID-MLKEM", Class: "key-establishment", PQCReady: true, Scope: "main", Note: "n"}
	r := Score(gtOf(p), []FindingSite{fs("src/k.c", 50, true)}, 1, 1)
	if r.TP != 0 || r.FP != 1 {
		t.Fatalf("tp=%d fp=%d", r.TP, r.FP)
	}
}

func TestNameMismatchIsInformation(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	f := fs("src/a.c", 10, true)
	f.Name = "ECDSA"
	r := Score(gt, []FindingSite{f}, 1, 1)
	if r.Recall != 1 || len(r.NameMismatches) != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestExpectAndTimeGates(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	gt.Expect = Expect{Coverage: "complete"}
	one := 1
	gt.Expect.ExitCode = &one
	f := []FindingSite{fs("src/a.c", 10, true)}
	r := Score(gt, f, 1, 1, WithCoverage(Coverage{Overall: "complete"}))
	if !gate(t, r, "expect").Pass {
		t.Fatal("expect should pass")
	}
	r = Score(gt, f, 1, 1, WithCoverage(Coverage{Overall: "incomplete"}))
	if gate(t, r, "expect").Pass {
		t.Fatal("coverage mismatch must fail")
	}
	r = Score(gt, f, 3, 1, WithCoverage(Coverage{Overall: "complete"}))
	if gate(t, r, "expect").Pass {
		t.Fatal("exit mismatch must fail")
	}
	if gate(t, Score(gt, f, 1, 901), "time").Pass {
		t.Fatal("901s must fail")
	}
	if !gate(t, Score(gt, f, 1, 900), "time").Pass {
		t.Fatal("900s must pass")
	}
}

func TestBaselineLoss(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	gt.Extensions = []string{".c"}
	base := []BaselineEntry{{Path: "src/a.c", Line: 10, Asset: "RSA", Priority: "P1"}, {Path: "src/a.c", Line: 40, Asset: "DSA", Priority: "P0"}}
	f := []FindingSite{fs("src/a.c", 10, true), fs("src/a.c", 40, true)} // second is P1 > baseline P0
	r := Score(gt, f, 1, 1, WithBaseline(base))
	if gate(t, r, "baseline").Pass || len(r.BaselineLost) != 1 {
		t.Fatalf("priority downgrade must fail: %+v", r.BaselineLost)
	}
	f[1].Priority = "P0"
	r = Score(gt, f, 1, 1, WithBaseline(base))
	if !gate(t, r, "baseline").Pass {
		t.Fatal("should pass")
	}
	// lost entirely, but labelled false positive: allowed
	gt.FalsePositives = []FalsePositive{{Path: "src/a.c", Line: 40, Asset: "DSA", Reason: "wrong"}}
	r = Score(gt, f[:1], 1, 1, WithBaseline(base))
	if !gate(t, r, "baseline").Pass {
		t.Fatalf("labelled FP exempts baseline: %+v", r.BaselineLost)
	}
}

func TestValidate(t *testing.T) {
	ok := func() GroundTruth {
		g := gtOf(site("src/a.c", 10, true))
		return g
	}
	if err := ok().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*GroundTruth){
		"bad commit":         func(g *GroundTruth) { g.Commit = "abc" },
		"upper commit":       func(g *GroundTruth) { g.Commit = strings.Repeat("A", 40) },
		"no name":            func(g *GroundTruth) { g.Name = "" },
		"ext no dot":         func(g *GroundTruth) { g.Extensions = []string{"c"} },
		"ext upper":          func(g *GroundTruth) { g.Extensions = []string{".C"} },
		"no extensions":      func(g *GroundTruth) { g.Extensions = nil },
		"ext mismatch":       func(g *GroundTruth) { g.Sites[0].Path = "src/a.py" },
		"scope mismatch":     func(g *GroundTruth) { g.Sites[0].Scope = "test" },
		"bad scope":          func(g *GroundTruth) { g.Sites[0].Scope = "other" },
		"dup site":           func(g *GroundTruth) { g.Sites = append(g.Sites, g.Sites[0]) },
		"line zero":          func(g *GroundTruth) { g.Sites[0].Line = 0 },
		"bad class":          func(g *GroundTruth) { g.Sites[0].Class = "x" },
		"pqc and vulnerable": func(g *GroundTruth) { g.Sites[0].PQCReady = true },
		"backslash path":     func(g *GroundTruth) { g.Sites[0].Path = `src\a.c` },
		"unknown decision":   func(g *GroundTruth) { g.Sites[0].Decision = "nope" },
		"empty asset":        func(g *GroundTruth) { g.Sites[0].Asset = "" },
		"bad expect cov":     func(g *GroundTruth) { g.Expect.Coverage = "meh" },
	}
	for name, mut := range cases {
		g := ok()
		g.Sites = append([]Site(nil), g.Sites...)
		mut(&g)
		if err := g.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	// Rust inline test module: GT test where Scope(path) is main is allowed for .rs only
	g := GroundTruth{Name: "t", Repo: "o/t", Commit: strings.Repeat("a", 40), Extensions: []string{".rs"}}
	s := site("src/a.rs", 3, true)
	s.Scope = "test"
	g.Sites = []Site{s, site("src/b.rs", 1, true)}
	if err := g.Validate(); err != nil {
		t.Errorf("rust inline test scope: %v", err)
	}
}

func TestLoadSynthetic(t *testing.T) {
	gt, err := Load("testdata/synthetic.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(gt.Sites) != 4 || gt.Expect.ExitCode == nil || *gt.Expect.ExitCode != 1 {
		t.Fatalf("%+v", gt)
	}
	if err := gt.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadRejectsUnknownFieldAndNameMismatch(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "x.yaml")
	if err := os.WriteFile(p, []byte("name: x\nbogus: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("unknown field must error")
	}
	if err := os.WriteFile(p, []byte("name: y\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("name != file name must error")
	}
}

func TestLoadFindings(t *testing.T) {
	f, cov, err := LoadFindingsRoot("testdata/synthetic.cbom.json", "/work/syn")
	if err != nil {
		t.Fatal(err)
	}
	if cov.Overall != "complete" {
		t.Fatalf("coverage %+v", cov)
	}
	by := map[string]FindingSite{}
	for _, x := range f {
		by[x.Path+":"+strconv.Itoa(x.Line)] = x
	}
	a := by["src/a.c:10"]
	if !a.Vulnerable || a.Scope != "main" || !a.Heuristic || a.Name != "RSA" || a.Priority != "P1" {
		t.Fatalf("a.c:10 = %+v", a)
	}
	if !by["src/a.c:11"].Vulnerable {
		t.Fatal("line 11 missing")
	}
	if p := by["src/a.c:30"]; !p.PQC || p.Vulnerable {
		t.Fatalf("a.c:30 = %+v", p)
	}
	if len(f) != 3 {
		t.Fatalf("want dedupe by path+line: %d %+v", len(f), f)
	}
}

func TestLoadBaseline(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "b.tsv")
	if err := os.WriteFile(p, []byte("src/a.c\t10\tRSA\tP0\n\nsrc/b.c\t4\tDSA\tP1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBaseline(p)
	if err != nil || len(b) != 2 || b[0].Priority != "P0" || b[1].Line != 4 {
		t.Fatalf("%v %+v", err, b)
	}
	if err := os.WriteFile(p, []byte("src/a.c\tx\tRSA\tP0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(p); err == nil {
		t.Fatal("bad line must error")
	}
}

func TestTableAndMarkdown(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true), site("src/a.c", 50, true))
	r := Score(gt, []FindingSite{fs("src/a.c", 10, true), fs("src/z.c", 3, true)}, 1, 2)
	tb := Table([]Result{r})
	if !strings.Contains(tb, "recall") || !strings.Contains(tb, "FAIL") {
		t.Fatalf("table:\n%s", tb)
	}
	md := Markdown([]Result{r})
	if !strings.Contains(md, "src/a.c:50") || !strings.Contains(md, "src/z.c:3") {
		t.Fatalf("markdown must list misses and unlabelled FPs:\n%s", md)
	}
	if AllPass([]Result{r}) {
		t.Fatal("must not pass")
	}
}

// GT files committed by the lanes must always be valid.
func TestGroundTruthFilesValid(t *testing.T) {
	files, err := filepath.Glob("../../testdata/benchmark/*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		gt, err := Load(f)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		if err := gt.Validate(); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		if gt.Baseline != "" {
			if _, err := LoadBaseline(filepath.Join(filepath.Dir(f), gt.Baseline)); err != nil {
				t.Errorf("%s baseline: %v", f, err)
			}
		}
	}
}

func TestExitGate(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	f := []FindingSite{fs("src/a.c", 10, true)}
	for _, code := range []int{0, 1, 3} {
		if !gate(t, Score(gt, f, code, 1), "exit").Pass {
			t.Errorf("exit %d must be accepted", code)
		}
	}
	for _, code := range []int{2, 124, 137, -1} {
		if gate(t, Score(gt, f, code, 1), "exit").Pass {
			t.Errorf("exit %d must fail", code)
		}
	}
}

func TestVulnerableFindingBeatsExactNonVulnerable(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	// non-vulnerable finding on the exact line, vulnerable one at +1: the vulnerable one must win the site
	r := Score(gt, []FindingSite{fs("src/a.c", 10, false), fs("src/a.c", 11, true)}, 1, 1)
	if r.Recall != 1 || r.TP != 1 {
		t.Fatalf("vulnerable finding at +-1 must beat a non-vulnerable exact one: %+v", r)
	}
}

func TestEmptyGroundTruthFails(t *testing.T) {
	gt := gtOf()
	if err := gt.Validate(); err == nil {
		t.Fatal("no sites must be invalid")
	}
	p := Site{Path: "src/k.c", Line: 5, Asset: "X", Class: "key-establishment", PQCReady: true, Scope: "main", Note: "n"}
	if err := gtOf(p).Validate(); err == nil {
		t.Fatal("no main vulnerable site must be invalid")
	}
	if gate(t, Score(gtOf(), nil, 0, 1), "gt-valid").Pass {
		t.Fatal("gt-valid gate must fail")
	}
}

func TestMissingScopeFallsBackToPath(t *testing.T) {
	gt := gtOf(site("src/a.c", 10, true))
	f := fs("src/a.c", 10, true)
	f.Scope = ""
	extra := fs("src/b.c", 3, true)
	extra.Scope = ""
	r := Score(gt, []FindingSite{f, extra}, 1, 1)
	if len(r.UnlabelledFPs) != 1 || r.FP != 1 {
		t.Fatalf("scope-less main-path finding must count in precision: %+v", r)
	}
	testPath := fs("test/x.c", 3, true)
	testPath.Scope = ""
	if r := Score(gt, []FindingSite{f, testPath}, 1, 1); r.FP != 0 {
		t.Fatalf("scope-less test-path finding is not main: %+v", r)
	}
}

func TestLoadFindingsScopeFallback(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "c.json")
	doc := `{"metadata":{"properties":[{"name":"mirasec:cryptographic-assets","value":"[{\"id\":\"a\",\"name\":\"RSA\",\"evidence\":[{\"file\":\"test/x.c\",\"lineStart\":2},{\"file\":\"src/y.c\",\"lineStart\":3}]}]"},{"name":"mirasec:quantum-readiness","value":"{\"findings\":[{\"assetId\":\"a\",\"vulnerable\":true,\"priority\":\"P0\"}]}"}]}}`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _, err := LoadFindings(p)
	if err != nil || len(f) != 2 {
		t.Fatalf("%v %+v", err, f)
	}
	if f[0].Path != "src/y.c" || f[0].Scope != "main" || f[1].Scope != "test" {
		t.Fatalf("scope fallback: %+v", f)
	}
}
