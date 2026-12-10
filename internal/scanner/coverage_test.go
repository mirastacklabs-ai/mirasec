package scanner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

func TestCoverageCoveredVsNotCovered(t *testing.T) {
	c := newCoverageCounter()
	c.add("go", ScopeMain, "import \"crypto/rsa\"")
	c.add("ruby", ScopeMain, "OpenSSL::PKey::RSA.new(2048)")
	c.add("ruby", ScopeMain, "puts 1")
	sigs := []store.Signature{
		{ID: "go-pk", Version: "0.1.2", Language: "go", Tags: []string{"crypto", "public-key"}},
		{ID: "go-hash", Version: "0.1.2", Language: "go", Tags: []string{"crypto"}},
	}
	cov := buildCoverage(c.by, sigs, 0)
	if cov.Overall != CoverageIncomplete {
		t.Fatalf("overall = %q", cov.Overall)
	}
	if len(cov.Languages) != 2 || cov.Languages[0].Language != "go" || cov.Languages[1].Language != "ruby" {
		t.Fatalf("languages = %+v", cov.Languages)
	}
	g, r := cov.Languages[0], cov.Languages[1]
	if g.Status != StatusCovered || !g.PublicKeyRules || len(g.RulePacks) != 1 || g.RulePacks[0] != "go-pk@0.1.2" {
		t.Errorf("go = %+v", g)
	}
	if r.Status != StatusNotCovered || r.Files != 2 || r.CryptoRelevantFiles != 1 || r.PublicKeyRules {
		t.Errorf("ruby = %+v", r)
	}
	if len(cov.Reasons) != 1 || cov.Reasons[0] != "ruby: 1 crypto-relevant files, no public-key rules" {
		t.Errorf("reasons = %v", cov.Reasons)
	}
}

func TestCoverageNotCoveredWithoutCryptoIsComplete(t *testing.T) {
	c := newCoverageCounter()
	c.add("ruby", ScopeMain, "puts 'hello'")
	cov := buildCoverage(c.by, nil, 0)
	if cov.Overall != CoverageComplete || len(cov.Reasons) != 0 {
		t.Fatalf("cov = %+v", cov)
	}
	if cov.Languages[0].Status != StatusNotCovered || cov.Languages[0].CryptoRelevantFiles != 0 {
		t.Errorf("ruby = %+v", cov.Languages[0])
	}
}

func TestCoverageProbeAndScope(t *testing.T) {
	c := newCoverageCounter()
	// test-scope crypto files do not make the result incomplete (R11)
	c.add("ruby", ScopeTest, "OpenSSL::PKey::RSA")
	if cov := buildCoverage(c.by, nil, 0); cov.Overall != CoverageComplete || cov.Languages[0].Files != 1 {
		t.Fatalf("test scope: %+v", cov)
	}
	// vendored counts
	c.add("ruby", ScopeVendored, "x = TLS.connect")
	cov := buildCoverage(c.by, nil, 0)
	if cov.Overall != CoverageIncomplete || cov.Languages[0].CryptoRelevantFiles != 1 {
		t.Fatalf("vendored: %+v", cov)
	}
	for content, want := range map[string]bool{
		"private_key = 1": true, "PublicKey": true, "ssl_ctx": true, "x509": true, "pkcs11": true,
		"secp256k1": true, "cryptography": false, "rsaquo": false, "hello": false,
	} {
		if got := coverageProbe.MatchString(content); got != want {
			t.Errorf("probe(%q) = %v, want %v", content, got, want)
		}
	}
}

func TestCoverageIgnoresNonSourceLanguages(t *testing.T) {
	c := newCoverageCounter()
	for _, l := range []string{"", "json", "yaml", "toml", "xml"} {
		c.add(l, ScopeMain, "openssl rsa")
	}
	if cov := buildCoverage(c.by, nil, 0); len(cov.Languages) != 0 || cov.Overall != CoverageComplete {
		t.Fatalf("cov = %+v", cov)
	}
}

func TestCoverageTruncationReason(t *testing.T) {
	cov := buildCoverage(map[string]*langCount{}, nil, 7)
	if cov.Overall != CoverageIncomplete || len(cov.Reasons) != 1 || cov.Reasons[0] != "7 matches dropped at the scan caps" {
		t.Fatalf("cov = %+v", cov)
	}
}

func TestCoverageLanguageFamilies(t *testing.T) {
	c := newCoverageCounter()
	c.add("cpp", ScopeMain, "OpenSSL")
	sigs := []store.Signature{{ID: "c-pk", Version: "0.1.2", Language: "c", Tags: []string{"public-key"}}}
	cov := buildCoverage(c.by, sigs, 0)
	if cov.Overall != CoverageComplete || !strings.Contains(strings.Join(cov.Languages[0].RulePacks, ","), "c-pk@0.1.2") {
		t.Fatalf("cpp via c pack: %+v", cov)
	}
}

func TestDetectSetsCoverage(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.rb", "key = OpenSSL::PKey::RSA.new(2048)\n")
	write("test/b_test.rb", "OpenSSL::PKey::RSA\n")
	write("main.go", "package main\n\nfunc main() {}\n")
	st := &fakeStoreForDetector{sigs: []store.Signature{{ID: "go-pk", Version: "0.1.2", Language: "go", Tags: []string{"public-key"},
		PatternsJSON: `[{"type":"regex","value":"rsa\\.GenerateKey","name":"RSA"}]`}}}
	d := NewCodescanDetector(st)
	if _, err := d.Detect(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	cov := d.Coverage
	if cov.Overall != CoverageIncomplete || len(cov.Reasons) != 1 || !strings.HasPrefix(cov.Reasons[0], "ruby: 1 crypto-relevant") {
		t.Fatalf("coverage = %+v", cov)
	}
	if len(cov.Languages) != 2 || cov.Languages[0].Language != "go" || cov.Languages[0].Status != StatusCovered ||
		cov.Languages[1].Language != "ruby" || cov.Languages[1].Files != 2 {
		t.Fatalf("languages = %+v", cov.Languages)
	}
}

func TestResult(t *testing.T) {
	inc, com := &Coverage{Overall: CoverageIncomplete}, &Coverage{Overall: CoverageComplete}
	for _, tc := range []struct {
		n    int
		cov  *Coverage
		want string
	}{
		{1, inc, ResultVulnerable}, {1, com, ResultVulnerable}, {0, inc, ResultIncomplete},
		{0, com, ResultNoVulnerable}, {0, nil, ResultNoVulnerable},
	} {
		if got := Result(tc.n, tc.cov); got != tc.want {
			t.Errorf("Result(%d,%v) = %q, want %q", tc.n, tc.cov, got, tc.want)
		}
	}
}

func TestCoverageIncompleteIsNotComplete(t *testing.T) {
	for _, c := range []Coverage{{}, {Overall: "bogus"}, {Overall: CoverageIncomplete}, NotRecorded()} {
		if !c.Incomplete() {
			t.Errorf("%+v must be incomplete", c)
		}
	}
	if (Coverage{Overall: CoverageComplete}).Incomplete() {
		t.Error("complete must not be incomplete")
	}
	if nr := NotRecorded(); nr.Reasons[0] != "coverage not recorded" {
		t.Errorf("reason = %v", nr.Reasons)
	}
}

func TestDetectPagesAllSignatures(t *testing.T) {
	for _, n := range []int{signaturePage, signaturePage + 1} {
		var sigs []store.Signature
		for i := 0; i < n; i++ {
			sigs = append(sigs, store.Signature{ID: fmt.Sprintf("s%04d", i), Version: "0.1.2", Language: "go", Tags: []string{"public-key"}})
		}
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "m.go"), []byte("package main\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		d := NewCodescanDetector(&pagedStore{fakeStoreForDetector{sigs: sigs}})
		if _, err := d.Detect(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		got := d.Coverage.Languages[0].RulePacks
		if len(got) != n || got[0] != "s0000@0.1.2" {
			t.Fatalf("n=%d: %d packs, first %v", n, len(got), got[:1])
		}
	}
}

// pagedStore honours limit and offset like a real store.
type pagedStore struct{ fakeStoreForDetector }

func (p *pagedStore) ListSignatures(_ context.Context, _ string, limit, offset int) ([]store.Signature, error) {
	if offset >= len(p.sigs) {
		return nil, nil
	}
	return p.sigs[offset:min(offset+limit, len(p.sigs))], nil
}

// shell became a coverage language in v0.1.5 (the openssl CLI pack): a script
// that mentions openssl is crypto-relevant, and the shell pack covers it.
func TestCoverageShellIsASourceLanguage(t *testing.T) {
	if !IsSourceLanguage("shell") {
		t.Fatal("shell must be a source language")
	}
	c := newCoverageCounter()
	c.add("shell", ScopeMain, "openssl genrsa 2048")
	if cov := buildCoverage(c.by, nil, 0); cov.Overall != CoverageIncomplete || len(cov.Languages) != 1 || cov.Languages[0].Language != "shell" {
		t.Fatalf("no pack: %+v", cov)
	}
	sigs := []store.Signature{{ID: "shell-openssl-cli", Version: "0.1.5", Language: "shell", Tags: []string{"public-key"}}}
	if cov := buildCoverage(c.by, sigs, 0); cov.Overall != CoverageComplete || !cov.Languages[0].PublicKeyRules {
		t.Fatalf("with pack: %+v", cov)
	}
}
