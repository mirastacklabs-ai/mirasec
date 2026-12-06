package cbom_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"

	"github.com/mirastacklabs-ai/mirasec/internal/benchmark"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/cbom"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func scanCBOM(t *testing.T, dir string) []byte {
	t.Helper()
	st := newStore(t, true)
	scanID := uuid.NewV5(uuid.NamespaceDNS, "coverage-"+dir)
	job := models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}
	if err := st.CreateScanJob(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	root, _ := filepath.Abs(dir)
	eng := cbom.New(st, nil, "")
	if _, err := eng.ProcessScan(context.Background(), map[string]any{"path": root, "scanId": scanID.String(), "projectIdentifier": "p"}); err != nil {
		t.Fatalf("ProcessScan: %v", err)
	}
	env, err := st.GetCBOM(context.Background(), scanID)
	if err != nil || env == nil {
		t.Fatalf("GetCBOM: %v %v", env, err)
	}
	b, err := json.Marshal(env.CycloneDX)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func props(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	var doc struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, p := range doc.Metadata.Properties {
		out[p.Name] = p.Value
	}
	return out
}

func TestCBOM_UncoveredHasIncompleteCoverageAndResult(t *testing.T) {
	raw := scanCBOM(t, "../../../testdata/fixtures/uncovered")
	p := props(t, raw)
	var cov struct {
		Overall   string
		Reasons   []string
		Languages []struct {
			Language, Status    string
			CryptoRelevantFiles int
		}
	}
	if err := json.Unmarshal([]byte(p["mirasec:coverage"]), &cov); err != nil {
		t.Fatalf("mirasec:coverage: %v (%q)", err, p["mirasec:coverage"])
	}
	if cov.Overall != "incomplete" || len(cov.Reasons) == 0 || cov.Reasons[0] != "ruby: 1 crypto-relevant files, no public-key rules" {
		t.Fatalf("coverage = %+v", cov)
	}
	var qr struct{ Score string }
	if err := json.Unmarshal([]byte(p["mirasec:quantum-readiness"]), &qr); err != nil || qr.Score != "incomplete" {
		t.Fatalf("readiness score = %q (%v), want incomplete", qr.Score, err)
	}
	// the benchmark harness parses this very document
	f := filepath.Join(t.TempDir(), "u.cbom.json")
	if err := os.WriteFile(f, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, hc, err := benchmark.LoadFindings(f); err != nil || hc.Overall != "incomplete" {
		t.Fatalf("harness coverage = %+v, err %v", hc, err)
	}
}

func TestCBOM_CryptoappAssetsCarryUsageScopeAndHarnessParses(t *testing.T) {
	raw := scanCBOM(t, fixtureCrypto)
	p := props(t, raw)
	var assets []struct {
		Name, Usage string
		Metadata    map[string]any
	}
	if err := json.Unmarshal([]byte(p["mirasec:cryptographic-assets"]), &assets); err != nil {
		t.Fatal(err)
	}
	for _, a := range assets {
		if a.Metadata["scope"] == nil {
			t.Errorf("asset %s lacks scope", a.Name)
		}
	}
	if len(assets) == 0 {
		t.Fatal("no assets")
	}
	var qr struct{ Score string }
	_ = json.Unmarshal([]byte(p["mirasec:quantum-readiness"]), &qr)
	if qr.Score != "vulnerable" {
		t.Fatalf("score = %q", qr.Score)
	}
	f := filepath.Join(t.TempDir(), "c.cbom.json")
	if err := os.WriteFile(f, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sites, cov, err := benchmark.LoadFindings(f)
	if err != nil || cov.Overall == "" || len(sites) == 0 {
		t.Fatalf("harness: sites=%d cov=%+v err=%v", len(sites), cov, err)
	}
}

func TestSourceComponents_NonAlgorithmCryptoPropertiesAndTags(t *testing.T) {
	assets := []models.CryptoAsset{
		{AssetType: "certificate", Name: "X509-CERT", Evidence: []models.Evidence{{File: "a.go", LineStart: 1}}, Metadata: map[string]any{"scope": "main"}},
		{AssetType: "protocol", Name: "TLS-KEX-CLASSICAL", Usage: "key_exchange", Evidence: []models.Evidence{{File: "b.go", LineStart: 2}}, Metadata: map[string]any{"scope": "main"}},
		{AssetType: "key", Name: "RSA-PRIVATE-KEY", Evidence: []models.Evidence{{File: "c.go", LineStart: 3}}, Metadata: map[string]any{"scope": "test", "heuristic": true}},
		{AssetType: "key", Name: "PUBLIC-KEY", Evidence: []models.Evidence{{File: "d.go", LineStart: 4}}, Metadata: map[string]any{"scope": "vendored"}},
	}
	by := map[string]map[string]any{}
	for _, c := range cbom.SourceComponents(uuid.Nil, "", assets) {
		by[c["name"].(string)] = c
	}
	cp := func(n string) map[string]any { return by[n]["cryptoProperties"].(map[string]any) }
	if cp("X509-CERT")["assetType"] != "certificate" {
		t.Errorf("certificate: %v", cp("X509-CERT"))
	}
	if pp := cp("TLS-KEX-CLASSICAL"); pp["assetType"] != "protocol" || pp["protocolProperties"].(map[string]any)["type"] != "tls" {
		t.Errorf("protocol: %v", pp)
	}
	if kp := cp("RSA-PRIVATE-KEY"); kp["assetType"] != "related-crypto-material" || kp["relatedCryptoMaterialProperties"].(map[string]any)["type"] != "private-key" {
		t.Errorf("private key: %v", kp)
	}
	if kp := cp("PUBLIC-KEY"); kp["relatedCryptoMaterialProperties"].(map[string]any)["type"] != "public-key" {
		t.Errorf("public key: %v", kp)
	}
	propVal := func(n, key string) string {
		for _, p := range by[n]["properties"].([]map[string]any) {
			if p["name"] == key {
				return p["value"].(string)
			}
		}
		return ""
	}
	if propVal("RSA-PRIVATE-KEY", "mirasec:scope") != "test" || propVal("RSA-PRIVATE-KEY", "mirasec:heuristic") != "true" ||
		propVal("TLS-KEX-CLASSICAL", "mirasec:heuristic") != "" || propVal("TLS-KEX-CLASSICAL", "mirasec:usage") != "key_exchange" {
		t.Errorf("component properties: %v", by)
	}
}

func TestCanonicalizeAlgorithm_NewNames(t *testing.T) {
	for name, want := range map[string]struct{ primitive, oid string }{
		"ElGamal": {"pke", ""}, "FFDHE2048": {"key-agree", ""}, "P256": {"signature", "1.2.840.10045.3.1.7"},
		"P384": {"signature", "1.3.132.0.34"}, "P521": {"signature", "1.3.132.0.35"},
		"brainpoolP256r1": {"signature", "1.3.36.3.3.2.8.1.1.7"}, "brainpoolP384r1": {"signature", "1.3.36.3.3.2.8.1.1.11"},
		"brainpoolP512r1": {"signature", "1.3.36.3.3.2.8.1.1.13"},
	} {
		cp := cbom.CanonicalizeAlgorithm(name, nil)
		ap := cp["algorithmProperties"].(map[string]any)
		oid, _ := cp["oid"].(string)
		if ap["primitive"] != want.primitive || oid != want.oid {
			t.Errorf("%s = %v / oid %q, want %+v", name, ap["primitive"], oid, want)
		}
	}
}

func TestCBOM_PublicKeyPackCoversLanguageAndAssetCarriesUsageHeuristic(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc f() { MyRSAHelper() }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := newStore(t, false)
	err := st.CreateSignature(context.Background(), store.Signature{ID: "go-pk-test", Language: "go", Version: "0.1.2", Tags: []string{"public-key"},
		PatternsJSON: `[{"signatureId":"go-pk-test","type":"regex","value":"MyRSAHelper","name":"RSA","usage":"signature","heuristic":true,"confidence":0.6}]`})
	if err != nil {
		t.Fatal(err)
	}
	scanID := uuid.NewV5(uuid.NamespaceDNS, "pk-pack")
	if err := st.CreateScanJob(context.Background(), models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cbom.New(st, nil, "").ProcessScan(context.Background(), map[string]any{"path": dir, "scanId": scanID.String(), "projectIdentifier": "p"}); err != nil {
		t.Fatal(err)
	}
	env, err := st.GetCBOM(context.Background(), scanID)
	if err != nil || env == nil {
		t.Fatalf("GetCBOM: %v", err)
	}
	raw, _ := json.Marshal(env.CycloneDX)
	p := props(t, raw)
	var cov struct {
		Overall   string
		Languages []struct {
			Language, Status string
			RulePacks        []string
		}
	}
	if err := json.Unmarshal([]byte(p["mirasec:coverage"]), &cov); err != nil {
		t.Fatal(err)
	}
	if cov.Overall != "complete" || len(cov.Languages) != 1 || cov.Languages[0].Status != "covered" || cov.Languages[0].RulePacks[0] != "go-pk-test@0.1.2" {
		t.Fatalf("coverage = %+v", cov)
	}
	var assets []struct {
		Name, Usage string
		Metadata    map[string]any
	}
	if err := json.Unmarshal([]byte(p["mirasec:cryptographic-assets"]), &assets); err != nil || len(assets) != 1 {
		t.Fatalf("assets: %v %s", err, p["mirasec:cryptographic-assets"])
	}
	if a := assets[0]; a.Usage != "signature" || a.Metadata["heuristic"] != true || a.Metadata["scope"] != "main" {
		t.Fatalf("asset = %+v", a)
	}
	sites, _, err := benchmark.LoadFindings(writeTemp(t, raw))
	if err != nil || len(sites) != 1 || !sites[0].Vulnerable || !sites[0].Heuristic {
		t.Fatalf("harness sites = %+v err %v", sites, err)
	}
}

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "x.cbom.json")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// failFindingStore loses every quantum finding it is asked to persist.
type failFindingStore struct{ store.Store }

func (failFindingStore) CreateQuantumFinding(context.Context, models.QuantumFinding) error {
	return errors.New("disk full")
}

func TestCBOM_FindingPersistFailureMakesCoverageIncomplete(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc f() { MyRSAHelper() }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := newStore(t, false)
	if err := base.CreateSignature(context.Background(), store.Signature{ID: "go-pk-test", Language: "go", Version: "0.1.2", Tags: []string{"public-key"},
		PatternsJSON: `[{"signatureId":"go-pk-test","type":"regex","value":"MyRSAHelper","name":"RSA"}]`}); err != nil {
		t.Fatal(err)
	}
	scanID := uuid.NewV5(uuid.NamespaceDNS, "persist-fail")
	if err := base.CreateScanJob(context.Background(), models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := cbom.New(failFindingStore{base}, nil, "").ProcessScan(context.Background(), map[string]any{"path": dir, "scanId": scanID.String(), "projectIdentifier": "p"}); err != nil {
		t.Fatal(err)
	}
	job, err := base.GetScanJob(context.Background(), scanID)
	if err != nil || job == nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(job.Metadata["coverage"])
	var cov struct {
		Overall string
		Reasons []string
	}
	if err := json.Unmarshal(b, &cov); err != nil || cov.Overall != "incomplete" || len(cov.Reasons) != 1 || cov.Reasons[0] != "1 findings failed to persist" {
		t.Fatalf("coverage = %s", b)
	}
}
