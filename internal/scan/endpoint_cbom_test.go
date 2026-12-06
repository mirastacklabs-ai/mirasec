package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/cbom"
	endpoint "github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func newSQLite(t *testing.T) store.Store {
	t.Helper()
	st, err := store.NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

func components(t *testing.T, env *models.CBOMEnvelope) []map[string]any {
	t.Helper()
	raw, _ := env.CycloneDX["components"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, c := range raw {
		out = append(out, c.(map[string]any))
	}
	return out
}

func TestEndpointScan_ProducesCBOM(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	st := newSQLite(t)
	pm := NewProcessManager(cbom.New(st, nil, ""), st, nil, nil, nil)
	pm.SetEndpointDetector(endpoint.NewEndpointDetector(st))
	ctx := context.Background()

	scanID, _, err := pm.RequestEndpointScan(ctx, addr, "", false, "t")
	if err != nil {
		t.Fatal(err)
	}
	runEndpointScanToEnd(t, st, scanID)
	checkEndpointCBOM(t, st, scanID)
}

func runEndpointScanToEnd(t *testing.T, st store.Store, scanID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	var job *models.ScanJob
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		job, _ = st.GetScanJob(ctx, scanID)
		if job != nil && (job.Status == models.ScanStatusCompleted || job.Status == models.ScanStatusFailed) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if job == nil || job.Status != models.ScanStatusCompleted {
		t.Fatalf("scan did not complete: %+v", job)
	}
}

func checkEndpointCBOM(t *testing.T, st store.Store, scanID uuid.UUID) {
	t.Helper()
	ctx := context.Background()
	job, _ := st.GetScanJob(ctx, scanID)
	env, err := st.GetCBOM(ctx, scanID)
	if err != nil || env == nil {
		t.Fatalf("GetCBOM = %v, %v", env, err)
	}
	if env.CycloneDX["specVersion"] != "1.6" {
		t.Fatalf("specVersion = %v", env.CycloneDX["specVersion"])
	}
	foundRSA := false
	for _, c := range components(t, env) {
		cp, _ := c["cryptoProperties"].(map[string]any)
		if cp["assetType"] == "algorithm" && strings.Contains(strings.ToUpper(c["name"].(string)), "RSA") {
			foundRSA = true
		}
	}
	if !foundRSA {
		t.Fatalf("no RSA algorithm component in %v", components(t, env))
	}
	qf, err := st.ListQuantumFindings(ctx, scanID, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	vuln := false
	for _, f := range qf {
		vuln = vuln || f.Vulnerable
	}
	if !vuln {
		t.Fatalf("no vulnerable quantum finding among %d", len(qf))
	}
	if got := job.Metadata["cbomId"]; got != env.ID.String() {
		t.Fatalf("metadata.cbomId = %v, want %s", got, env.ID)
	}

	// certificate public key carries its size, taken from the real TLS handshake
	refs := map[string]string{} // bom-ref -> name
	for _, c := range components(t, env) {
		refs[c["bom-ref"].(string)] = c["name"].(string)
	}
	rsaSized := false
	for _, n := range refs {
		if strings.HasPrefix(n, "RSA-") {
			rsaSized = true
		}
	}
	if !rsaSized {
		t.Errorf("no sized RSA-<bits> algorithm component in %v", refs)
	}
	// certificate component: named with its fingerprint, signature algorithm is a component
	certFound := false
	for _, c := range components(t, env) {
		cp, _ := c["cryptoProperties"].(map[string]any)
		if cp["assetType"] != "certificate" {
			continue
		}
		certFound = true
		name := c["name"].(string)
		cprops, _ := cp["certificateProperties"].(map[string]any)
		ref, _ := cprops["signatureAlgorithmRef"].(string)
		if refs[ref] == "" {
			t.Errorf("signatureAlgorithmRef %q does not point at a component (refs %v)", ref, refs)
		}
		fp := ""
		for _, a := range mustAssets(t, st, scanID) {
			if a.AssetType == "certificate-signature" {
				fp, _ = a.Metadata["fingerprint"].(string)
			}
		}
		if fp == "" || !strings.Contains(name, fp) {
			t.Errorf("certificate name %q lacks fingerprint %q", name, fp)
		}
	}
	if !certFound {
		t.Error("no certificate component")
	}
}

func mustAssets(t *testing.T, st store.Store, scanID uuid.UUID) []models.CryptoAsset {
	t.Helper()
	as, err := st.ListCryptoAssets(context.Background(), scanID, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	return as
}

func TestProcessEndpoints_MergesTwoEndpoints(t *testing.T) {
	st := newSQLite(t)
	eng := cbom.New(st, nil, "").(*cbom.CBOMEngine)
	scanID := uuid.NewV5(uuid.NamespaceDNS, "merge")
	ctx := context.Background()
	if err := st.CreateScanJob(ctx, models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	mk := func(ep string, protos []string, ciphers []string) map[string]any {
		return map[string]any{
			"scanId": scanID.String(), "endpoint": ep, "protocols": protos, "cipherSuites": ciphers,
			"certificates": []map[string]any{{"algorithm": "RSA", "keySize": 2048}},
		}
	}
	a := mk("a:443", []string{"TLS1.3", "TLS1.2"}, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"})
	b := mk("b:443", []string{"TLS1.2"}, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA"})

	id, err := eng.ProcessEndpoints(ctx, scanID, "p", []map[string]any{a, b})
	if err != nil {
		t.Fatal(err)
	}
	env, _ := st.GetCBOM(ctx, scanID)
	if env == nil || env.ID.String() != id {
		t.Fatalf("returned id %q does not match stored envelope %+v", id, env)
	}
	seen := map[string]bool{}
	names := map[string]bool{}
	for _, c := range components(t, env) {
		ref := c["bom-ref"].(string)
		if seen[ref] {
			t.Fatalf("duplicate bom-ref %s", ref)
		}
		seen[ref] = true
		names[c["name"].(string)] = true
	}
	for _, want := range []string{"TLS1.3", "TLS1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "RSA-2048"} {
		if !names[want] {
			t.Errorf("missing component %q (have %v)", want, names)
		}
	}
	// the TLS1.2 protocol appears on both endpoints: one component, two locations
	for _, c := range components(t, env) {
		if c["name"] == "TLS1.2" {
			ev, _ := c["evidence"].(map[string]any)
			occ, _ := ev["occurrences"].([]any)
			if len(occ) != 2 {
				t.Errorf("TLS1.2 occurrences = %v, want 2", occ)
			}
		}
	}
}

func TestEndpointCBOMInput_FromReport(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "input")
	r := models.EndpointScanReport{
		ScanID: scanID, Endpoint: "h:443",
		CryptoJson:       []byte(`[{"assetType":"tls-protocol","name":"TLS1.3","metadata":{"supported":true}},{"assetType":"tls-protocol","name":"TLS1.0","metadata":{"supported":false}},{"assetType":"cipher-suite","name":"TLS_AES_128_GCM_SHA256"}]`),
		CertificatesJson: []byte(`[{"publicKeyAlgorithm":"RSA","signatureAlgorithm":"SHA256-RSA","subject":{"commonName":"h"}}]`),
	}
	in, err := endpointCBOMInput(scanID, r)
	if err != nil {
		t.Fatal(err)
	}
	if in["scanId"] != scanID.String() || in["endpoint"] != "h:443" {
		t.Fatalf("input = %v", in)
	}
	if p := in["protocols"].([]string); len(p) != 1 || p[0] != "TLS1.3" {
		t.Fatalf("protocols = %v", in["protocols"])
	}
	if c := in["cipherSuites"].([]string); len(c) != 1 {
		t.Fatalf("cipherSuites = %v", in["cipherSuites"])
	}
	if c := in["certificates"].([]map[string]any); len(c) != 1 || c[0]["algorithm"] != "RSA" {
		t.Fatalf("certificates = %v", in["certificates"])
	}
}

func TestEndpointCBOMInput_RejectsCorruptReport(t *testing.T) {
	scanID := uuid.NewV5(uuid.NamespaceDNS, "corrupt")
	if _, err := endpointCBOMInput(scanID, models.EndpointScanReport{ScanID: scanID, CertificatesJson: []byte(`{not json`)}); err == nil {
		t.Fatal("expected an error for corrupt certificates JSON")
	}
}

func TestBuildEndpointCBOM_FailsWithoutBuilder(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(nil, st, nil, nil, nil)
	job := models.ScanJob{ID: uuid.NewV5(uuid.NamespaceDNS, "nb"), ProjectIdentifier: "p", Status: models.ScanStatusRunning, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}
	if err := st.CreateScanJob(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if err := pm.buildEndpointCBOM(context.Background(), job, models.EndpointScanReport{ScanID: job.ID}); err == nil {
		t.Fatal("expected an error when the engine cannot build a CBOM")
	}
}

func TestProcessEndpoints_AppendsEvidenceForRepeatedAsset(t *testing.T) {
	st := newSQLite(t)
	eng := cbom.New(st, nil, "").(*cbom.CBOMEngine)
	scanID := uuid.NewV5(uuid.NamespaceDNS, "evidence")
	ctx := context.Background()
	if err := st.CreateScanJob(ctx, models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	mk := func(ep string) map[string]any {
		return map[string]any{"scanId": "00000000-0000-0000-0000-000000000000", "endpoint": ep, "protocols": []string{"TLS1.2"}}
	}
	if _, err := eng.ProcessEndpoints(ctx, scanID, "p", []map[string]any{mk("a:443"), mk("b:443")}); err != nil {
		t.Fatal(err)
	}
	env, _ := st.GetCBOM(ctx, scanID)
	assets, _ := env.CycloneDX["x-mirasec-cryptographic-assets"].([]any)
	if len(assets) != 1 {
		t.Fatalf("assets = %v", assets)
	}
	ev, _ := assets[0].(map[string]any)["evidence"].([]any)
	if len(ev) != 2 {
		t.Fatalf("asset evidence = %v, want both endpoints", ev)
	}
	// the scanID argument, not the per-input scanId, seeds identity
	for _, c := range components(t, env) {
		want := uuid.NewV5(models.NamespaceUUID, scanID.String()+"|component|protocol|TLS1.2").String()
		if c["name"] == "TLS1.2" && c["bom-ref"] != want {
			t.Errorf("bom-ref = %v, want %s (derived from the scanID argument)", c["bom-ref"], want)
		}
	}
}
