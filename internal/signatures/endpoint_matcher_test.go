package signatures

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	endpoint "github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// fake store for matcher tests
type fakeMatchStore struct {
	store.Store
	sigs     []store.Signature
	captured []models.Detection
}

func (f *fakeMatchStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	out := []store.Signature{}
	for _, s := range f.sigs {
		if s.Language == language {
			out = append(out, s)
		}
	}
	return out, nil
}
func (f *fakeMatchStore) StoreDetection(ctx context.Context, d models.Detection) error {
	f.captured = append(f.captured, d)
	return nil
}

func TestMatchAndPersistHeaderSignatures(t *testing.T) {
	// prepare a signature that expects missing HSTS
	patterns := []map[string]any{{"signatureId": "missing-hsts", "type": "header_presence", "value": "Strict-Transport-Security", "match": "absent", "severity": "high"}}
	pj, _ := json.Marshal(patterns)
	sig := store.Signature{ID: "missing-headers-basic", Language: "endpointscan", PatternsJSON: string(pj), Description: "missing headers basic"}

	fs := &fakeMatchStore{sigs: []store.Signature{sig}}

	// build a header analysis lacking HSTS
	h := EndpointHeaderAnalysisForTest()

	scanID := uuid.NewV5(uuid.Nil, "sigtest")
	matched, err := MatchAndPersistHeaderSignatures(context.Background(), fs, scanID, "example.com:443", h)
	if err != nil {
		t.Fatalf("match failed: %v", err)
	}
	if matched != 1 {
		t.Fatalf("expected 1 matched signature, got %d", matched)
	}
	if len(fs.captured) != 1 {
		t.Fatalf("expected detection to be persisted, none captured")
	}
}

func TestMatchAndPersistTLSSignatures(t *testing.T) {
	patterns := []map[string]any{{"signatureId": "supports-sslv3", "type": "tls_version", "value": "SSLv3", "match": "present", "severity": "high"}}
	pj, _ := json.Marshal(patterns)
	sig := store.Signature{ID: "weak-proto-scan", Language: "endpointscan", PatternsJSON: string(pj), Description: "weak protocols"}

	fs := &fakeMatchStore{sigs: []store.Signature{sig}}

	results := []endpoint.ProtocolResult{{Name: "SSLv3", Supported: true}}
	scanID := uuid.NewV5(uuid.Nil, "tlssigtest")
	matched, err := MatchAndPersistTLSSignatures(context.Background(), fs, scanID, "example.com:443", results)
	if err != nil {
		t.Fatalf("tls match failed: %v", err)
	}
	if matched != 1 {
		t.Fatalf("expected 1 matched signature, got %d", matched)
	}
	if len(fs.captured) != 1 {
		t.Fatalf("expected detection to be persisted, none captured")
	}
}

func TestMatchAndPersistCipherSignatures(t *testing.T) {
	patterns := []map[string]any{{"signatureId": "supports-3des", "type": "cipher_suite", "value": "3DES", "match": "contains", "severity": "high"}}
	pj, _ := json.Marshal(patterns)
	sig := store.Signature{ID: "weak-cipher-scan", Language: "endpointscan", PatternsJSON: string(pj), Description: "weak ciphers"}

	fs := &fakeMatchStore{sigs: []store.Signature{sig}}

	ciphers := []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}
	scanID := uuid.NewV5(uuid.Nil, "ciphersigtest")
	matched, err := MatchAndPersistCipherSignatures(context.Background(), fs, scanID, "example.com:443", ciphers)
	if err != nil {
		t.Fatalf("cipher match failed: %v", err)
	}
	if matched != 1 {
		t.Fatalf("expected 1 matched signature, got %d", matched)
	}
	if len(fs.captured) != 1 {
		t.Fatalf("expected detection to be persisted, none captured")
	}
}

func TestMatchAndPersistCertificateSignatures(t *testing.T) {
	patterns := []map[string]any{{"signatureId": "cert-self-signed", "type": "certificate", "value": map[string]any{"field": "selfSigned", "operator": "equals", "value": true}, "match": "equals", "severity": "high"}}
	pj, _ := json.Marshal(patterns)
	sig := store.Signature{ID: "cert-issues-scan", Language: "endpointscan", PatternsJSON: string(pj), Description: "certificate issues"}

	fs := &fakeMatchStore{sigs: []store.Signature{sig}}

	ca := &endpoint.CertificateAnalysis{IsSelfSigned: true, Leaf: nil}
	scanID := uuid.NewV5(uuid.Nil, "certsigtest")
	matched, err := MatchAndPersistCertificateSignatures(context.Background(), fs, scanID, "example.com:443", ca)
	if err != nil {
		t.Fatalf("cert match failed: %v", err)
	}
	if matched != 1 {
		t.Fatalf("expected 1 matched signature, got %d", matched)
	}
	if len(fs.captured) != 1 {
		t.Fatalf("expected detection to be persisted, none captured")
	}
}

// helper header analysis without HSTS
func EndpointHeaderAnalysisForTest() endpoint.HeaderAnalysis {
	return endpoint.HeaderAnalysis{
		Headers:    map[string][]string{"Content-Security-Policy": {"default-src 'self'"}},
		AnalyzedAt: time.Now().UTC(),
	}
}
