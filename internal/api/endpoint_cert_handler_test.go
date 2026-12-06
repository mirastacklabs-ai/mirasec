package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// fake store implementing ListCryptoAssets
type fakeCertStore struct {
	assets []models.CryptoAsset
}

// implement rest of store.Store methods as no-ops to satisfy interface
func (f *fakeCertStore) EnsureSchema(ctx context.Context) error                      { return nil }
func (f *fakeCertStore) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (f *fakeCertStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeCertStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeCertStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (f *fakeCertStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeCertStore) StoreDetection(ctx context.Context, detection models.Detection) error {
	return nil
}
func (f *fakeCertStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (f *fakeCertStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeCertStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeCertStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeCertStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (f *fakeCertStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (f *fakeCertStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (f *fakeCertStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (f *fakeCertStore) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (f *fakeCertStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (f *fakeCertStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (f *fakeCertStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeCertStore) CreateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeCertStore) UpdateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeCertStore) DeleteSignature(ctx context.Context, id string) error         { return nil }
func (f *fakeCertStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeCertStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeCertStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeCertStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return f.assets, nil
}

// GetEndpointScanReport stub for tests
func (f *fakeCertStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeCertStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (f *fakeCertStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (f *fakeCertStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeCertStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeCertStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for cert handler tests
func (f *fakeCertStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeCertStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeCertStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeCertStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestMakeEndpointCertificatesHandler_ReturnsCertificates(t *testing.T) {
	scanID := uuid.NewV5(uuid.Nil, "test-scan")

	// Use structured DN map for issuer and subject with human-readable field names
	issuerDN := map[string]any{
		"commonName":   "ACME CA",
		"organization": "ACME Corp",
		"country":      "US",
	}
	subjectDN := map[string]any{
		"commonName":   "example.com",
		"organization": "Example Inc",
		"country":      "US",
	}

	asset := models.CryptoAsset{
		ID:        uuid.NewV5(uuid.Nil, "cert1"),
		ScanID:    scanID,
		AssetType: "certificate-signature",
		Metadata: map[string]any{
			"issuer":             issuerDN,
			"subject":            subjectDN,
			"validFrom":          time.Now().Add(-24 * time.Hour),
			"validUntil":         time.Now().Add(365 * 24 * time.Hour),
			"isSelfSigned":       false,
			"validChain":         true,
			"fingerprint":        "abcd1234",
			"publicKeyAlgorithm": "RSA",
			"signatureAlgorithm": "SHA256-RSA",
		},
	}
	fs := &fakeCertStore{assets: []models.CryptoAsset{asset}}
	h := MakeEndpointCertificatesHandler(fs)
	req := httptest.NewRequest("GET", "/api/v1/scan/endpoint/"+scanID.String()+"/certificates", nil)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != 200 {
		t.Fatalf("expected 200 got %d body=%s", rw.Code, rw.Body.String())
	}
	var resp map[string][]models.CertificateSummary
	if err := json.NewDecoder(rw.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp["certificates"]) != 1 {
		t.Fatalf("expected 1 certificate, got %d", len(resp["certificates"]))
	}

	// Check that issuer is a structured map with human-readable field names
	issuerMap, ok := resp["certificates"][0].Issuer.(map[string]any)
	if !ok {
		t.Fatalf("expected issuer to be a map, got %T", resp["certificates"][0].Issuer)
	}
	if issuerMap["commonName"] != "ACME CA" {
		t.Fatalf("unexpected issuer commonName: %v", issuerMap["commonName"])
	}

	// Check fingerprint is populated
	if resp["certificates"][0].Fingerprint != "abcd1234" {
		t.Fatalf("unexpected fingerprint: %s", resp["certificates"][0].Fingerprint)
	}
}
