package endpoint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// minimal fake store capturing StoreDetection calls
type fakeHeaderStore struct {
	captured []models.Detection
}

func (f *fakeHeaderStore) EnsureSchema(ctx context.Context) error                      { return nil }
func (f *fakeHeaderStore) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (f *fakeHeaderStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeHeaderStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeHeaderStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (f *fakeHeaderStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeHeaderStore) StoreDetection(ctx context.Context, detection models.Detection) error {
	f.captured = append(f.captured, detection)
	return nil
}
func (f *fakeHeaderStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (f *fakeHeaderStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeHeaderStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeHeaderStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (f *fakeHeaderStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeHeaderStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeHeaderStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (f *fakeHeaderStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (f *fakeHeaderStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeHeaderStore) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (f *fakeHeaderStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (f *fakeHeaderStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (f *fakeHeaderStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (f *fakeHeaderStore) CreateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeHeaderStore) UpdateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeHeaderStore) DeleteSignature(ctx context.Context, id string) error         { return nil }
func (f *fakeHeaderStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeHeaderStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeHeaderStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// GetEndpointScanReport stub for tests
func (f *fakeHeaderStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}

// CreateEndpointScanReport stub for tests
func (f *fakeHeaderStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}

// ListEndpointScanReports stub for tests
func (f *fakeHeaderStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (f *fakeHeaderStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeHeaderStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeHeaderStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for endpoint header tests
func (f *fakeHeaderStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeHeaderStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeHeaderStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeHeaderStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestAnalyzeHeadersAndStore(t *testing.T) {
	// Setup a test server that returns a few headers and a cookie
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self';")
		w.Header().Set("Referrer-Policy", "no-referrer")
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "abc", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	storeFake := &fakeHeaderStore{}
	det := NewEndpointDetector(storeFake)
	scanID := uuid.NewV5(uuid.Nil, "hdr-scan")

	// replace httpGet to call the test server url
	// We can call CollectAndStoreHeaders with the server's listener address
	addr := srv.Listener.Addr().String()
	// server is HTTPS so endpoint is addr
	analysis, err := det.CollectAndStoreHeaders(context.Background(), scanID, addr, 2*time.Second)
	if err != nil {
		t.Fatalf("CollectAndStoreHeaders failed: %v", err)
	}
	// Verify analysis includes expected headers
	if _, ok := analysis.Headers["Strict-Transport-Security"]; !ok {
		t.Fatalf("expected Strict-Transport-Security present in analysis headers")
	}
	if len(storeFake.captured) == 0 {
		t.Fatalf("expected StoreDetection to be called, none captured")
	}
	found := false
	for _, d := range storeFake.captured {
		if d.DetectorName == "endpoint-headers" {
			found = true
			// verify metadata contains analysis
			if _, ok := d.Metadata["analysis"]; !ok {
				t.Fatalf("expected detection.Metadata.analysis present")
			}
		}
	}
	if !found {
		t.Fatalf("expected a headers detection to be persisted")
	}
}
