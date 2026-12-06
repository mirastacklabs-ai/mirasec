package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// fakeNetworkDiscoveryStore implements store.Store with minimal behavior for testing the handlers.
type fakeNetworkDiscoveryStore struct {
	mu      sync.Mutex
	called  bool
	lastJob models.ScanJob
}

func (f *fakeNetworkDiscoveryStore) EnsureSchema(ctx context.Context) error { return nil }
func (f *fakeNetworkDiscoveryStore) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.called = true
	f.lastJob = job
	return nil
}
func (f *fakeNetworkDiscoveryStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) StoreDetection(ctx context.Context, detection models.Detection) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) CreateQuantumFinding(ctx context.Context, fnd models.QuantumFinding) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) CreateSignature(ctx context.Context, sig store.Signature) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) UpdateSignature(ctx context.Context, sig store.Signature) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) DeleteSignature(ctx context.Context, id string) error { return nil }
func (f *fakeNetworkDiscoveryStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeNetworkDiscoveryStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID uuid.UUID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return []string{"r1"}, nil
}
func (f *fakeNetworkDiscoveryStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for handler tests
func (f *fakeNetworkDiscoveryStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeNetworkDiscoveryStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestMakeNetworkDiscoveryListHandler_ReturnsReports(t *testing.T) {
	h := MakeNetworkDiscoveryListHandler(&fakeNetworkDiscoveryStore{})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/network_discovery/list", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"r1"`) {
		t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
	}
}
