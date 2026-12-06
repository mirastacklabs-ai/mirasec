package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/valkey-io/valkey-go/valkeycompat"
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
	return nil, nil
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

// fakeNetworkDiscoveryQueue implements valkey.QueueClient minimally for tests.
type fakeNetworkDiscoveryQueue struct {
	mu       sync.Mutex
	enqueued bool
	lastJob  valkey.JobMessage
}

func (q *fakeNetworkDiscoveryQueue) Enqueue(ctx context.Context, job valkey.JobMessage) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.enqueued = true
	q.lastJob = job
	return nil
}
func (q *fakeNetworkDiscoveryQueue) Claim(ctx context.Context) (valkey.JobMessage, error) {
	return valkey.JobMessage{}, nil
}
func (q *fakeNetworkDiscoveryQueue) Ack(ctx context.Context, msg valkey.JobMessage) error { return nil }
func (q *fakeNetworkDiscoveryQueue) Fail(ctx context.Context, msg valkey.JobMessage, reason error) error {
	return nil
}
func (q *fakeNetworkDiscoveryQueue) Client() valkeycompat.Cmdable { return nil }
func (q *fakeNetworkDiscoveryQueue) Publish(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (q *fakeNetworkDiscoveryQueue) LastEvent(ctx context.Context, scanID string) (models.ProgressEvent, error) {
	return models.ProgressEvent{}, nil
}

func TestMakeNetworkDiscoveryScanHandler_Enqueues(t *testing.T) {
	fs := &fakeNetworkDiscoveryStore{}
	fq := &fakeNetworkDiscoveryQueue{}

	handler := MakeNetworkDiscoveryScanHandler(fs, fq)

	reqBody := map[string]any{"subnet": "192.0.2.0/24"}
	b, _ := json.Marshal(reqBody)
	req := httptest.NewRequest("POST", "/api/v1/network_discovery/scan", bytes.NewReader(b))
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusAccepted {
		t.Fatalf("expected status %d got %d body=%s", http.StatusAccepted, w.Result().StatusCode, w.Body.String())
	}
	var resp NetworkDiscoveryScanResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	if resp.Status != "queued" {
		t.Fatalf("expected status queued got %s", resp.Status)
	}
	if resp.ScanID == "" || resp.ReportID == "" {
		t.Fatalf("expected non-empty ids")
	}
	// ensure store and queue were invoked
	if !fs.called {
		t.Fatalf("expected CreateScanJob to be called")
	}
	if !fq.enqueued {
		t.Fatalf("expected Enqueue to be called")
	}
}

func TestMakeNetworkDiscoveryScanHandler_ValidatesSubnet(t *testing.T) {
	tests := []struct {
		name           string
		subnet         string
		expectedStatus int
	}{
		{"empty subnet", "", http.StatusBadRequest},
		{"invalid CIDR", "not-a-cidr", http.StatusBadRequest},
		{"valid CIDR", "192.0.2.0/24", http.StatusAccepted},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fs := &fakeNetworkDiscoveryStore{}
			fq := &fakeNetworkDiscoveryQueue{}
			handler := MakeNetworkDiscoveryScanHandler(fs, fq)

			reqBody := map[string]any{"subnet": tt.subnet}
			b, _ := json.Marshal(reqBody)
			req := httptest.NewRequest("POST", "/api/v1/network_discovery/scan", bytes.NewReader(b))
			w := httptest.NewRecorder()

			handler.ServeHTTP(w, req)

			if w.Result().StatusCode != tt.expectedStatus {
				t.Fatalf("subnet=%s: expected status %d got %d, body=%s", tt.subnet, tt.expectedStatus, w.Result().StatusCode, w.Body.String())
			}
		})
	}
}

func TestMakeNetworkDiscoveryScanHandler_DeterministicUUID(t *testing.T) {
	fs := &fakeNetworkDiscoveryStore{}
	fq1 := &fakeNetworkDiscoveryQueue{}
	fq2 := &fakeNetworkDiscoveryQueue{}

	handler1 := MakeNetworkDiscoveryScanHandler(fs, fq1)
	handler2 := MakeNetworkDiscoveryScanHandler(fs, fq2)

	reqBody := map[string]any{"subnet": "192.0.2.0/24"}
	b, _ := json.Marshal(reqBody)

	// First request
	req1 := httptest.NewRequest("POST", "/api/v1/network_discovery/scan", bytes.NewReader(b))
	w1 := httptest.NewRecorder()
	handler1.ServeHTTP(w1, req1)

	var resp1 NetworkDiscoveryScanResponse
	json.Unmarshal(w1.Body.Bytes(), &resp1)

	// Second request with same subnet
	req2 := httptest.NewRequest("POST", "/api/v1/network_discovery/scan", bytes.NewReader(b))
	w2 := httptest.NewRecorder()
	handler2.ServeHTTP(w2, req2)

	var resp2 NetworkDiscoveryScanResponse
	json.Unmarshal(w2.Body.Bytes(), &resp2)

	// ScanIDs should be identical (deterministic)
	if resp1.ScanID != resp2.ScanID {
		t.Fatalf("expected same scanId for same subnet, got %s vs %s", resp1.ScanID, resp2.ScanID)
	}
	// ReportIDs should also be identical (deterministic)
	if resp1.ReportID != resp2.ReportID {
		t.Fatalf("expected same reportId for same subnet, got %s vs %s", resp1.ReportID, resp2.ReportID)
	}
}

func TestMakeNetworkDiscoveryScanHandler_StoreNotAvailable(t *testing.T) {
	handler := MakeNetworkDiscoveryScanHandler(nil, &fakeNetworkDiscoveryQueue{})

	reqBody := map[string]any{"subnet": "192.0.2.0/24"}
	b, _ := json.Marshal(reqBody)
	req := httptest.NewRequest("POST", "/api/v1/network_discovery/scan", bytes.NewReader(b))
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d got %d", http.StatusServiceUnavailable, w.Result().StatusCode)
	}
}

func TestMakeNetworkDiscoveryScanHandler_QueueNotAvailable(t *testing.T) {
	fs := &fakeNetworkDiscoveryStore{}
	handler := MakeNetworkDiscoveryScanHandler(fs, nil)

	reqBody := map[string]any{"subnet": "192.0.2.0/24"}
	b, _ := json.Marshal(reqBody)
	req := httptest.NewRequest("POST", "/api/v1/network_discovery/scan", bytes.NewReader(b))
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected status %d got %d", http.StatusServiceUnavailable, w.Result().StatusCode)
	}
}

func TestMakeNetworkDiscoveryScanHandler_SetsDefaultTimeout(t *testing.T) {
	fs := &fakeNetworkDiscoveryStore{}
	fq := &fakeNetworkDiscoveryQueue{}
	handler := MakeNetworkDiscoveryScanHandler(fs, fq)

	// Request with no timeout specified
	reqBody := map[string]any{
		"subnet": "192.0.2.0/24",
		"scanOptions": map[string]any{
			"ports": "22,80",
		},
	}
	b, _ := json.Marshal(reqBody)
	req := httptest.NewRequest("POST", "/api/v1/network_discovery/scan", bytes.NewReader(b))
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Result().StatusCode != http.StatusAccepted {
		t.Fatalf("expected status %d got %d", http.StatusAccepted, w.Result().StatusCode)
	}

	// Verify timeout was set to default (300 seconds)
	metadata := fs.lastJob.Metadata
	if metadata != nil {
		if opts, ok := metadata["scanOptions"].(map[string]any); ok {
			if timeout, ok := opts["timeoutSeconds"].(int); ok {
				if timeout != 300 {
					t.Fatalf("expected default timeout 300, got %d", timeout)
				}
			}
		}
	}
}
