package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/cache/valkeycache"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/valkey-io/valkey-go/valkeycompat"
)

type fakeEngine struct{ called bool }

func (f *fakeEngine) Name() string                    { return "fake" }
func (f *fakeEngine) Start(ctx context.Context) error { return nil }
func (f *fakeEngine) Stop(ctx context.Context) error  { return nil }
func (f *fakeEngine) ProcessScan(ctx context.Context, input any) (string, error) {
	f.called = true
	return "id", nil
}

// Basic smoke test ensuring the scan endpoint accepts a request and returns 200.
func TestMakeScanHandler_Smoke(t *testing.T) {
	eng := &fakeEngine{}
	pm := scan.NewProcessManager(eng, nil, nil, nil, nil)
	pm.Start(context.Background())
	defer func() { _ = pm.Stop(context.Background()) }()

	body := []byte(`{"gitUrl":"https://example.com/repo.git","projectIdentifier":"proj123"}`)
	req := httptest.NewRequest("POST", "/api/v1/scan", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h := MakeScanHandler(pm)
	h.ServeHTTP(w, req)
	resp := w.Result()
	bodyResp, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 got %d", resp.StatusCode)
	}
	var payload map[string]string
	if err := json.Unmarshal(bodyResp, &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	if payload["scanId"] == "" {
		t.Fatalf("expected scanId in response")
	}
	if payload["projectIdentifier"] != "proj123" {
		t.Fatalf("expected projectIdentifier in response to be proj123, got %v", payload["projectIdentifier"])
	}
}

func TestMakeCBOMHandler_StagesThenPersists(t *testing.T) {
	store := &fakeStore{}
	cache := &fakeCache{}
	h := MakeCBOMHandler(store, cache)
	body := []byte(`{"components":[{"name":"lib"}],"specVersion":"1.6"}`)
	req := httptest.NewRequest("POST", "/api/v1/sourcecode-cbom/project123", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	if payload["cbomId"] == "" || payload["bomHash"] == "" {
		t.Fatalf("response missing identifiers: %v", payload)
	}
	if !store.persisted {
		t.Fatalf("store.StoreCBOM was not called")
	}
	if store.LastStoredEnvelope == nil || store.LastStoredEnvelope.ProjectIdentifier != "project123" {
		t.Fatalf("expected persisted envelope to include projectIdentifier 'project123', got %+v", store.LastStoredEnvelope)
	}
	if !cache.stagedCalled || !cache.releasedCalled {
		t.Fatalf("cache lifecycle not executed: staged=%v released=%v", cache.stagedCalled, cache.releasedCalled)
	}
}

// Ensure missing projectIdentifier returns 400
func TestMakeScanHandler_MissingProjectIdentifier(t *testing.T) {
	eng := &fakeEngine{}
	pm := scan.NewProcessManager(eng, nil, nil, nil, nil)
	pm.Start(context.Background())
	defer func() { _ = pm.Stop(context.Background()) }()

	body := []byte(`{"gitUrl":"https://example.com/repo.git"}`)
	req := httptest.NewRequest("POST", "/api/v1/scan", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h := MakeScanHandler(pm)
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 got %d", w.Result().StatusCode)
	}
}

type fakeStore struct {
	persisted bool
	// optional function hooks for tests
	GetCBOMFunc           func(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error)
	GetCBOMByObjectIDFunc func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error)
	GetScanJobFunc        func(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error)
	ListEventsFunc        func(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error)
	// record last stored envelope for assertions
	LastStoredEnvelope *models.CBOMEnvelope
	// record UpdateScanMetadata args
	LastUpdatedScanID   uuid.UUID
	LastUpdatedMetadata map[string]any
	// optional function hook for ListCBOMs
	ListCBOMsFunc    func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error)
	ListScanJobsFunc func(ctx context.Context, limit, offset int) ([]models.ScanJob, error)
	// hook for TLS vulnerabilities (useful for inferred endpoint lists)
	ListTLSVulnFunc func(ctx context.Context, scanID uuid.UUID, limit, offset int) ([]models.TLSVulnerability, error)
}

func (f *fakeStore) EnsureSchema(ctx context.Context) error                      { return nil }
func (f *fakeStore) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (f *fakeStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error { return nil }

func (f *fakeStore) StoreDetection(ctx context.Context, detection models.Detection) error { return nil }
func (f *fakeStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	f.persisted = true
	// capture a copy for tests
	e := envelope
	f.LastStoredEnvelope = &e
	return nil
}
func (f *fakeStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	if f.GetCBOMFunc != nil {
		return f.GetCBOMFunc(ctx, scanID)
	}
	return nil, nil
}

func (f *fakeStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	f.LastUpdatedScanID = scanID
	f.LastUpdatedMetadata = metadata
	return nil
}
func (f *fakeStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	if f.GetScanJobFunc != nil {
		return f.GetScanJobFunc(ctx, scanID)
	}
	// Default stub ScanJob for testing handler merging
	return &models.ScanJob{
		ID:                scanID,
		GitURL:            "https://example.com/repo.git",
		ProjectIdentifier: "proj",
		Branch:            "main",
		Revision:          "HEAD",
		Status:            "queued",
		CreatedAt:         time.Now().UTC(),
	}, nil
}
func (f *fakeStore) ListCBOMs(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
	if f.ListCBOMsFunc != nil {
		return f.ListCBOMsFunc(ctx, limit, offset)
	}
	return nil, nil
}

func (f *fakeStore) ListScanJobs(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
	if f.ListScanJobsFunc != nil {
		return f.ListScanJobsFunc(ctx, limit, offset)
	}
	return nil, nil
}
func (f *fakeStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	if f.ListEventsFunc != nil {
		return f.ListEventsFunc(ctx, scanID, limit)
	}
	return nil, nil
}
func (f *fakeStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	if f.GetCBOMByObjectIDFunc != nil {
		return f.GetCBOMByObjectIDFunc(ctx, id)
	}
	return nil, nil
}
func (f *fakeStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	// return a simple CBOMEnvelope for testing
	env := models.CBOMEnvelope{
		ID:                uuid.NewV5(models.NamespaceUUID, "cbom-test"),
		ScanID:            uuid.NewV5(models.NamespaceUUID, "scan-test"),
		ProjectIdentifier: "proj",
		GeneratedAt:       time.Now().UTC(),
		BomHash:           "hash",
		GitURL:            gitUrl,
		Metadata:          map[string]any{"gitUrl": gitUrl},
	}
	return []models.CBOMEnvelope{env}, nil
}

// Signature methods (no-op for tests)
func (f *fakeStore) CreateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStore) UpdateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStore) DeleteSignature(ctx context.Context, id string) error         { return nil }
func (f *fakeStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// GetEndpointScanReport stub for tests
func (f *fakeStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (f *fakeStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (f *fakeStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Crypto / Quantum stubs
func (f *fakeStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error { return nil }
func (f *fakeStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (f *fakeStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	if f.ListTLSVulnFunc != nil {
		return f.ListTLSVulnFunc(ctx, scanID, limit, offset)
	}
	return nil, nil
}
func (f *fakeStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeStore) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (f *fakeStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}

// Network discovery ingestion no-ops for handlers tests
func (f *fakeStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

// fakeQueue implements valkey.QueueClient for tests
type fakeQueue struct{}

func (f *fakeQueue) Enqueue(ctx context.Context, job valkey.JobMessage) error { return nil }
func (f *fakeQueue) Claim(ctx context.Context) (valkey.JobMessage, error) {
	return valkey.JobMessage{}, nil
}
func (f *fakeQueue) Ack(ctx context.Context, msg valkey.JobMessage) error                { return nil }
func (f *fakeQueue) Fail(ctx context.Context, msg valkey.JobMessage, reason error) error { return nil }
func (f *fakeQueue) Client() valkeycompat.Cmdable                                        { return nil }
func (f *fakeQueue) Publish(ctx context.Context, event models.ProgressEvent) error       { return nil }
func (f *fakeQueue) LastEvent(ctx context.Context, scanID string) (models.ProgressEvent, error) {
	id := uuid.NewV5(models.NamespaceUUID, "test-event")
	st := time.Now().UTC()
	ft := st.Add(5 * time.Second)
	ev := models.ProgressEvent{
		ID:        id,
		ScanID:    uuid.NewV5(models.NamespaceUUID, scanID),
		Timestamp: st,
		Type:      "STATUS",
		Payload: map[string]any{
			"status":     "completed",
			"startedAt":  st.Format(time.RFC3339),
			"finishedAt": ft.Format(time.RFC3339),
		},
	}
	return ev, nil
}

type fakeCache struct {
	stagedCalled   bool
	releasedCalled bool
}

func (f *fakeCache) Stage(ctx context.Context, project string, payload valkeycache.StagedCBOM) error {
	f.stagedCalled = true
	return nil
}
func (f *fakeCache) Release(ctx context.Context, project string) error {
	f.releasedCalled = true
	return nil
}

// implement StageFileLanguages for compatibility with the updated CacheClient
func (f *fakeCache) StageFileLanguages(ctx context.Context, project string, mapping map[string]string) error {
	// no-op for tests
	return nil
}

// Implement endpoint cache helpers for compatibility with updated CacheClient
func (f *fakeCache) SetEndpointScan(ctx context.Context, endpoint string, payload valkeycache.EndpointScan) error {
	return nil
}
func (f *fakeCache) GetEndpointScan(ctx context.Context, endpoint string) (valkeycache.EndpointScan, bool, error) {
	return valkeycache.EndpointScan{}, false, nil
}

func TestMakeScanStatusHandler_UsesValkey(t *testing.T) {
	store := &fakeStore{}
	fq := &fakeQueue{}
	// create a deterministic scan id
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	req := httptest.NewRequest("GET", "/api/v1/scan/"+scanID.String(), nil)
	w := httptest.NewRecorder()
	h := MakeScanStatusHandler(store, fq)
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var job models.ScanJob
	if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	if job.Status != "completed" {
		t.Fatalf("expected status from valkey 'completed', got '%s'", job.Status)
	}
	if job.StartedAt == nil || job.FinishedAt == nil {
		t.Fatalf("expected startedAt/finishedAt from valkey, got started=%v finished=%v", job.StartedAt, job.FinishedAt)
	}
	if job.ProjectIdentifier != "proj" {
		t.Fatalf("expected projectIdentifier to be preserved from store, got %v", job.ProjectIdentifier)
	}
}

func TestMakeScanStatusHandler_ReconstructedIncludesProjectIdentifier(t *testing.T) {
	store := &fakeStore{}
	// Simulate GetScanJob returning nil, but events include projectIdentifier
	store.GetScanJobFunc = func(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) { return nil, nil }
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	st := time.Now().UTC()
	ev := models.ProgressEvent{
		ID:        uuid.NewV5(models.NamespaceUUID, "event-test"),
		ScanID:    scanID,
		Timestamp: st,
		Type:      "STATUS",
		Payload: map[string]any{
			"status":            "pending",
			"projectIdentifier": "reconstructed-proj",
		},
	}
	store.ListEventsFunc = func(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
		return []models.ProgressEvent{ev}, nil
	}
	req := httptest.NewRequest("GET", "/api/v1/scan/"+scanID.String(), nil)
	w := httptest.NewRecorder()
	h := MakeScanStatusHandler(store, nil)
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var job models.ScanJob
	if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	if job.ProjectIdentifier != "reconstructed-proj" {
		t.Fatalf("expected reconstructed projectIdentifier, got %v", job.ProjectIdentifier)
	}
}

func TestMakeCBOMDetailHandler_Behavior(t *testing.T) {
	// prepare deterministic ids and sample envelope
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	cbomID := models.NewCBOMID("project123", "bomhash")
	sample := &models.CBOMEnvelope{
		ID:                cbomID,
		ScanID:            scanID,
		ProjectIdentifier: "project123",
		GitURL:            "https://example.com/repo.git",
		GeneratedAt:       time.Now().UTC(),
		CycloneDX:         map[string]any{"specVersion": "1.6"},
		BomHash:           "bomhash",
	}

	// fake store that allows configuring responses
	fs := &fakeStore{}
	// Case A: GetCBOM returns the envelope when given scanID
	fs.GetCBOMFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) { // nolint:govet
		if id == scanID {
			return sample, nil
		}
		return nil, nil
	}

	h := MakeCBOMDetailHandler(fs)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/"+scanID.String(), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	if w.Header().Get("Deprecation") != "true" {
		t.Fatalf("expected Deprecation header to be set")
	}

	var got models.CBOMEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	if got.ID != sample.ID {
		t.Fatalf("expected cbom id %s, got %s", sample.ID.String(), got.ID.String())
	}

	// Case B: GetCBOM returns nil, but GetCBOMByObjectID returns it
	fs2 := &fakeStore{}
	fs2.GetCBOMFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) { return nil, nil } // nolint:govet
	fs2.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {         // nolint:govet
		if id == cbomID {
			return sample, nil
		}
		return nil, nil
	}
	h2 := MakeCBOMDetailHandler(fs2)
	req2 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/"+cbomID.String(), nil)
	w2 := httptest.NewRecorder()
	h2.ServeHTTP(w2, req2)
	if w2.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for object id fallback, got %d", w2.Result().StatusCode)
	}

	// Case C: Invalid UUID -> 400
	req3 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/not-a-uuid", nil)
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req3)
	if w3.Result().StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid id, got %d", w3.Result().StatusCode)
	}

	// Case D: store is nil -> 503
	h4 := MakeCBOMDetailHandler(nil)
	req4 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/"+scanID.String(), nil)
	w4 := httptest.NewRecorder()
	h4.ServeHTTP(w4, req4)
	if w4.Result().StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when store is nil, got %d", w4.Result().StatusCode)
	}

	// Case E: store returns an error on GetCBOM -> 500
	fs3 := &fakeStore{}
	fs3.GetCBOMFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) { return nil, fmt.Errorf("boom") } // nolint:govet
	h5 := MakeCBOMDetailHandler(fs3)
	req5 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/"+scanID.String(), nil)
	w5 := httptest.NewRecorder()
	h5.ServeHTTP(w5, req5)
	if w5.Result().StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 when store errors, got %d", w5.Result().StatusCode)
	}
}

func TestMakeCBOMByObjectIDHandler_Behavior(t *testing.T) {
	// prepare deterministic id and sample envelope
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	cbomID := models.NewCBOMID("project123", "bomhash")
	sample := &models.CBOMEnvelope{
		ID:                cbomID,
		ScanID:            scanID,
		ProjectIdentifier: "project123",
		GitURL:            "https://example.com/repo.git",
		GeneratedAt:       time.Now().UTC(),
		CycloneDX:         map[string]any{"specVersion": "1.6"},
		BomHash:           "bomhash",
	}

	// Case A: successful object-id lookup
	fs := &fakeStore{}
	fs.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
		if id == cbomID {
			return sample, nil
		}
		return nil, nil
	}
	h := MakeCBOMByObjectIDHandler(fs)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/id/"+cbomID.String(), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var got models.CBOMEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	if got.ID != sample.ID {
		t.Fatalf("expected cbom id %s, got %s", sample.ID.String(), got.ID.String())
	}

	// Case B: not found
	fs2 := &fakeStore{}
	fs2.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) { return nil, nil }
	h2 := MakeCBOMByObjectIDHandler(fs2)
	req2 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/id/"+cbomID.String(), nil)
	w2 := httptest.NewRecorder()
	h2.ServeHTTP(w2, req2)
	if w2.Result().StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for not found, got %d", w2.Result().StatusCode)
	}

	// Case C: invalid UUID -> 400
	req3 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/id/not-a-uuid", nil)
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req3)
	if w3.Result().StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid id, got %d", w3.Result().StatusCode)
	}

	// Case D: store is nil -> 503
	h4 := MakeCBOMByObjectIDHandler(nil)
	req4 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/id/"+cbomID.String(), nil)
	w4 := httptest.NewRecorder()
	h4.ServeHTTP(w4, req4)
	if w4.Result().StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when store is nil, got %d", w4.Result().StatusCode)
	}

	// Case E: store returns an error -> 500
	fs3 := &fakeStore{}
	fs3.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) { return nil, fmt.Errorf("boom") }
	h5 := MakeCBOMByObjectIDHandler(fs3)
	req5 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/id/"+cbomID.String(), nil)
	w5 := httptest.NewRecorder()
	h5.ServeHTTP(w5, req5)
	if w5.Result().StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 when store errors, got %d", w5.Result().StatusCode)
	}
}

func TestMakeCBOMHandler_ReturnsEnvelopeID(t *testing.T) {
	store := &fakeStore{}
	cache := &fakeCache{}
	h := MakeCBOMHandler(store, cache)

	body := []byte(`{"components":[{"name":"lib"}],"specVersion":"1.6"}`)
	req := httptest.NewRequest("POST", "/api/v1/sourcecode-cbom/project123", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response: %v", err)
	}
	cbomId := payload["cbomId"]
	if cbomId == "" {
		t.Fatalf("expected cbomId in response")
	}
	if store.LastStoredEnvelope == nil {
		t.Fatalf("expected envelope to be stored")
	}
	if store.LastStoredEnvelope.ID.String() != cbomId {
		t.Fatalf("expected cbomId %s to match stored envelope id %s", cbomId, store.LastStoredEnvelope.ID.String())
	}

	// verify metadata was updated with both keys
	if store.LastUpdatedMetadata == nil {
		t.Fatalf("expected scan metadata to be updated")
	}
	if store.LastUpdatedMetadata["cbomObjectId"] != cbomId && store.LastUpdatedMetadata["cbomId"] != cbomId {
		t.Fatalf("expected metadata to contain cbom id, got %v", store.LastUpdatedMetadata)
	}

	// Confirm that the object-id retrieval returns the same id
	store.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
		if store.LastStoredEnvelope != nil && id == store.LastStoredEnvelope.ID {
			return store.LastStoredEnvelope, nil
		}
		return nil, nil
	}
	h2 := MakeCBOMByObjectIDHandler(store)
	req2 := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/id/"+cbomId, nil)
	w2 := httptest.NewRecorder()
	h2.ServeHTTP(w2, req2)
	if w2.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for object id retrieval, got %d", w2.Result().StatusCode)
	}
	var got models.CBOMEnvelope
	if err := json.Unmarshal(w2.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid response body: %v", err)
	}
	if got.ID.String() != cbomId {
		t.Fatalf("expected retrieved envelope id %s to equal cbomId %s", got.ID.String(), cbomId)
	}
}

func TestMakeCBOMSearchByGitURLHandler_ReturnsResults(t *testing.T) {
	store := &fakeStore{}
	h := MakeCBOMSearchByGitURLHandler(store)
	payload := []byte(`{"gitUrl":"https://example.com/repo.git"}`)
	req := httptest.NewRequest("POST", "/api/v1/sourcecode-cbom/search", bytes.NewReader(payload))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var res []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("expected 1 result, got %d", len(res))
	}
	if res[0]["gitUrl"] != "https://example.com/repo.git" {
		t.Fatalf("unexpected gitUrl returned: %v", res[0]["gitUrl"])
	}
	// check generatedAt is present and parseable
	if ga, ok := res[0]["generatedAt"].(string); !ok || ga == "" {
		t.Fatalf("generatedAt missing or empty: %v", res[0]["generatedAt"])
	} else {
		if _, err := time.Parse(time.RFC3339, ga); err != nil {
			t.Fatalf("generatedAt not RFC3339: %v", ga)
		}
	}
	// ensure only keys we expect are present
	for k := range res[0] {
		switch k {
		case "id", "scanId", "projectIdentifier", "gitUrl", "generatedAt", "scanType":
			// allowed
		default:
			t.Fatalf("unexpected key in response: %s", k)
		}
	}
}

func TestMakeListCBOMsHandler_ReturnsPaginatedResults(t *testing.T) {
	// prepare a deterministic envelope
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	cbomID := models.NewCBOMID("project123", "bomhash")
	sample := models.CBOMEnvelope{
		ID:                cbomID,
		ScanID:            scanID,
		ProjectIdentifier: "project123",
		GitURL:            "https://example.com/repo.git",
		GeneratedAt:       time.Now().UTC(),
	}

	store := &fakeStore{}
	store.ListCBOMsFunc = func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
		return []models.CBOMEnvelope{sample}, nil
	}
	h := MakeListCBOMsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/list?limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	cboms, ok := payload["cboms"].([]any)
	if !ok || len(cboms) != 1 {
		t.Fatalf("expected 1 cbom in response, got %v", payload["cboms"])
	}
	item, ok := cboms[0].(map[string]any)
	if !ok {
		t.Fatalf("expected cbom object, got %T", cboms[0])
	}
	if item["projectIdentifier"] != "project123" {
		t.Fatalf("unexpected projectIdentifier: %v", item["projectIdentifier"])
	}
	if item["gitUrl"] != "https://example.com/repo.git" {
		t.Fatalf("unexpected gitUrl: %v", item["gitUrl"])
	}
	// scanType should be sourceCode when gitUrl present
	if item["scanType"] != "sourceCode" {
		t.Fatalf("unexpected scanType: %v", item["scanType"])
	}
	// check generatedAt exists and parseable
	if ga, ok := item["generatedAt"].(string); !ok || ga == "" {
		t.Fatalf("generatedAt missing or empty: %v", item["generatedAt"])
	} else {
		if _, err := time.Parse(time.RFC3339, ga); err != nil {
			t.Fatalf("generatedAt not RFC3339: %v", ga)
		}
	}
	// check pagination metadata
	if int(payload["limit"].(float64)) != 10 {
		t.Fatalf("unexpected limit: %v", payload["limit"])
	}
	if int(payload["offset"].(float64)) != 0 {
		t.Fatalf("unexpected offset: %v", payload["offset"])
	}
	if int(payload["count"].(float64)) != 1 {
		t.Fatalf("unexpected count: %v", payload["count"])
	}
	// ensure only expected keys on cbom item
	for k := range item {
		switch k {
		case "id", "scanId", "projectIdentifier", "gitUrl", "generatedAt", "scanType":
		default:
			t.Fatalf("unexpected key in cbom item: %s", k)
		}
	}

}

func TestMakeListCBOMsHandler_IncludesOngoingScans(t *testing.T) {
	// prepare an ongoing scan job (no CBOM produced yet)
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	job := models.ScanJob{
		ID:                scanID,
		ProjectIdentifier: "project123",
		GitURL:            "https://example.com/repo.git",
		Status:            "queued",
		CreatedAt:         time.Now().UTC(),
	}

	store := &fakeStore{}
	store.ListCBOMsFunc = func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
		return []models.CBOMEnvelope{}, nil
	}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{job}, nil
	}
	h := MakeListCBOMsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/list?includeOngoing=true&limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	cboms, ok := payload["cboms"].([]any)
	if !ok || len(cboms) != 1 {
		t.Fatalf("expected 1 entry in cboms, got %v", payload["cboms"])
	}
	item, ok := cboms[0].(map[string]any)
	if !ok {
		t.Fatalf("expected cbom object, got %T", cboms[0])
	}
	if item["projectIdentifier"] != "project123" {
		t.Fatalf("unexpected projectIdentifier: %v", item["projectIdentifier"])
	}
	if item["gitUrl"] != "https://example.com/repo.git" {
		t.Fatalf("unexpected gitUrl: %v", item["gitUrl"])
	}
	if item["status"] != "queued" {
		t.Fatalf("expected status 'queued', got %v", item["status"])
	}
	// generatedAt should be empty for ongoing scans
	if ga, ok := item["generatedAt"]; ok && ga != "" {
		t.Fatalf("expected empty generatedAt for ongoing scan, got %v", ga)
	}
	// scanType should be sourceCode for job with gitUrl
	if item["scanType"] != "sourceCode" {
		t.Fatalf("unexpected scanType for ongoing job: %v", item["scanType"])
	}
}

func TestMakeListCBOMsHandler_ExcludeOngoingByDefault(t *testing.T) {
	// prepare an ongoing scan job (no CBOM produced yet)
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	job := models.ScanJob{
		ID:                scanID,
		ProjectIdentifier: "project123",
		GitURL:            "https://example.com/repo.git",
		Status:            "queued",
		CreatedAt:         time.Now().UTC(),
	}

	store := &fakeStore{}
	store.ListCBOMsFunc = func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
		return []models.CBOMEnvelope{}, nil
	}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{job}, nil
	}
	h := MakeListCBOMsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/list?includeOngoing=false&limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	cboms, ok := payload["cboms"].([]any)
	if !ok {
		t.Fatalf("expected cboms array, got %T", payload["cboms"])
	}
	if len(cboms) != 0 {
		t.Fatalf("expected 0 cbom entries when includeOngoing=false, got %d", len(cboms))
	}
}

func TestMakeListCBOMsHandler_OngoingScanWithoutGitURL(t *testing.T) {
	// prepare an ongoing scan job with no gitUrl
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	job := models.ScanJob{
		ID:                scanID,
		ProjectIdentifier: "project123",
		GitURL:            "",
		Status:            "running",
		CreatedAt:         time.Now().UTC(),
	}

	store := &fakeStore{}
	store.ListCBOMsFunc = func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
		return []models.CBOMEnvelope{}, nil
	}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{job}, nil
	}
	h := MakeListCBOMsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/list?includeOngoing=true&limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	cboms, ok := payload["cboms"].([]any)
	if !ok || len(cboms) != 1 {
		t.Fatalf("expected 1 entry in cboms, got %v", payload["cboms"])
	}
	item, ok := cboms[0].(map[string]any)
	if !ok {
		t.Fatalf("expected cbom object, got %T", cboms[0])
	}
	if item["scanType"] != "endpoint" {
		t.Fatalf("expected scanType 'endpoint' for job without gitUrl, got %v", item["scanType"])
	}
}

func TestMakeListCBOMsHandler_CompletedJobWithFinishedAtExcluded(t *testing.T) {
	// Prepare a scan job that has a finishedAt timestamp but status still shows PENDING
	scanID := models.NewScanID("https://example.com/repo.git", "main", "HEAD")
	finished := time.Now().UTC()
	job := models.ScanJob{
		ID:                scanID,
		ProjectIdentifier: "project123",
		GitURL:            "",
		Status:            "PENDING",
		CreatedAt:         time.Now().UTC(),
		FinishedAt:        &finished,
	}

	store := &fakeStore{}
	store.ListCBOMsFunc = func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
		return []models.CBOMEnvelope{}, nil
	}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{job}, nil
	}
	h := MakeListCBOMsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/list?includeOngoing=true&limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	cboms, ok := payload["cboms"].([]any)
	if !ok {
		t.Fatalf("expected cboms array, got %T", payload["cboms"])
	}
	if len(cboms) != 0 {
		t.Fatalf("expected 0 cbom entries for finished job, got %d", len(cboms))
	}
}

func TestMakeListCBOMsHandler_IncludeEndpoints(t *testing.T) {
	// Prepare an endpoint scan job (no gitUrl)
	scanID := models.NewScanID("", "", "")
	job := models.ScanJob{
		ID:                scanID,
		ProjectIdentifier: "endpoint-123",
		GitURL:            "",
		Status:            "completed",
		CreatedAt:         time.Now().UTC(),
		FinishedAt:        nil,
		Metadata:          map[string]any{"scanType": "endpoint"},
	}

	store := &fakeStore{}
	store.ListCBOMsFunc = func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
		return []models.CBOMEnvelope{}, nil
	}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{job}, nil
	}

	h := MakeListCBOMsHandler(store)
	// includeEndpoints should return endpoint scan jobs even when no CBOMs are present
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/list?includeEndpoints=true&limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	cboms, ok := payload["cboms"].([]any)
	if !ok || len(cboms) != 1 {
		t.Fatalf("expected 1 entry in cboms, got %v", payload["cboms"])
	}
	item, ok := cboms[0].(map[string]any)
	if !ok {
		t.Fatalf("expected cbom object, got %T", cboms[0])
	}
	if item["projectIdentifier"] != "endpoint-123" {
		t.Fatalf("unexpected projectIdentifier: %v", item["projectIdentifier"])
	}
	if item["scanType"] != "endpoint" {
		t.Fatalf("expected scanType 'endpoint', got %v", item["scanType"])
	}
}

func TestMakeListCBOMsHandler_ExcludeEndpointsByDefault(t *testing.T) {
	// Prepare an endpoint scan job (no gitUrl)
	scanID := models.NewScanID("", "", "")
	job := models.ScanJob{
		ID:                scanID,
		ProjectIdentifier: "endpoint-123",
		GitURL:            "",
		Status:            "completed",
		CreatedAt:         time.Now().UTC(),
		FinishedAt:        nil,
		Metadata:          map[string]any{"scanType": "endpoint"},
	}

	store := &fakeStore{}
	store.ListCBOMsFunc = func(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
		return []models.CBOMEnvelope{}, nil
	}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{job}, nil
	}

	h := MakeListCBOMsHandler(store)
	// by default endpoints should not be listed
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/list?limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	cboms, ok := payload["cboms"].([]any)
	if !ok {
		t.Fatalf("expected cboms array, got %T", payload["cboms"])
	}
	// endpoint should not be present
	if len(cboms) != 0 {
		t.Fatalf("expected 0 cbom entries by default, got %d", len(cboms))
	}
}

func TestMakeListEndpointScansHandler_ReturnsOnlyEndpointScans(t *testing.T) {
	// prepare two jobs: one endpoint and one source code job
	endpointID := models.NewScanID("", "", "")
	endpointJob := models.ScanJob{
		ID:                endpointID,
		ProjectIdentifier: "endpoint-proj",
		GitURL:            "",
		Status:            "running",
		CreatedAt:         time.Now().UTC(),
		Metadata:          map[string]any{"scanType": "endpoint", "endpoint": "example.com:443"},
	}
	repoID := models.NewScanID("https://repo", "main", "HEAD")
	repoJob := models.ScanJob{
		ID:                repoID,
		ProjectIdentifier: "repo-proj",
		GitURL:            "https://repo",
		Status:            "completed",
		CreatedAt:         time.Now().UTC(),
	}

	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{endpointJob, repoJob}, nil
	}

	h := MakeListEndpointScansHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/endpoint/scan/list?limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	scans, ok := payload["scans"].([]any)
	if !ok || len(scans) != 1 {
		t.Fatalf("expected 1 endpoint scan in response, got %v", payload["scans"])
	}
	item, ok := scans[0].(map[string]any)
	if !ok {
		t.Fatalf("expected scan object, got %T", scans[0])
	}
	if item["projectIdentifier"] != "endpoint-proj" {
		t.Fatalf("unexpected projectIdentifier: %v", item["projectIdentifier"])
	}
	if item["endpoint"] != "example.com:443" {
		t.Fatalf("unexpected endpoint: %v", item["endpoint"])
	}
	if item["scanType"] != "endpoint" {
		t.Fatalf("unexpected scanType: %v", item["scanType"])
	}
}

func TestMakeListEndpointScansHandler_FormatsTimestamps(t *testing.T) {
	finished := time.Now().UTC()
	scanID := models.NewScanID("", "", "")
	job := models.ScanJob{
		ID:                scanID,
		ProjectIdentifier: "endpoint-proj",
		GitURL:            "",
		Status:            "completed",
		CreatedAt:         time.Now().UTC(),
		StartedAt:         &finished,
		FinishedAt:        &finished,
		Metadata:          map[string]any{"scanType": "endpoint", "endpoint": "example.com:443"},
	}

	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{job}, nil
	}

	h := MakeListEndpointScansHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/endpoint/scan/list", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	scans, ok := payload["scans"].([]any)
	if !ok || len(scans) != 1 {
		t.Fatalf("expected 1 endpoint scan in response, got %v", payload["scans"])
	}
	item := scans[0].(map[string]any)
	if _, ok := item["startedAt"].(string); !ok {
		t.Fatalf("expected startedAt string, got %T", item["startedAt"])
	}
	if _, ok := item["finishedAt"].(string); !ok {
		t.Fatalf("expected finishedAt string, got %T", item["finishedAt"])
	}
}

func TestMakeListEndpointScansHandler_IncludesOngoingAndCompleted(t *testing.T) {
	// prepare two endpoint jobs: one running and one completed
	runID := models.NewScanID("", "", "")
	running := models.ScanJob{
		ID:                runID,
		ProjectIdentifier: "endpoint-running",
		GitURL:            "",
		Status:            "running",
		CreatedAt:         time.Now().UTC(),
		Metadata:          map[string]any{"scanType": "endpoint", "endpoint": "run.example.com:443"},
	}
	finID := models.NewScanID("", "", "")
	finished := models.ScanJob{
		ID:                finID,
		ProjectIdentifier: "endpoint-finished",
		GitURL:            "",
		Status:            "completed",
		CreatedAt:         time.Now().UTC(),
		FinishedAt:        func() *time.Time { t := time.Now().UTC(); return &t }(),
		Metadata:          map[string]any{"scanType": "endpoint", "endpoint": "fin.example.com:443"},
	}

	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{running, finished}, nil
	}

	h := MakeListEndpointScansHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/endpoint/scan/list?limit=10&offset=0", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	scans, ok := payload["scans"].([]any)
	if !ok {
		t.Fatalf("expected scans array, got %T", payload["scans"])
	}
	if len(scans) != 2 {
		t.Fatalf("expected 2 endpoint scans, got %d", len(scans))
	}
	// ensure both entries are present
	foundRunning := false
	foundFinished := false
	for _, s := range scans {
		it := s.(map[string]any)
		if it["projectIdentifier"] == "endpoint-running" {
			foundRunning = true
		}
		if it["projectIdentifier"] == "endpoint-finished" {
			foundFinished = true
		}
	}
	if !foundRunning || !foundFinished {
		t.Fatalf("expected both running and finished endpoint scans in results")
	}
}

func TestMakeListEndpointScansHandler_InfersFromVulnerabilities(t *testing.T) {
	// job without metadata
	sid := uuid.NewV5(models.NamespaceUUID, "missing-metadata")
	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{{ID: sid, GitURL: "", ProjectIdentifier: "proj-missing", Status: "completed"}}, nil
	}
	store.ListTLSVulnFunc = func(ctx context.Context, scanID uuid.UUID, limit, offset int) ([]models.TLSVulnerability, error) {
		if scanID == sid {
			return []models.TLSVulnerability{{ID: uuid.NewV5(models.NamespaceUUID, "v1"), ScanID: sid, Endpoint: "mail.example.com:993"}}, nil
		}
		return nil, nil
	}

	h := MakeListEndpointScansHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/endpoint/scan/list", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	if int(payload["count"].(float64)) != 1 {
		t.Fatalf("expected 1 inferred endpoint scan, got %v", payload["count"])
	}
	scans := payload["scans"].([]any)
	first := scans[0].(map[string]any)
	if first["endpoint"].(string) != "mail.example.com:993" {
		t.Fatalf("expected endpoint inferred from vulnerability, got %v", first["endpoint"])
	}
}

func TestListScanJobsHandler_ReturnsEnvelopeWithScans(t *testing.T) {
	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{
			{ID: uuid.NewV5(models.NamespaceUUID, "scan-1"), ProjectIdentifier: "proj", Status: models.ScanStatusCompleted, GitURL: "https://example.com/repo.git", CreatedAt: time.Now().UTC()},
		}, nil
	}
	h := MakeListScanJobsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/scan/list", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	if int(payload["count"].(float64)) != 1 {
		t.Fatalf("expected count 1, got %v", payload["count"])
	}
	scans := payload["scans"].([]any)
	if len(scans) != 1 {
		t.Fatalf("expected 1 scan, got %d", len(scans))
	}
}

func TestListScanJobsHandler_FiltersByProjectIdentifier(t *testing.T) {
	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{
			{ID: uuid.NewV5(models.NamespaceUUID, "scan-1"), ProjectIdentifier: "proj-a", Status: models.ScanStatusCompleted, CreatedAt: time.Now().UTC()},
			{ID: uuid.NewV5(models.NamespaceUUID, "scan-2"), ProjectIdentifier: "proj-b", Status: models.ScanStatusCompleted, CreatedAt: time.Now().UTC()},
		}, nil
	}
	h := MakeListScanJobsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/scan/list?projectIdentifier=proj-a", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid response json: %v", err)
	}
	if int(payload["count"].(float64)) != 1 {
		t.Fatalf("expected count 1, got %v", payload["count"])
	}
}

func TestListScanJobsHandler_EmptyResultIsEmptyArrayNotNull(t *testing.T) {
	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return nil, nil
	}
	h := MakeListScanJobsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/scan/list", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	body := w.Body.String()
	if !strings.Contains(body, `"scans":[]`) {
		t.Fatalf("expected empty scans array in response, got %s", body)
	}
}

func TestListScanJobsHandler_StoreErrorReturns500(t *testing.T) {
	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return nil, fmt.Errorf("db failure")
	}
	h := MakeListScanJobsHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/scan/list", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Result().StatusCode)
	}
}

func TestListScanJobsHandler_MethodNotAllowed(t *testing.T) {
	store := &fakeStore{}
	h := MakeListScanJobsHandler(store)
	req := httptest.NewRequest("POST", "/api/v1/scan/list", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Result().StatusCode)
	}
}

func TestScanRouting_ListPathDoesNotHitStatusHandler(t *testing.T) {
	store := &fakeStore{}
	store.ListScanJobsFunc = func(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
		return []models.ScanJob{}, nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scan/list", MakeListScanJobsHandler(store))
	mux.HandleFunc("GET /api/v1/scan/{scanId}", MakeScanStatusHandler(store, nil))
	req := httptest.NewRequest("GET", "/api/v1/scan/list", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
	if !strings.Contains(w.Body.String(), "scans") {
		t.Fatalf("expected list handler response, got %s", w.Body.String())
	}
}

func TestScanStatusHandler_UnknownScanIDReturns404(t *testing.T) {
	store := &fakeStore{}
	store.GetScanJobFunc = func(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
		return nil, nil
	}
	store.ListEventsFunc = func(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
		return nil, nil
	}
	h := MakeScanStatusHandler(store, nil)
	req := httptest.NewRequest("GET", "/api/v1/scan/11111111-1111-1111-1111-111111111111", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Result().StatusCode)
	}
}

func TestScanStatusHandler_ReconstructsFromEventsWhenJobMissing(t *testing.T) {
	store := &fakeStore{}
	store.GetScanJobFunc = func(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
		return nil, nil
	}
	store.ListEventsFunc = func(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
		return []models.ProgressEvent{
			{Payload: map[string]any{"status": "completed", "startedAt": "2025-01-01T00:00:00Z", "finishedAt": "2025-01-01T00:01:00Z"}},
		}, nil
	}
	h := MakeScanStatusHandler(store, nil)
	req := httptest.NewRequest("GET", "/api/v1/scan/11111111-1111-1111-1111-111111111111", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Result().StatusCode)
	}
}

func TestCBOMByScanHandler_UnknownScanIDReturns404(t *testing.T) {
	store := &fakeStore{}
	store.GetScanJobFunc = func(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
		return nil, nil
	}
	store.GetCBOMFunc = func(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
		return nil, nil
	}
	store.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
		return nil, nil
	}
	h := MakeCBOMByScanHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/scan/11111111-1111-1111-1111-111111111111", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Result().StatusCode)
	}
}

func TestCBOMDetailHandler_UnknownIDReturns404(t *testing.T) {
	store := &fakeStore{}
	store.GetCBOMFunc = func(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
		return nil, nil
	}
	store.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
		return nil, nil
	}
	h := MakeCBOMDetailHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/11111111-1111-1111-1111-111111111111", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Result().StatusCode)
	}
}

func TestCBOMByObjectIDHandler_UnknownIDReturns404(t *testing.T) {
	store := &fakeStore{}
	store.GetCBOMByObjectIDFunc = func(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
		return nil, nil
	}
	h := MakeCBOMByObjectIDHandler(store)
	req := httptest.NewRequest("GET", "/api/v1/sourcecode-cbom/id/11111111-1111-1111-1111-111111111111", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Result().StatusCode)
	}
}

func TestStoreErrorStillReturns500(t *testing.T) {
	store := &fakeStore{}
	store.GetScanJobFunc = func(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
		return nil, fmt.Errorf("db failure")
	}
	h := MakeScanStatusHandler(store, nil)
	req := httptest.NewRequest("GET", "/api/v1/scan/11111111-1111-1111-1111-111111111111", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Result().StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Result().StatusCode)
	}
}
