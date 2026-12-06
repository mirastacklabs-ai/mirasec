package scan

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/valkey-io/valkey-go/valkeycompat"
)

type spyQueue struct {
	last models.ProgressEvent
}

func (s *spyQueue) Enqueue(ctx context.Context, job valkey.JobMessage) error { return nil }
func (s *spyQueue) Claim(ctx context.Context) (valkey.JobMessage, error) {
	return valkey.JobMessage{}, nil
}
func (s *spyQueue) Ack(ctx context.Context, msg valkey.JobMessage) error                { return nil }
func (s *spyQueue) Fail(ctx context.Context, msg valkey.JobMessage, reason error) error { return nil }
func (s *spyQueue) Client() valkeycompat.Cmdable                                        { return nil }
func (s *spyQueue) Publish(ctx context.Context, event models.ProgressEvent) error {
	s.last = event
	return nil
}
func (s *spyQueue) LastEvent(ctx context.Context, scanID string) (models.ProgressEvent, error) {
	return models.ProgressEvent{}, nil
}

type spyStore struct {
	appended   models.ProgressEvent
	lastStatus string
	lastStart  *time.Time
	lastFinish *time.Time
}

func (s *spyStore) EnsureSchema(ctx context.Context) error                      { return nil }
func (s *spyStore) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (s *spyStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	// record last update for verification in tests
	s.lastStatus = status
	s.lastStart = startedAt
	s.lastFinish = finishedAt
	return nil
}
func (s *spyStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	s.appended = event
	return nil
}
func (s *spyStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (s *spyStore) StoreDetection(ctx context.Context, detection models.Detection) error { return nil }
func (s *spyStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error    { return nil }
func (s *spyStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (s *spyStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (s *spyStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (s *spyStore) ListCBOMs(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

func (s *spyStore) ListScanJobs(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (s *spyStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (s *spyStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}

// Signature methods (no-op for tests)
func (s *spyStore) CreateSignature(ctx context.Context, sig store.Signature) error { return nil }
func (s *spyStore) UpdateSignature(ctx context.Context, sig store.Signature) error { return nil }
func (s *spyStore) DeleteSignature(ctx context.Context, id string) error           { return nil }
func (s *spyStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (s *spyStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (s *spyStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// Crypto/Quantum stubs
func (s *spyStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error { return nil }
func (s *spyStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (s *spyStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (s *spyStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (s *spyStore) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (s *spyStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}

// GetEndpointScanReport stub for tests
func (s *spyStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (s *spyStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (s *spyStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (s *spyStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (s *spyStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (s *spyStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for spyStore used in manager tests
func (s *spyStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (s *spyStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (s *spyStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (s *spyStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestUpdateStatusPublishesToValkeyAndAppendsEvent(t *testing.T) {
	eng := &testEngine{}
	pm := NewProcessManager(eng, nil, nil, nil, nil)
	sq := &spyQueue{}
	ss := &spyStore{}
	pm.sourceQueue = sq
	pm.store = ss

	id := models.NewScanID("repo", "main", "HEAD")
	now := time.Now().UTC()
	pm.updateStatus(context.Background(), id, "running", &now, nil)

	if sq.last.Type != "STATUS" {
		t.Fatalf("expected queue event type STATUS, got %s", sq.last.Type)
	}
	if ss.appended.Type != "STATUS" {
		t.Fatalf("expected appended event type STATUS, got %s", ss.appended.Type)
	}
	// Ensure UpdateScanStatus was invoked on the store
	if ss.lastStatus != "running" {
		t.Fatalf("expected store lastStatus 'running', got %s", ss.lastStatus)
	}
	if ss.lastStart == nil {
		t.Fatalf("expected store to have recorded startedAt")
	}
}

func TestRequestScan_DefaultsProjectIdentifierFromRepoName(t *testing.T) {
	var lastJob models.ScanJob
	fs := &fakeStoreForTest{createHook: func(job models.ScanJob) error {
		lastJob = job
		return nil
	}}
	pm := NewProcessManager(nil, fs, nil, nil, nil)
	pm.SetDurableQueueDispatch(true)
	if _, _, err := pm.RequestScan(context.Background(), ScanRequest{GitURL: "https://example.com/org/repo.git"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lastJob.ProjectIdentifier != "repo" {
		t.Fatalf("projectIdentifier = %q, want repo", lastJob.ProjectIdentifier)
	}
}

func TestRequestScan_PersistsProjectIdentifier(t *testing.T) {
	// fake store that records the last job
	var lastJob models.ScanJob
	fs := &fakeStoreForTest{createHook: func(job models.ScanJob) error {
		lastJob = job
		return nil
	}}
	// fake queue that records last message
	var lastMsg valkey.JobMessage
	fq := &fakeQueueForTest{enqueueHook: func(job valkey.JobMessage) error {
		lastMsg = job
		return nil
	}}
	pm := NewProcessManager(nil, fs, fq, nil, nil)
	proj := "project-abc"
	scanID, cbomID, err := pm.RequestScan(context.Background(), ScanRequest{GitURL: "https://example.com/repo.git", ProjectIdentifier: proj})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if scanID == uuid.Nil || cbomID == uuid.Nil {
		t.Fatalf("expected non-nil ids")
	}
	if lastJob.ProjectIdentifier != proj {
		t.Fatalf("expected job persisted with projectIdentifier %s, got %s", proj, lastJob.ProjectIdentifier)
	}
	if lastMsg.ProjectIdentifier != proj {
		t.Fatalf("expected enqueued message with projectIdentifier %s, got %s", proj, lastMsg.ProjectIdentifier)
	}
}

func TestNewScanIDFromSubmission_Deterministic(t *testing.T) {
	git := "https://example.com/repo.git"
	proj := "project-abc"
	ts := time.Date(2025, 12, 15, 12, 0, 0, 0, time.UTC)
	id1 := models.NewScanIDFromSubmission(git, proj, ts)
	id2 := models.NewScanIDFromSubmission(git, proj, ts)
	if id1 != id2 {
		t.Fatalf("expected deterministic ids to match, got %s and %s", id1, id2)
	}
}

func TestNewScanIDFromSubmission_UniqueForDifferentTimes(t *testing.T) {
	git := "https://example.com/repo.git"
	proj := "project-abc"
	t1 := time.Date(2025, 12, 15, 12, 0, 0, 0, time.UTC)
	t2 := time.Date(2025, 12, 15, 12, 0, 0, 1, time.UTC)
	id1 := models.NewScanIDFromSubmission(git, proj, t1)
	id2 := models.NewScanIDFromSubmission(git, proj, t2)
	if id1 == id2 {
		t.Fatalf("expected different ids for different submission times but got same id %s", id1)
	}
}

// helpers
type fakeStoreForTest struct {
	createHook    func(models.ScanJob) error
	lastStatus    string
	lastScanID    uuid.UUID
	lastStart     *time.Time
	lastFinish    *time.Time
	statusHistory []string
	mu            sync.Mutex
}

func (f *fakeStoreForTest) EnsureSchema(ctx context.Context) error { return nil }
func (f *fakeStoreForTest) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	if f.createHook != nil {
		f.mu.Lock()
		f.lastScanID = job.ID
		f.mu.Unlock()
		return f.createHook(job)
	}
	f.mu.Lock()
	f.lastScanID = job.ID
	f.mu.Unlock()
	return nil
}
func (f *fakeStoreForTest) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastStatus = status
	f.lastScanID = scanID
	f.lastStart = startedAt
	f.lastFinish = finishedAt
	if f.statusHistory == nil {
		f.statusHistory = []string{}
	}
	f.statusHistory = append(f.statusHistory, status)
	return nil
}
func (f *fakeStoreForTest) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (f *fakeStoreForTest) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeStoreForTest) StoreDetection(ctx context.Context, detection models.Detection) error {
	return nil
}
func (f *fakeStoreForTest) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (f *fakeStoreForTest) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreForTest) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}

// GetEndpointScanReport stub for tests
func (f *fakeStoreForTest) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeStoreForTest) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (f *fakeStoreForTest) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (f *fakeStoreForTest) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeStoreForTest) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeStoreForTest) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for fakeStoreForTest used in manager tests
func (f *fakeStoreForTest) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreForTest) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreForTest) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeStoreForTest) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

// spy2 is a test store that records create and metadata update calls
type spy2 struct {
	createCalled        bool
	lastJob             models.ScanJob
	updateCalled        bool
	lastUpdatedScanID   uuid.UUID
	lastUpdatedMetadata map[string]any
}

func (sp *spy2) EnsureSchema(ctx context.Context) error { return nil }
func (sp *spy2) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	sp.createCalled = true
	sp.lastJob = job
	return nil
}
func (sp *spy2) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	sp.updateCalled = true
	sp.lastUpdatedScanID = scanID
	sp.lastUpdatedMetadata = metadata
	return nil
}

// embed the rest of the fakeStoreForTest methods to satisfy the interface
func (sp *spy2) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (sp *spy2) AppendEvent(ctx context.Context, event models.ProgressEvent) error { return nil }
func (sp *spy2) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}

// GetEndpointScanReport stub for tests
func (sp *spy2) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (sp *spy2) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (sp *spy2) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (sp *spy2) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (sp *spy2) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (sp *spy2) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}
func (sp *spy2) StoreDetection(ctx context.Context, detection models.Detection) error { return nil }
func (sp *spy2) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error    { return nil }
func (sp *spy2) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (sp *spy2) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (sp *spy2) ListCBOMs(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (sp *spy2) ListScanJobs(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (sp *spy2) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (sp *spy2) CreateSignature(ctx context.Context, sig store.Signature) error { return nil }
func (sp *spy2) UpdateSignature(ctx context.Context, sig store.Signature) error { return nil }
func (sp *spy2) DeleteSignature(ctx context.Context, id string) error           { return nil }
func (sp *spy2) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (sp *spy2) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (sp *spy2) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}
func (sp *spy2) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error { return nil }
func (sp *spy2) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (sp *spy2) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (sp *spy2) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (sp *spy2) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error { return nil }
func (sp *spy2) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (sp *spy2) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}

// Network discovery ingestion no-ops to satisfy extended store.Store in tests
func (sp *spy2) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (sp *spy2) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (sp *spy2) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (sp *spy2) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestRequestEndpointScan_PersistsMetadata(t *testing.T) {
	sp := &spy2{}
	pm := NewProcessManager(nil, sp, nil, nil, nil)
	scanID, reportID, err := pm.RequestEndpointScan(context.Background(), "example.com:443", "example.com", true, "proj-1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if scanID == uuid.Nil {
		t.Fatalf("expected non-nil scan id")
	}
	if reportID == uuid.Nil {
		t.Fatalf("expected non-nil report id")
	}
	if !sp.createCalled {
		t.Fatalf("expected CreateScanJob to be called")
	}
	if sp.lastJob.Metadata == nil {
		t.Fatalf("expected job metadata to be non-nil")
	}
	if st, ok := sp.lastJob.Metadata["scanType"].(string); !ok || st != "endpoint" {
		t.Fatalf("expected scanType 'endpoint' in job metadata, got %v", sp.lastJob.Metadata["scanType"])
	}
	if ep, ok := sp.lastJob.Metadata["endpoint"].(string); !ok || ep != "example.com:443" {
		t.Fatalf("expected endpoint in job metadata, got %v", sp.lastJob.Metadata["endpoint"])
	}
	if rid, ok := sp.lastJob.Metadata["reportId"].(string); !ok || rid == "" {
		t.Fatalf("expected reportId in job metadata, got %v", sp.lastJob.Metadata["reportId"])
	}
	if !sp.updateCalled {
		t.Fatalf("expected UpdateScanMetadata to be called")
	}
	if sp.lastUpdatedScanID != scanID {
		t.Fatalf("expected UpdateScanMetadata for scan %s, got %s", scanID.String(), sp.lastUpdatedScanID.String())
	}
	if st, ok := sp.lastUpdatedMetadata["scanType"].(string); !ok || st != "endpoint" {
		t.Fatalf("expected scanType 'endpoint' in update metadata, got %v", sp.lastUpdatedMetadata["scanType"])
	}
	if urid, ok := sp.lastUpdatedMetadata["reportId"].(string); !ok || urid == "" {
		t.Fatalf("expected reportId in updated metadata, got %v", sp.lastUpdatedMetadata["reportId"])
	}
}
func (f *fakeStoreForTest) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStoreForTest) ListCBOMs(ctx context.Context, limit, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

func (f *fakeStoreForTest) ListScanJobs(ctx context.Context, limit, offset int) ([]models.ScanJob, error) {
	return nil, nil
}

// Crypto/Quantum stubs
func (f *fakeStoreForTest) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (f *fakeStoreForTest) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (f *fakeStoreForTest) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (f *fakeStoreForTest) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeStoreForTest) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (f *fakeStoreForTest) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (f *fakeStoreForTest) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreForTest) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

// Signature methods
func (f *fakeStoreForTest) CreateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStoreForTest) UpdateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStoreForTest) DeleteSignature(ctx context.Context, id string) error         { return nil }
func (f *fakeStoreForTest) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreForTest) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreForTest) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

type fakeQueueForTest struct{ enqueueHook func(valkey.JobMessage) error }

func (f *fakeQueueForTest) Enqueue(ctx context.Context, job valkey.JobMessage) error {
	return f.enqueueHook(job)
}
func (f *fakeQueueForTest) Claim(ctx context.Context) (valkey.JobMessage, error) {
	return valkey.JobMessage{}, nil
}
func (f *fakeQueueForTest) Ack(ctx context.Context, msg valkey.JobMessage) error { return nil }
func (f *fakeQueueForTest) Fail(ctx context.Context, msg valkey.JobMessage, reason error) error {
	return nil
}
func (f *fakeQueueForTest) Client() valkeycompat.Cmdable                                  { return nil }
func (f *fakeQueueForTest) Publish(ctx context.Context, event models.ProgressEvent) error { return nil }
func (f *fakeQueueForTest) LastEvent(ctx context.Context, scanID string) (models.ProgressEvent, error) {
	return models.ProgressEvent{}, nil
}

// Minimal engine implementation for tests
type testEngine struct{}

func (t *testEngine) Name() string                                               { return "test" }
func (t *testEngine) Start(ctx context.Context) error                            { return nil }
func (t *testEngine) Stop(ctx context.Context) error                             { return nil }
func (t *testEngine) ProcessScan(ctx context.Context, input any) (string, error) { return "id", nil }

func TestRequestScan_DurableDispatchDoesNotExecuteImmediately(t *testing.T) {
	store := &fakeStoreForTest{}
	pm := NewProcessManager(&testEngine{}, store, nil, nil, nil)
	pm.SetDurableQueueDispatch(true)

	_, _, err := pm.RequestScan(context.Background(), ScanRequest{
		GitURL:            "https://github.com/example/repo",
		ProjectIdentifier: "proj",
		Branch:            "main",
	})
	if err != nil {
		t.Fatalf("RequestScan: %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	store.mu.Lock()
	statusHistory := append([]string(nil), store.statusHistory...)
	lastStatus := store.lastStatus
	store.mu.Unlock()
	for _, s := range statusHistory {
		if s == models.ScanStatusRunning {
			t.Error("engine should not have been invoked with durable dispatch")
			break
		}
	}
	if lastStatus != "" && lastStatus == models.ScanStatusRunning {
		t.Errorf("lastStatus = %q, want no RUNNING update", lastStatus)
	}
}

func TestRequestScan_ImmediateDispatchStillRunsWhenDurableDisabled(t *testing.T) {
	store := &fakeStoreForTest{}
	pm := NewProcessManager(&testEngine{}, store, nil, nil, nil)
	pm.SetDurableQueueDispatch(false)

	_, _, err := pm.RequestScan(context.Background(), ScanRequest{
		GitURL:            "https://github.com/example/repo",
		ProjectIdentifier: "proj",
		Branch:            "main",
	})
	if err != nil {
		t.Fatalf("RequestScan: %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	store.mu.Lock()
	statusHistory := append([]string(nil), store.statusHistory...)
	store.mu.Unlock()
	foundRunning := false
	for _, s := range statusHistory {
		if s == models.ScanStatusRunning {
			foundRunning = true
			break
		}
	}
	if !foundRunning {
		t.Errorf("statusHistory = %v, want RUNNING at some point", statusHistory)
	}
}

func TestRunClaimedJob_ExecutesEngine(t *testing.T) {
	store := &fakeStoreForTest{}
	pm := NewProcessManager(&testEngine{}, store, nil, nil, nil)

	job := models.ScanJob{
		ID:       uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111")),
		GitURL:   "https://github.com/example/repo",
		Metadata: map[string]any{},
	}
	err := pm.RunClaimedJob(context.Background(), job)
	if err != nil {
		t.Fatalf("RunClaimedJob: %v", err)
	}
	store.mu.Lock()
	statusHistory := append([]string(nil), store.statusHistory...)
	store.mu.Unlock()
	foundRunning := false
	for _, s := range statusHistory {
		if s == models.ScanStatusRunning {
			foundRunning = true
			break
		}
	}
	if !foundRunning {
		t.Errorf("statusHistory = %v, want RUNNING at some point", statusHistory)
	}
}

func TestRequestScan_RequiresExactlyOneSource(t *testing.T) {
	pm := NewProcessManager(nil, &spyStore{}, nil, nil, nil)
	ctx := context.Background()
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", GitURL: "https://x/y.git", Path: "/tmp/y"}); err == nil || err.Error() != "exactly one of gitUrl or path is required" {
		t.Fatalf("both set: err = %v", err)
	}
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p"}); err == nil || err.Error() != "exactly one of gitUrl or path is required" {
		t.Fatalf("neither set: err = %v", err)
	}
}

func TestRequestScan_RejectsFileAndMissingPaths(t *testing.T) {
	pm := NewProcessManager(nil, &spyStore{}, nil, nil, nil)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", Path: file}); err == nil {
		t.Fatal("a regular file must be rejected")
	}
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", Path: filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Fatal("a missing path must be rejected")
	}
}

func TestRequestScan_CallerMetadataCannotSetLocalPath(t *testing.T) {
	var lastJob models.ScanJob
	fs := &fakeStoreForTest{createHook: func(job models.ScanJob) error { lastJob = job; return nil }}
	pm := NewProcessManager(nil, fs, nil, nil, nil)
	pm.SetDurableQueueDispatch(true)
	meta := map[string]any{"path": "/etc", localPathKey: "/etc"}
	if _, _, err := pm.RequestScan(context.Background(), ScanRequest{GitURL: "https://example.com/org/repo.git", Metadata: meta}); err != nil {
		t.Fatal(err)
	}
	if _, ok := lastJob.Metadata[localPathKey]; ok {
		t.Fatalf("caller-supplied local path survived: %v", lastJob.Metadata)
	}
	if in := pm.engineInput(lastJob); in["path"] != nil || in["repo"] != "https://example.com/org/repo.git" {
		t.Fatalf("engine input = %v", in)
	}
	dir := t.TempDir()
	if _, _, err := pm.RequestScan(context.Background(), ScanRequest{Path: dir, Metadata: map[string]any{localPathKey: "/etc"}}); err != nil {
		t.Fatal(err)
	}
	if lastJob.Metadata[localPathKey] != dir {
		t.Fatalf("metadata local path = %v, want %s", lastJob.Metadata[localPathKey], dir)
	}
	if got := pm.engineInput(lastJob)["path"]; got != dir {
		t.Fatalf("engine path = %v, want %s", got, dir)
	}
}

func TestScanRequest_PathIsNotDecodedFromJSON(t *testing.T) {
	var req ScanRequest
	if err := json.Unmarshal([]byte(`{"gitUrl":"https://x/y.git","path":"/etc"}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.Path != "" {
		t.Fatalf("Path decoded from JSON: %q", req.Path)
	}
}
