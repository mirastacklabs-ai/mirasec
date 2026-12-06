package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// fakeProcessManager implements the minimal subset used by the handler
type fakeProcessManager struct {
	lastEndpoint   string
	lastSNI        string
	lastOff        bool
	lastProjectID  string
	returnID       uuid.UUID
	returnReportID uuid.UUID
	returnErr      error
}

func (f *fakeProcessManager) RequestEndpointScan(ctx context.Context, endpoint string, sni string, offensive bool, projectIdentifier string) (uuid.UUID, uuid.UUID, error) {
	f.lastEndpoint = endpoint
	f.lastSNI = sni
	f.lastOff = offensive
	f.lastProjectID = projectIdentifier
	if f.returnErr != nil {
		return uuid.Nil, uuid.Nil, f.returnErr
	}
	return f.returnID, f.returnReportID, nil
}

// Other ProcessManager methods used in tests are no-ops
func (f *fakeProcessManager) Start(ctx context.Context)      {}
func (f *fakeProcessManager) Stop(ctx context.Context) error { return nil }
func (f *fakeProcessManager) RequestScan(ctx context.Context, req scan.ScanRequest) (uuid.UUID, uuid.UUID, error) {
	return uuid.Nil, uuid.Nil, nil
}

// spyStore is a lightweight test store that records create/update invocations.
type spyStore struct {
	createCalled        bool
	lastJob             models.ScanJob
	updateCalled        bool
	lastUpdatedScanID   uuid.UUID
	lastUpdatedMetadata map[string]any
}

func (s *spyStore) EnsureSchema(ctx context.Context) error { return nil }
func (s *spyStore) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	s.createCalled = true
	s.lastJob = job
	return nil
}
func (s *spyStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	s.updateCalled = true
	s.lastUpdatedScanID = scanID
	s.lastUpdatedMetadata = metadata
	return nil
}

// no-op implementations for the rest of the store interface
func (s *spyStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (s *spyStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error { return nil }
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

// Network discovery ingestion no-ops for spyStore used in endpoint handler tests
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

func TestMakeEndpointScanHandler_Queues(t *testing.T) {
	pm := &fakeProcessManager{returnID: uuid.NewV5(uuid.Nil, "test"), returnReportID: uuid.NewV5(uuid.Nil, "report-test")}
	h := MakeEndpointScanHandler(pm, nil)
	buf := &bytes.Buffer{}
	_ = json.NewEncoder(buf).Encode(models.EndpointScanRequest{Endpoint: "example.com:443", SNI: "example.com"})
	req := httptest.NewRequest("POST", "/api/v1/scan/endpoint", buf)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("expected 200 got %d body=%s", rw.Code, rw.Body.String())
	}
	var resp models.EndpointScanResponse
	if err := json.NewDecoder(rw.Body).Decode(&resp); err != nil {
		t.Fatalf("decode resp: %v", err)
	}
	if resp.ScanID.String() == "" {
		t.Fatalf("expected scan id in response")
	}
	if resp.ReportID == uuid.Nil {
		t.Fatalf("expected report id in response")
	}
	if pm.lastEndpoint != "example.com:443" {
		t.Fatalf("expected endpoint recorded, got %s", pm.lastEndpoint)
	}
}

func TestMakeEndpointScanHandler_PersistsMetadata(t *testing.T) {
	sp := &spyStore{}
	pm := scan.NewProcessManager(nil, sp, nil, scan.DispatchInline)
	h := MakeEndpointScanHandler(pm, sp)
	buf := &bytes.Buffer{}
	_ = json.NewEncoder(buf).Encode(models.EndpointScanRequest{Endpoint: "example.com:443", SNI: "example.com", OffensiveTests: true, ProjectIdentifier: "proj-1"})
	req := httptest.NewRequest("POST", "/api/v1/scan/endpoint", buf)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("expected 200 got %d body=%s", rw.Code, rw.Body.String())
	}
	var resp models.EndpointScanResponse
	if err := json.NewDecoder(rw.Body).Decode(&resp); err != nil {
		t.Fatalf("decode resp: %v", err)
	}
	if resp.ScanID == uuid.Nil {
		t.Fatalf("expected non-nil scan id")
	}
	if resp.ReportID == uuid.Nil {
		t.Fatalf("expected non-nil report id")
	}
	if !sp.createCalled {
		t.Fatalf("expected CreateScanJob to be called")
	}
	if st, ok := sp.lastJob.Metadata["scanType"].(string); !ok || st != "endpoint" {
		t.Fatalf("expected scanType 'endpoint' in job metadata, got %v", sp.lastJob.Metadata["scanType"])
	}
	if ep, ok := sp.lastJob.Metadata["endpoint"].(string); !ok || ep != "example.com:443" {
		t.Fatalf("expected endpoint in job metadata, got %v", sp.lastJob.Metadata["endpoint"])
	}
	if !sp.updateCalled {
		t.Fatalf("expected UpdateScanMetadata to be called")
	}
	if rid, ok := sp.lastJob.Metadata["reportId"].(string); !ok || rid == "" {
		t.Fatalf("expected reportId in job metadata, got %v", sp.lastJob.Metadata["reportId"])
	}
	if urid, ok := sp.lastUpdatedMetadata["reportId"].(string); !ok || urid == "" {
		t.Fatalf("expected reportId in updated metadata, got %v", sp.lastUpdatedMetadata["reportId"])
	}
}
