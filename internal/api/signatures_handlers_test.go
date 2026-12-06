package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// testStore is a simple fake implementation of store.Store used by handler tests.
type testStore struct {
	createErr  error
	getSig     *store.Signature
	getErr     error
	updateErr  error
	deleteErr  error
	listSigs   []store.Signature
	listErr    error
	searchSigs []store.Signature
	searchErr  error
}

func (t *testStore) EnsureSchema(ctx context.Context) error { return nil }
func (t *testStore) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	return nil
}
func (t *testStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (t *testStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (t *testStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error { return nil }
func (t *testStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (t *testStore) StoreDetection(ctx context.Context, detection models.Detection) error { return nil }
func (t *testStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error    { return nil }
func (t *testStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (t *testStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

func (t *testStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (t *testStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (t *testStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (t *testStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}

// signature methods
func (t *testStore) CreateSignature(ctx context.Context, s store.Signature) error { return t.createErr }
func (t *testStore) UpdateSignature(ctx context.Context, s store.Signature) error { return t.updateErr }
func (t *testStore) DeleteSignature(ctx context.Context, id string) error         { return t.deleteErr }
func (t *testStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return t.getSig, t.getErr
}
func (t *testStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return t.listSigs, t.listErr
}
func (t *testStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return t.searchSigs, t.searchErr
}

// Crypto/Quantum stubs
func (t *testStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error { return nil }

func (t *testStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (t *testStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (t *testStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (t *testStore) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (t *testStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}

func (t *testStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (t *testStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (t *testStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (t *testStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (t *testStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (t *testStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for signature handler tests
func (t *testStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (t *testStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (t *testStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (t *testStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestCreateSignature_Success(t *testing.T) {
	ts := &testStore{}
	handler := MakeCreateSignatureHandler(ts)

	payload := map[string]any{"id": "sig-1", "language": "go"}
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/signatures/codescan", bytes.NewReader(b))
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201 got %d body=%s", rr.Code, rr.Body.String())
	}
	var resp map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
	if resp["id"] != "sig-1" {
		t.Fatalf("unexpected id in response: %v", resp)
	}
}

func TestCreateSignature_Conflict(t *testing.T) {
	ts := &testStore{createErr: errf("object already exists")}
	handler := MakeCreateSignatureHandler(ts)
	payload := map[string]any{"id": "sig-1"}
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/signatures/codescan", bytes.NewReader(b))
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestGetSignature_SuccessAndNotFound(t *testing.T) {
	sig := &store.Signature{ID: "sig-1", Language: "go"}
	ts := &testStore{getSig: sig}
	handler := MakeGetSignatureHandler(ts)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/signatures/codescan/sig-1", nil)
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 got %d body=%s", rr.Code, rr.Body.String())
	}

	// not found
	ts2 := &testStore{getSig: nil}
	handler2 := MakeGetSignatureHandler(ts2)
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/signatures/codescan/missing", nil)
	rr2 := httptest.NewRecorder()
	handler2(rr2, req2)
	if rr2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 got %d body=%s", rr2.Code, rr2.Body.String())
	}
}

func TestUpdateSignature_Success(t *testing.T) {
	ts := &testStore{}
	handler := MakeUpdateSignatureHandler(ts)
	payload := map[string]any{"description": "updated"}
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/signatures/codescan/sig-1", bytes.NewReader(b))
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestDeleteSignature_Success(t *testing.T) {
	ts := &testStore{}
	handler := MakeDeleteSignatureHandler(ts)
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/signatures/codescan/sig-1", nil)
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("expected 204 got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestListSignatures_Success(t *testing.T) {
	ts := &testStore{listSigs: []store.Signature{{ID: "s1"}, {ID: "s2"}}}
	handler := MakeListSignaturesHandler(ts)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/signatures/codescan/list?limit=10", nil)
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestSearchSignatures_PostVector(t *testing.T) {
	ts := &testStore{searchSigs: []store.Signature{{ID: "s1"}}}
	handler := MakeSearchSignaturesHandler(ts)
	payload := map[string]any{"language": "go", "vector": []float32{0.1, 0.2}}
	b, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/signatures/codescan/search", bytes.NewReader(b))
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 got %d body=%s", rr.Code, rr.Body.String())
	}
}

func TestGetSignatureHandler_UnknownIDReturns404(t *testing.T) {
	ts := &testStore{getSig: nil, getErr: nil}
	handler := MakeGetSignatureHandler(ts)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/signatures/codescan/unknown-id", nil)
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 got %d body=%s", rr.Code, rr.Body.String())
	}
}

// errf is a helper to create errors with a message.
func errf(s string) error { return &simpleErr{s} }

type simpleErr struct{ s string }

func (e *simpleErr) Error() string { return e.s }
