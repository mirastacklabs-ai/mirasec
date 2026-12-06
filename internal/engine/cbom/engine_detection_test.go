package cbom

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// fakeStoreCapture implements store.Store but only the methods used in the test.
type fakeStoreCapture struct {
	listed    []store.Signature
	stored    []models.Detection
	returnErr bool
	cboms     []models.CBOMEnvelope
	tlsVulns  []models.TLSVulnerability
}

func (f *fakeStoreCapture) EnsureSchema(ctx context.Context) error                      { return nil }
func (f *fakeStoreCapture) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (f *fakeStoreCapture) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeStoreCapture) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStoreCapture) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (f *fakeStoreCapture) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeStoreCapture) StoreDetection(ctx context.Context, detection models.Detection) error {
	f.stored = append(f.stored, detection)
	if f.returnErr {
		return &simpleErr{"persist-fail"}
	}
	return nil
}
func (f *fakeStoreCapture) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	f.cboms = append(f.cboms, envelope)
	return nil
}
func (f *fakeStoreCapture) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreCapture) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

func (f *fakeStoreCapture) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStoreCapture) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreCapture) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreCapture) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreCapture) CreateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStoreCapture) UpdateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStoreCapture) DeleteSignature(ctx context.Context, id string) error         { return nil }
func (f *fakeStoreCapture) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreCapture) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return f.listed, nil
}
func (f *fakeStoreCapture) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// Crypto/Quantum stubs for tests
func (f *fakeStoreCapture) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (f *fakeStoreCapture) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeStoreCapture) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (f *fakeStoreCapture) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}

func (f *fakeStoreCapture) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	// capture vulnerability for assertions in tests
	f.tlsVulns = append(f.tlsVulns, v)
	return nil
}

func (f *fakeStoreCapture) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	if len(f.tlsVulns) == 0 {
		return nil, nil
	}
	out := make([]models.TLSVulnerability, 0, len(f.tlsVulns))
	for _, v := range f.tlsVulns {
		if scanID == uuid.Nil || v.ScanID == scanID {
			out = append(out, v)
		}
	}
	return out, nil
}

// GetEndpointScanReport stub to satisfy store.Store interface for tests
func (f *fakeStoreCapture) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeStoreCapture) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (f *fakeStoreCapture) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (f *fakeStoreCapture) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeStoreCapture) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeStoreCapture) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops to satisfy extended store.Store in tests
func (f *fakeStoreCapture) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreCapture) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreCapture) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeStoreCapture) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}
func TestProcessRepo_PersistsDetectionsAndHandlesErrors(t *testing.T) {
	// create temp dir and init a git repo with a sample file
	tmp := t.TempDir()
	repoPath := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repoPath, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// write a sample file
	if err := os.WriteFile(filepath.Join(repoPath, "sample.txt"), []byte("PASSWORD=secret"), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	// init git repo and commit
	r, err := gg.PlainInit(repoPath, false)
	if err != nil {
		t.Fatalf("init repo: %v", err)
	}
	w, err := r.Worktree()
	if err != nil {
		t.Fatalf("worktree: %v", err)
	}
	_, err = w.Add("sample.txt")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	_, err = w.Commit("initial", &gg.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Now()}})
	if err != nil {
		t.Fatalf("commit: %v", err)
	}

	// prepare fake store returning one signature that matches PASSWORD=\w+
	fake := &fakeStoreCapture{listed: []store.Signature{{ID: "sig-pass", PatternsJSON: `[{"type":"regex","value":"PASSWORD=\\w+","signatureId":"pw","name":"PASSWORD"}]`, Priority: 0.9}}}
	eng := &CBOMEngine{scanner: scanner.NewManager(scanner.NewGoDetector(), scanner.NewPythonDetector()), store: fake}

	// run ProcessScan with repo path (go-git can clone a local path)
	input := map[string]any{"repo": repoPath, "scanId": "00000000-0000-0000-0000-000000000001"}
	_, err = eng.ProcessScan(context.Background(), input)
	if err != nil {
		t.Fatalf("ProcessScan error: %v", err)
	}
	if len(fake.stored) == 0 {
		t.Fatalf("expected detection to be persisted")
	}

	// ensure a CBOM was persisted and that it recorded the gitUrl
	if len(fake.cboms) == 0 {
		t.Fatalf("expected CBOM to be persisted")
	}
	got := fake.cboms[0]
	if got.GitURL != repoPath {
		t.Fatalf("expected cbom.GitURL to be %q, got %q", repoPath, got.GitURL)
	}

	// ensure cryptographic assets embedded in CBOM metadata include an id so
	// quantum findings can be correlated back to evidence
	if got.Metadata == nil {
		t.Fatalf("expected cbom.Metadata to be present")
	}
	caRaw, ok := got.Metadata["cryptographicAssets"]
	if !ok {
		t.Fatalf("expected cryptographicAssets in metadata")
	}
	switch ca := caRaw.(type) {
	case []map[string]any:
		if len(ca) == 0 {
			t.Fatalf("expected at least one cryptographic asset")
		}
		first := ca[0]
		idStr, ok := first["id"].(string)
		if !ok || idStr == "" {
			t.Fatalf("expected cryptographic asset to include id string")
		}
		if _, err := uuid.FromString(idStr); err != nil {
			t.Fatalf("invalid uuid asset id: %v", err)
		}
	case []any:
		if len(ca) == 0 {
			t.Fatalf("expected at least one cryptographic asset")
		}
		m, ok := ca[0].(map[string]any)
		if !ok {
			t.Fatalf("expected cryptographic asset map, got %T", ca[0])
		}
		idStr, ok := m["id"].(string)
		if !ok || idStr == "" {
			t.Fatalf("expected cryptographic asset to include id string")
		}
		if _, err := uuid.FromString(idStr); err != nil {
			t.Fatalf("invalid uuid asset id: %v", err)
		}
	default:
		t.Fatalf("unexpected type for cryptographicAssets: %T", caRaw)
	}

	// Now test error handling: make StoreDetection return error and ensure ProcessScan still completes
	fake2 := &fakeStoreCapture{listed: []store.Signature{{ID: "sig-pass", PatternsJSON: "PASSWORD=\\w+", Priority: 0.9}}, returnErr: true}
	eng2 := &CBOMEngine{scanner: scanner.NewManager(scanner.NewGoDetector(), scanner.NewPythonDetector()), store: fake2}
	_, err = eng2.ProcessScan(context.Background(), input)
	if err != nil {
		t.Fatalf("ProcessScan error when store returns error: %v", err)
	}
	// even though persistence failed, engine should have attempted store call
	if len(fake2.stored) == 0 {
		t.Fatalf("expected attempted persistence even on error")
	}
}

// simpleErr for test
type simpleErr struct{ s string }

func (e *simpleErr) Error() string { return e.s }

// A09: the requested branch is the one scanned, and the CBOM records the branch
// that was actually cloned (the real default when none was requested).
func TestProcessRepo_ScansRequestedBranchAndRecordsIt(t *testing.T) {
	repoPath := filepath.Join(t.TempDir(), "repo")
	r, err := gg.PlainInit(repoPath, false)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := r.Worktree()
	sig := &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}
	commit := func(name, content string) {
		if err := os.WriteFile(filepath.Join(repoPath, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Add(name); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Commit("add "+name, &gg.CommitOptions{Author: sig}); err != nil {
			t.Fatal(err)
		}
	}
	commit("base.txt", "nothing")
	head, _ := r.Head()
	defaultBranch := head.Name().Short()
	if err := w.Checkout(&gg.CheckoutOptions{Branch: plumbing.NewBranchReferenceName("dev"), Create: true}); err != nil {
		t.Fatal(err)
	}
	commit("secret.txt", "PASSWORD=devonly")
	if err := w.Checkout(&gg.CheckoutOptions{Branch: plumbing.NewBranchReferenceName(defaultBranch)}); err != nil {
		t.Fatal(err)
	}

	run := func(input map[string]any) *fakeStoreCapture {
		fake := &fakeStoreCapture{listed: []store.Signature{{ID: "sig-pass", PatternsJSON: "PASSWORD=\\w+", Priority: 0.9}}}
		eng := &CBOMEngine{scanner: scanner.NewManager(scanner.NewGoDetector(), scanner.NewPythonDetector()), store: fake}
		input["repo"] = repoPath
		input["scanId"] = "00000000-0000-0000-0000-000000000002"
		if _, err := eng.ProcessScan(context.Background(), input); err != nil {
			t.Fatal(err)
		}
		return fake
	}
	fake := run(map[string]any{"branch": "dev"})
	if len(fake.stored) == 0 {
		t.Fatal("requested branch dev was not scanned (no detection from dev-only file)")
	}
	if got := fake.cboms[0].Metadata["branch"]; got != "dev" {
		t.Fatalf("recorded branch = %v, want dev", got)
	}
	fake = run(map[string]any{})
	if len(fake.stored) != 0 {
		t.Fatal("default branch must not contain the dev-only file")
	}
	if got := fake.cboms[0].Metadata["branch"]; got != defaultBranch {
		t.Fatalf("recorded branch = %v, want %s", got, defaultBranch)
	}
}
