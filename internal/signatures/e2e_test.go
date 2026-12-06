package signatures

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// compositeFakeStore implements both the SignatureStore used by SeedSignatures
// and the store.Store methods needed by matchers so we can test seeding -> matching -> detection persistence.
type compositeFakeStore struct {
	signatures map[string]store.Signature
	detections []models.Detection
}

func (c *compositeFakeStore) CreateSignature(ctx context.Context, s store.Signature) error {
	c.signatures[s.ID] = s
	return nil
}
func (c *compositeFakeStore) UpdateSignature(ctx context.Context, s store.Signature) error {
	c.signatures[s.ID] = s
	return nil
}
func (c *compositeFakeStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	if s, ok := c.signatures[id]; ok {
		return &s, nil
	}
	return nil, nil
}

// ListSignatures returns all signatures for the requested language
func (c *compositeFakeStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	out := []store.Signature{}
	for _, s := range c.signatures {
		if s.Language == language {
			out = append(out, s)
		}
	}
	return out, nil
}

func (c *compositeFakeStore) StoreDetection(ctx context.Context, d models.Detection) error {
	c.detections = append(c.detections, d)
	return nil
}

// The rest of store.Store interface methods that are not used can be no-ops to satisfy compilation.
func (c *compositeFakeStore) EnsureSchema(ctx context.Context) error                      { return nil }
func (c *compositeFakeStore) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (c *compositeFakeStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (c *compositeFakeStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (c *compositeFakeStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (c *compositeFakeStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (c *compositeFakeStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (c *compositeFakeStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (c *compositeFakeStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (c *compositeFakeStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (c *compositeFakeStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (c *compositeFakeStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (c *compositeFakeStore) DeleteSignature(ctx context.Context, id string) error { return nil }
func (c *compositeFakeStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}
func (c *compositeFakeStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (c *compositeFakeStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (c *compositeFakeStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (c *compositeFakeStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (c *compositeFakeStore) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (c *compositeFakeStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}

// GetEndpointScanReport stub for tests
func (c *compositeFakeStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (c *compositeFakeStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (c *compositeFakeStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (c *compositeFakeStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (c *compositeFakeStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (c *compositeFakeStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}
func (c *compositeFakeStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

// Network discovery ingestion no-ops for composite fake store used in e2e tests
func (c *compositeFakeStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (c *compositeFakeStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (c *compositeFakeStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (c *compositeFakeStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestSeedAndMatchSignatures_E2E(t *testing.T) {
	// create tmp dir and copy our schema and a simple signature
	tmpdir, err := os.MkdirTemp("", "sig-e2e")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmpdir) }()

	schemaSrc := filepath.Join("..", "..", "signatures", "endpointscan", "rules.schema.json")
	schemaDst := filepath.Join(tmpdir, "rules.schema.json")
	sb, err := os.ReadFile(schemaSrc)
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	if err := os.WriteFile(schemaDst, sb, 0644); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	yamlContent := `signatureId: e2e-weak-proto
language: endpointscan
patterns:
  - signatureId: supports-sslv3
    type: tls_version
    value: SSLv3
    match: present
    severity: high
`
	file := filepath.Join(tmpdir, "weak-proto.yaml")
	if err := os.WriteFile(file, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	cfs := &compositeFakeStore{signatures: map[string]store.Signature{}}
	created, updated, err := SeedSignatures(context.Background(), cfs, os.DirFS(tmpdir), ".")
	if err != nil {
		t.Fatalf("SeedSignatures error: %v", err)
	}
	if created == 0 && updated == 0 {
		t.Fatalf("expected signature seeded, got created=%d updated=%d", created, updated)
	}

	// simulate detection results that show SSLv3 support
	results := []endpoint.ProtocolResult{{Name: "SSLv3", Supported: true}}
	scanID := uuid.NewV5(uuid.Nil, "e2e")
	matched, err := MatchAndPersistTLSSignatures(context.Background(), cfs, scanID, "example.com:443", results)
	if err != nil {
		t.Fatalf("MatchAndPersistTLSSignatures error: %v", err)
	}
	if matched == 0 {
		t.Fatalf("expected 1 matched signature, got %d", matched)
	}
	if len(cfs.detections) == 0 {
		t.Fatalf("expected at least one detection persisted")
	}
	// verify detection points to seeded signature
	if cfs.detections[0].ComponentName == "" {
		t.Fatalf("expected detection to reference signature id")
	}
}
