package signatures

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

var rulesSchema = []byte(`{
	"$schema": "http://json-schema.org/draft-07/schema#",
	"type": "object",
	"required": ["signatureId", "language"],
	"properties": {
		"signatureId": {"type": "string"},
		"language": {"type": "string"},
		"patterns": {
			"type": "array",
			"items": {
				"type": "object",
				"required": ["signatureId", "type", "value"],
				"properties": {
					"signatureId": {"type": "string"},
					"type": {"type": "string"},
					"value": {"type": "string"}
				}
			}
		}
	}
}`)

// fakeStore implements the small signature store contract used by the loader.
type fakeStore struct {
	existing *store.Signature
	// existingByObjectID simulates fetching by object UUID
	existingByObjectID *store.Signature
	created            []*store.Signature
	updated            []*store.Signature
	createErr          error
}

func (f *fakeStore) CreateSignature(ctx context.Context, s store.Signature) error {
	f.created = append(f.created, &s)
	return f.createErr
}
func (f *fakeStore) UpdateSignature(ctx context.Context, s store.Signature) error {
	f.updated = append(f.updated, &s)
	return nil
}
func (f *fakeStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	if f.existingByObjectID != nil && id == f.existingByObjectID.ID {
		return f.existingByObjectID, nil
	}
	return f.existing, nil
}

// The loader previously accepted the full store.Store interface; implement
// no-op variants here so the test file can compile if other methods are
// referenced by other helpers in the package.
func (f *fakeStore) EnsureSchema(ctx context.Context) error                      { return nil }
func (f *fakeStore) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (f *fakeStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error { return nil }
func (f *fakeStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeStore) StoreDetection(ctx context.Context, detection models.Detection) error { return nil }
func (f *fakeStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error    { return nil }
func (f *fakeStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

func (f *fakeStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (f *fakeStore) DeleteSignature(ctx context.Context, id string) error { return nil }
func (f *fakeStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// Crypto / Quantum stubs for test compatibility
func (f *fakeStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error { return nil }
func (f *fakeStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (f *fakeStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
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
func (f *fakeStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops to satisfy extended store.Store in tests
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

func TestSeedSignatures_CreateAndSkipAndUpdate(t *testing.T) {
	ctx := context.Background()
	tmpdir, err := os.MkdirTemp("", "sigtest")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmpdir) }()

	// write embedded schema to temp dir
	schemaDst := filepath.Join(tmpdir, "rules.schema.json")
	if err := os.WriteFile(schemaDst, rulesSchema, 0644); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	// valid YAML file
	yamlContent := "signatureId: test-sig\n" +
		"language: generic\n" +
		"patterns:\n" +
		"  - signatureId: p1\n" +
		"    type: regex\n" +
		"    value: \"abc\"\n"
	file := filepath.Join(tmpdir, "test1.yaml")
	if err := os.WriteFile(file, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	// prepare fake store with no existing signature => should create
	fs := &fakeStore{existing: nil}
	// sanity-check file written
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("expected signature file present: %v", err)
	}
	// (no-op) directory entries verified by earlier stat check
	created, updated, err := SeedSignatures(ctx, fs, os.DirFS(tmpdir), ".")
	if err != nil {
		t.Fatalf("seed error: %v", err)
	}
	if created != 1 || updated != 0 {
		t.Fatalf("expected created=1 updated=0 got created=%d updated=%d", created, updated)
	}
	if len(fs.created) != 1 {
		t.Fatalf("expected CreateSignature called once")
	}

	// Now set existing to match incoming rule -> should skip
	doc := map[string]any{
		"signatureId": "test-sig",
		"language":    "generic",
		"patterns":    []any{map[string]any{"signatureId": "p1", "type": "regex", "value": "abc"}},
	}
	rj, _ := json.Marshal(doc)
	patterns := doc["patterns"]
	pj, _ := json.Marshal(patterns)
	fs2 := &fakeStore{existing: &store.Signature{ID: "test-sig", RuleJSON: string(rj), PatternsJSON: string(pj)}}
	created, updated, err = SeedSignatures(ctx, fs2, os.DirFS(tmpdir), ".")
	if err != nil {
		t.Fatalf("seed error: %v", err)
	}
	if created != 0 || updated != 0 {
		t.Fatalf("expected skip (created=0 updated=0) got created=%d updated=%d", created, updated)
	}

	// Now change existing so update is required
	fs3 := &fakeStore{existing: &store.Signature{ID: "test-sig", RuleJSON: "{}", PatternsJSON: string(pj)}}
	created, updated, err = SeedSignatures(ctx, fs3, os.DirFS(tmpdir), ".")
	if err != nil {
		t.Fatalf("seed error: %v", err)
	}
	if created != 0 || updated != 1 {
		t.Fatalf("expected update (created=0 updated=1) got created=%d updated=%d", created, updated)
	}
}

func TestSeedSignatures_SchemaFail(t *testing.T) {
	ctx := context.Background()
	tmpdir, err := os.MkdirTemp("", "sigtest2")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmpdir) }()

	// write embedded schema to temp dir
	schemaDst := filepath.Join(tmpdir, "rules.schema.json")
	if err := os.WriteFile(schemaDst, rulesSchema, 0644); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	// invalid YAML missing signatureId
	bad := `language: generic
patterns:
  - signatureId: p1
    type: regex
    value: "abc"
`
	file := filepath.Join(tmpdir, "bad.yaml")
	if err := os.WriteFile(file, []byte(bad), 0644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	fs := &fakeStore{}
	created, updated, err := SeedSignatures(ctx, fs, os.DirFS(tmpdir), ".")
	if err != nil {
		t.Fatalf("expected no fatal error from SeedSignatures, got: %v", err)
	}
	if created != 0 || updated != 0 {
		t.Fatalf("expected created=0 updated=0 on schema failure, got created=%d updated=%d", created, updated)
	}
}

func TestSeedSignatures_CreateAlreadyExists_Updates(t *testing.T) {
	ctx := context.Background()
	tmpdir, err := os.MkdirTemp("", "sigtest3")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(tmpdir) }()

	// write embedded schema to temp dir
	schemaDst := filepath.Join(tmpdir, "rules.schema.json")
	if err := os.WriteFile(schemaDst, rulesSchema, 0644); err != nil {
		t.Fatalf("write schema: %v", err)
	}

	// valid YAML file
	yamlContent := "signatureId: test-sig\n" +
		"language: generic\n" +
		"patterns:\n" +
		"  - signatureId: p1\n" +
		"    type: regex\n" +
		"    value: \"abc\"\n"
	file := filepath.Join(tmpdir, "test1.yaml")
	if err := os.WriteFile(file, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	// simulate CreateSignature returning an "already exists" error where the
	// conflicting object id is the deterministic UUID used by the store
	objID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("signature:%s", "test-sig")).String()
	createErr := fmt.Errorf("id '%s' already exists", objID)

	// existing signature present in store (older/empty RuleJSON -> needs update)
	doc := map[string]any{
		"signatureId": "test-sig",
		"language":    "generic",
		"patterns":    []any{map[string]any{"signatureId": "p1", "type": "regex", "value": "abc"}},
	}
	patterns := doc["patterns"]
	pj, _ := json.Marshal(patterns)

	// initial lookup by slug should return nil (simulate not found)
	// subsequent lookup by object id should return the existing object
	fs := &fakeStore{existing: nil, existingByObjectID: &store.Signature{ID: objID, RuleJSON: "{}", PatternsJSON: string(pj)}, createErr: createErr}

	created, updated, err := SeedSignatures(ctx, fs, os.DirFS(tmpdir), ".")
	if err != nil {
		t.Fatalf("seed error: %v", err)
	}
	if created != 0 || updated != 1 {
		t.Fatalf("expected created=0 updated=1 got created=%d updated=%d", created, updated)
	}
	if len(fs.updated) != 1 {
		t.Fatalf("expected UpdateSignature called once")
	}
	if fs.updated[0].ID != objID {
		t.Fatalf("expected update to use object id %s, got %s", objID, fs.updated[0].ID)
	}
}
