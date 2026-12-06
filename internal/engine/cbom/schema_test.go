package cbom_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/cbom"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	endpoint "github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const (
	schemaDir      = "../../../testdata/schema/cyclonedx-1.6"
	schemaBase     = "http://cyclonedx.org/schema/"
	schemaRoot     = schemaBase + "bom-1.6.schema.json"
	fixtureCrypto  = "../../../testdata/fixtures/cryptoapp"
	signaturesPath = "../../../signatures"
)

// localLoader resolves the schema's $refs to the vendored copies; it never
// touches the network.
type localLoader struct{}

func (localLoader) Load(url string) (any, error) {
	name, ok := strings.CutPrefix(url, schemaBase)
	if !ok {
		return nil, fmt.Errorf("schema loader: refusing non-local url %q", url)
	}
	b, err := os.ReadFile(filepath.Join(schemaDir, name))
	if err != nil {
		return nil, err
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(b))
}

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.UseLoader(localLoader{})
	c.AssertFormat()
	sch, err := c.Compile(schemaRoot)
	if err != nil {
		t.Fatalf("compile CycloneDX 1.6 schema: %v", err)
	}
	return sch
}

// validateBOM validates raw CBOM JSON and fails with every violation listed.
func validateBOM(t *testing.T, sch *jsonschema.Schema, raw []byte) {
	t.Helper()
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("CBOM is not JSON: %v", err)
	}
	if err := sch.Validate(inst); err != nil {
		ve, ok := err.(*jsonschema.ValidationError)
		if !ok {
			t.Fatalf("validate: %v", err)
		}
		t.Fatalf("CBOM violates the CycloneDX 1.6 schema:\n%s", fmt.Sprintf("%#v", ve))
	}
}

func newStore(t *testing.T, seed bool) store.Store {
	t.Helper()
	st, err := store.NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if seed {
		if _, _, err := signatures.SeedSignatures(ctx, st, os.DirFS(signaturesPath), "."); err != nil {
			t.Fatalf("seed signatures: %v", err)
		}
	}
	return st
}

// sourceCBOM scans the cryptoapp fixture and returns the stored CBOM JSON.
func sourceCBOM(t *testing.T) []byte {
	t.Helper()
	st := newStore(t, true)
	scanID := uuid.NewV5(uuid.NamespaceDNS, "schema-source")
	job := models.ScanJob{ID: scanID, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}
	if err := st.CreateScanJob(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	root, _ := filepath.Abs(fixtureCrypto)
	eng := cbom.New(st, nil, "")
	if _, err := eng.ProcessScan(context.Background(), map[string]any{"path": root, "scanId": scanID.String(), "projectIdentifier": "p"}); err != nil {
		t.Fatalf("ProcessScan: %v", err)
	}
	env, err := st.GetCBOM(context.Background(), scanID)
	if err != nil || env == nil {
		t.Fatalf("GetCBOM: %v %v", env, err)
	}
	b, err := json.MarshalIndent(env.CycloneDX, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// endpointCBOM scans a local TLS server and returns the stored CBOM JSON.
func endpointCBOM(t *testing.T) []byte {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	st := newStore(t, false)
	pm := scan.NewProcessManager(cbom.New(st, nil, ""), st, nil, scan.DispatchInline)
	pm.SetEndpointDetector(endpoint.NewEndpointDetector(st))
	ctx := context.Background()
	scanID, _, err := pm.RequestEndpointScan(ctx, addr, "", false, "t")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(60 * time.Second)
	var job *models.ScanJob
	for time.Now().Before(deadline) {
		job, _ = st.GetScanJob(ctx, scanID)
		if job != nil && (job.Status == models.ScanStatusCompleted || job.Status == models.ScanStatusFailed) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if job == nil || job.Status != models.ScanStatusCompleted {
		t.Fatalf("scan did not complete: %+v", job)
	}
	env, err := st.GetCBOM(ctx, scanID)
	if err != nil || env == nil {
		t.Fatalf("GetCBOM: %v %v", env, err)
	}
	b, err := json.MarshalIndent(env.CycloneDX, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSchema_SourceScanCBOMIsValidCycloneDX16(t *testing.T) {
	sch := compileSchema(t)
	raw := sourceCBOM(t)
	if p := os.Getenv("MIRASEC_WRITE_SAMPLE"); p != "" {
		if err := os.WriteFile(p, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	validateBOM(t, sch, raw)
}

func TestSchema_EndpointScanCBOMIsValidCycloneDX16(t *testing.T) {
	sch := compileSchema(t)
	validateBOM(t, sch, endpointCBOM(t))
}

func TestSchema_RejectsInvalidBOM(t *testing.T) {
	// the validator must actually fail on a bad document
	sch := compileSchema(t)
	inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","bogus":1}`))
	if err := sch.Validate(inst); err == nil {
		t.Fatal("schema accepted a document with an unknown top-level property")
	}
	_ = io.Discard
}
