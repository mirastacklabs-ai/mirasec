package cbom_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	// regenerate the published example (only ever under docs/examples)
	if p := os.Getenv("MIRASEC_WRITE_SAMPLE"); p != "" {
		abs, err := filepath.Abs(p)
		if err != nil || !strings.Contains(filepath.ToSlash(abs), "/docs/examples/") {
			t.Fatalf("MIRASEC_WRITE_SAMPLE must point under docs/examples, got %q", p)
		}
		if err := os.WriteFile(abs, append(raw, '\n'), 0o644); err != nil {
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
	// the validator must actually fail on each kind of violation we have hit
	sch := compileSchema(t)
	comp := func(extra string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"x","bom-ref":"r",` + extra + `}]}`
	}
	cases := map[string]string{
		"unknown top-level key": `{"bomFormat":"CycloneDX","specVersion":"1.6","bogus":1}`,
		"root x-mirasec key":    `{"bomFormat":"CycloneDX","specVersion":"1.6","x-mirasec-foo":{}}`,
		"missing bomFormat":     `{"specVersion":"1.6"}`,
		"primitive symmetric":   comp(`"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"symmetric"}}`),
		"cryptoFunctions sig":   comp(`"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","cryptoFunctions":["sig"]}}`),
		"component language":    comp(`"language":"go"`),
	}
	for name, doc := range cases {
		inst, err := jsonschema.UnmarshalJSON(strings.NewReader(doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := sch.Validate(inst); err == nil {
			t.Errorf("%s: schema accepted an invalid document", name)
		}
	}
}

// algRows is the full algorithm mapping contract. Every row is generated by
// both the source and endpoint paths and validated against the schema.
var algRows = []struct {
	name      string
	keySize   any
	primitive string
	funcs     []string // required cryptoFunctions (subset)
	oid       string   // "" = not checked
}{
	{"RSA", 2048, "pke", []string{"encrypt", "decrypt"}, "1.2.840.113549.1.1.1"},
	{"RSA-PSS", 2048, "signature", []string{"sign", "verify"}, "1.2.840.113549.1.1.10"},
	{"RSA-PKCS1-SHA256", nil, "signature", []string{"sign"}, ""},
	{"RSA-OAEP", 2048, "pke", []string{"encrypt", "decrypt"}, ""},
	{"ECDSA", 256, "signature", []string{"sign", "verify"}, ""},
	{"ECDH", nil, "key-agree", []string{"keyderive"}, ""},
	{"ECDHE", nil, "key-agree", []string{"keyderive"}, ""},
	{"X25519", nil, "key-agree", []string{"keyderive"}, ""},
	{"X448", nil, "key-agree", []string{"keyderive"}, ""},
	{"DH", 2048, "key-agree", []string{"keyderive"}, ""},
	{"DHE", nil, "key-agree", []string{"keyderive"}, ""},
	{"Ed25519", nil, "signature", []string{"sign", "verify"}, "1.3.101.112"},
	{"Ed448", nil, "signature", []string{"sign", "verify"}, "1.3.101.113"},
	{"ML-KEM-768", nil, "kem", []string{"encapsulate", "decapsulate"}, ""},
	{"Kyber512", nil, "kem", []string{"encapsulate", "decapsulate"}, ""},
	{"ML-DSA-65", nil, "signature", []string{"sign", "verify"}, ""},
	{"Dilithium3", nil, "signature", []string{"sign", "verify"}, ""},
	{"SLH-DSA-SHA2-128s", nil, "signature", []string{"sign", "verify"}, ""},
	{"SPHINCS+", nil, "signature", []string{"sign", "verify"}, ""},
	{"Falcon-512", nil, "signature", []string{"sign", "verify"}, ""},
	{"FN-DSA", nil, "signature", []string{"sign", "verify"}, ""},
	{"AES", 256, "block-cipher", []string{"encrypt", "decrypt"}, ""},
	{"AES-256-CBC", nil, "block-cipher", []string{"encrypt", "decrypt"}, "2.16.840.1.101.3.4.1.42"},
	{"AES-128-GCM", nil, "ae", []string{"encrypt", "decrypt"}, "2.16.840.1.101.3.4.1.6"},
	{"AES-256-CCM", nil, "ae", []string{"encrypt", "decrypt"}, ""},
	{"ChaCha20", nil, "stream-cipher", []string{"encrypt", "decrypt"}, ""},
	{"ChaCha20-Poly1305", nil, "ae", []string{"encrypt", "decrypt"}, ""},
	{"DES", nil, "block-cipher", []string{"encrypt", "decrypt"}, ""},
	{"3DES", nil, "block-cipher", []string{"encrypt", "decrypt"}, ""},
	{"Blowfish", nil, "block-cipher", []string{"encrypt", "decrypt"}, ""},
	{"RC4", nil, "stream-cipher", []string{"encrypt", "decrypt"}, ""},
	{"MD4", nil, "hash", []string{"digest"}, ""},
	{"MD5", nil, "hash", []string{"digest"}, ""},
	{"SHA-1", nil, "hash", []string{"digest"}, "1.3.14.3.2.26"},
	{"SHA-256", nil, "hash", []string{"digest"}, "2.16.840.1.101.3.4.2.1"},
	{"SHA-512", nil, "hash", []string{"digest"}, "2.16.840.1.101.3.4.2.3"},
	{"SHA3-256", nil, "hash", []string{"digest"}, "2.16.840.1.101.3.4.2.8"},
	{"SHAKE128", nil, "xof", []string{"digest"}, "2.16.840.1.101.3.4.2.11"},
	{"HMAC-SHA256", nil, "mac", []string{"tag"}, "1.2.840.113549.2.9"},
	{"HKDF", nil, "kdf", []string{"keyderive"}, ""},
	{"PBKDF2", nil, "kdf", []string{"keyderive"}, ""},
	{"scrypt", nil, "kdf", []string{"keyderive"}, ""},
	{"argon2id", nil, "kdf", []string{"keyderive"}, ""},
	{"SHA256withRSA", nil, "signature", []string{"sign", "verify"}, "1.2.840.113549.1.1.11"},
	{"SHA256withECDSA", nil, "signature", []string{"sign", "verify"}, "1.2.840.10045.4.3.2"},
	{"SHA256withECDSAinP1363Format", nil, "signature", []string{"sign", "verify"}, ""},
	{"RS256", nil, "signature", []string{"sign", "verify"}, ""},
	{"PS256", nil, "signature", []string{"sign", "verify"}, ""},
	{"ES256", nil, "signature", []string{"sign", "verify"}, ""},
	{"EC", nil, "signature", []string{"sign", "verify"}, ""},
	{"SecureRandom", nil, "drbg", []string{"generate"}, ""},
	{"SHA1PRNG", nil, "drbg", []string{"generate"}, ""},
	{"DRBG", nil, "drbg", []string{"generate"}, ""},
	{"NativePRNG", nil, "drbg", []string{"generate"}, ""},
	{"frobnicate-9000", nil, "other", nil, ""},
}

func TestSchema_AlgorithmMappingRowsAreValidAndCorrect(t *testing.T) {
	sch := compileSchema(t)
	paths := map[string]func(string, any) map[string]any{
		"source":   cbom.CanonicalizeAlgorithm,
		"endpoint": cbom.EndpointAlgorithmProps,
	}
	for pathName, gen := range paths {
		for _, r := range algRows {
			cp := gen(r.name, r.keySize)
			ap, _ := cp["algorithmProperties"].(map[string]any)
			if ap == nil {
				t.Errorf("%s/%s: no algorithmProperties", pathName, r.name)
				continue
			}
			if got := ap["primitive"]; got != r.primitive {
				t.Errorf("%s/%s: primitive = %v, want %s", pathName, r.name, got, r.primitive)
			}
			have := map[string]bool{}
			fs, _ := ap["cryptoFunctions"].([]string)
			for _, f := range fs {
				have[f] = true
			}
			for _, f := range r.funcs {
				if !have[f] {
					t.Errorf("%s/%s: cryptoFunctions %v missing %q", pathName, r.name, fs, f)
				}
			}
			if r.oid != "" && cp["oid"] != r.oid {
				t.Errorf("%s/%s: oid = %v, want %s", pathName, r.name, cp["oid"], r.oid)
			}
			doc := map[string]any{
				"bomFormat": "CycloneDX", "specVersion": "1.6",
				"components": []any{map[string]any{"type": "cryptographic-asset", "name": r.name, "bom-ref": "ref-" + r.name, "cryptoProperties": cp}},
			}
			raw, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			t.Run(pathName+"/"+r.name, func(t *testing.T) { validateBOM(t, sch, raw) })
		}
	}
}
