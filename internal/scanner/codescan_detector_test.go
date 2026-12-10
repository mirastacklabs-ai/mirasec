package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestCompileSignatureRegex_AutoDotAllAndTags(t *testing.T) {
	sig := store.Signature{Tags: []string{}}
	pattern := "foo\nbar"
	re, err := compileSignatureRegex(pattern, sig)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}
	if !re.MatchString("foo\nbar") {
		t.Fatalf("expected dotall behavior for multiline pattern")
	}

	sig2 := store.Signature{Tags: []string{"case-insensitive"}}
	re2, err := compileSignatureRegex("FOO", sig2)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}
	if !re2.MatchString("foo") {
		t.Fatalf("expected case-insensitive match")
	}

	sig3 := store.Signature{Metadata: map[string]any{"flags": "i,s"}}
	re3, err := compileSignatureRegex("A.*B", sig3)
	if err != nil {
		t.Fatalf("compile error: %v", err)
	}
	if !re3.MatchString("a\nB") {
		t.Fatalf("expected flags from metadata to enable dotall and case-insensitive")
	}
}

// minimal fake store for detector tests: only ListSignatures is used
type fakeStoreForDetector struct {
	sigs []store.Signature
}

func (f *fakeStoreForDetector) EnsureSchema(ctx context.Context) error { return nil }
func (f *fakeStoreForDetector) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	return nil
}
func (f *fakeStoreForDetector) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeStoreForDetector) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (f *fakeStoreForDetector) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) StoreDetection(ctx context.Context, detection models.Detection) error {
	return nil
}
func (f *fakeStoreForDetector) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (f *fakeStoreForDetector) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}

func (f *fakeStoreForDetector) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreForDetector) CreateSignature(ctx context.Context, s store.Signature) error {
	return nil
}
func (f *fakeStoreForDetector) UpdateSignature(ctx context.Context, s store.Signature) error {
	return nil
}
func (f *fakeStoreForDetector) DeleteSignature(ctx context.Context, id string) error { return nil }
func (f *fakeStoreForDetector) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return f.sigs, nil
}
func (f *fakeStoreForDetector) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// Crypto/Quantum stubs (no-op) to satisfy store.Store interface in tests
func (f *fakeStoreForDetector) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}

func (f *fakeStoreForDetector) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}

func (f *fakeStoreForDetector) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (f *fakeStoreForDetector) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}

// GetEndpointScanReport stub for tests
func (f *fakeStoreForDetector) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (f *fakeStoreForDetector) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeStoreForDetector) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeStoreForDetector) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for tests
func (f *fakeStoreForDetector) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreForDetector) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreForDetector) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeStoreForDetector) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestDetector_RegexMatch(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "sample.txt"), []byte("this contains PASSWORD=secret"), 0644)

	// legacy newline-split pattern fallback will be used when PatternsJSON isn't JSON
	fake := &fakeStoreForDetector{sigs: []store.Signature{{ID: "sig-pass", PatternsJSON: "PASSWORD=\\w+", Priority: 0.8}}}
	d := NewCodescanDetector(fake)
	comps, err := d.Detect(context.Background(), tmp)
	if err != nil {
		t.Fatalf("detect error: %v", err)
	}
	if len(comps) == 0 {
		t.Fatalf("expected at least one detection")
	}
}

func TestDetector_ManifestMatch(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "package.json"), []byte(`{"name":"example"}`), 0644)

	fake := &fakeStoreForDetector{sigs: []store.Signature{{ID: "sig-pkg", PatternsJSON: "manifest:package.json", Priority: 0.5}}}
	d := NewCodescanDetector(fake)
	comps, err := d.Detect(context.Background(), tmp)
	if err != nil {
		t.Fatalf("detect error: %v", err)
	}
	if len(comps) == 0 {
		t.Fatalf("expected at least one detection")
	}
}

// TestDetector_FiltersEndpointScanSignatures verifies that the codescan detector
// correctly excludes endpointscan signatures and only processes source code signatures
func TestDetector_FiltersEndpointScanSignatures(t *testing.T) {
	tmp := t.TempDir()
	// Create a test file with some content that might match patterns
	_ = os.WriteFile(filepath.Join(tmp, "test.java"), []byte("import java.security.MessageDigest;\nclass Test {}"), 0644)

	// Create a mix of signatures: some for source code languages and some for endpointscan
	fake := &fakeStoreForDetector{sigs: []store.Signature{
		// Source code signatures that should be included
		{ID: "java-sig", Language: "java", PatternsJSON: `[{"type":"regex","value":"import java\\.security\\.","signatureId":"java-sec"}]`, Priority: 0.8},
		{ID: "python-sig", Language: "python", PatternsJSON: `[{"type":"regex","value":"import hashlib","signatureId":"python-hash"}]`, Priority: 0.7},
		{ID: "generic-sig", Language: "generic", PatternsJSON: `[{"type":"regex","value":"password","signatureId":"generic-pwd"}]`, Priority: 0.6},

		// HTTP endpoint scan signatures that should be excluded
		{ID: "http-sig1", Language: "endpointscan", PatternsJSON: `[{"type":"cipher_component","value":"RSA","match":"equals","signatureId":"rsa-sig"}]`, Priority: 0.9},
		{ID: "http-sig2", Language: "endpointscan", PatternsJSON: `[{"type":"header","value":"X-Frame-Options","signatureId":"frame-opts"}]`, Priority: 0.8},

		// Another source code signature
		{ID: "go-sig", Language: "go", PatternsJSON: `[{"type":"regex","value":"crypto/md5","signatureId":"go-md5"}]`, Priority: 0.5},
	}}

	d := NewCodescanDetector(fake)
	detections, err := d.Detect(context.Background(), tmp)
	if err != nil {
		t.Fatalf("detect error: %v", err)
	}

	// Verify that we get detections (the java signature should match)
	if len(detections) == 0 {
		t.Fatal("expected at least one detection from java signature")
	}

	// Verify that none of the detections came from endpointscan signatures
	// ComponentName contains the signature ID
	for _, detection := range detections {
		if detection.ComponentName == "http-sig1" || detection.ComponentName == "http-sig2" {
			t.Errorf("detected pattern from endpointscan signature: %s (this should be filtered out)", detection.ComponentName)
		}
	}

	// The detection should be from the java signature
	foundJavaDetection := false
	for _, detection := range detections {
		if detection.ComponentName == "java-sig" {
			foundJavaDetection = true
			break
		}
	}
	if !foundJavaDetection {
		t.Error("expected to find detection from java source code signature")
	}
}

// TestDetector_CancelledContextDoesNotLeakFeeder verifies a cancelled job
// returns promptly and the file-feeder goroutine terminates (closes fileCh).
func TestDetector_CancelledContextDoesNotLeakFeeder(t *testing.T) {
	tmp := t.TempDir()
	for i := 0; i < 600; i++ {
		_ = os.WriteFile(filepath.Join(tmp, fmt.Sprintf("f%d.txt", i)), []byte("PASSWORD=x"), 0644)
	}
	fake := &fakeStoreForDetector{sigs: []store.Signature{{ID: "sig-pass", PatternsJSON: "PASSWORD=\\w+", Priority: 0.8}}}
	d := NewCodescanDetector(fake)
	d.NumWorkers = 1
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := runtime.NumGoroutine()
	done := make(chan struct{})
	go func() { _, _ = d.Detect(ctx, tmp); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Detect hung on a cancelled context")
	}
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > before && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		t.Fatalf("goroutine leak after cancelled Detect: before=%d after=%d", before, n)
	}
}

// Q05: a cancelled context is an error, never a partial success.
func TestDetector_CancelledContextReturnsError(t *testing.T) {
	tmp := t.TempDir()
	for i := 0; i < 50; i++ {
		_ = os.WriteFile(filepath.Join(tmp, fmt.Sprintf("f%d.txt", i)), []byte("PASSWORD=x"), 0644)
	}
	fake := &fakeStoreForDetector{sigs: []store.Signature{{ID: "sig-pass", PatternsJSON: "PASSWORD=\\w+", Priority: 0.8}}}
	d := NewCodescanDetector(fake)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Detect(ctx, tmp); !errors.Is(err, context.Canceled) {
		t.Fatalf("Detect on cancelled ctx err = %v, want context.Canceled", err)
	}
}

// A CryptoPP::RSA match is named by its captured class, so it classifies as RSA.
func TestDetector_CryptoPPClassNamedByCapture(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, "a.cpp"), []byte("CryptoPP::RSA::PrivateKey k;\n"), 0644)
	fake := &fakeStoreForDetector{sigs: []store.Signature{{ID: "cpp-crypto-symbols", Language: "cpp",
		PatternsJSON: `[{"type":"regex","value":"\\bCryptoPP::(AES|RSA|AutoSeededRandomPool|GCM)\\b","signatureId":"cryptopp-classes"}]`, Priority: 0.8}}}
	dets, err := NewCodescanDetector(fake).Detect(context.Background(), tmp)
	if err != nil || len(dets) == 0 {
		t.Fatalf("dets=%d err=%v", len(dets), err)
	}
	_, findings := ProduceCryptoAssetsAndFindings(uuid.Nil, dets, "")
	if !findings[0].Vulnerable {
		t.Fatalf("CryptoPP::RSA must classify vulnerable (component %q)", dets[0].ComponentName)
	}
}

// A panic while scanning one file must surface as an error, not kill the process.
func TestDetector_WorkerPanicBecomesError(t *testing.T) {
	tmp := t.TempDir()
	for i := 0; i < 20; i++ {
		_ = os.WriteFile(filepath.Join(tmp, fmt.Sprintf("f%d.txt", i)), []byte("PASSWORD=x"), 0644)
	}
	scanFileHook = func(string) { panic("detector bug") }
	defer func() { scanFileHook = nil }()
	fake := &fakeStoreForDetector{sigs: []store.Signature{{ID: "sig-pass", PatternsJSON: "PASSWORD=\\w+", Priority: 0.8}}}
	_, err := NewCodescanDetector(fake).Detect(context.Background(), tmp)
	if err == nil || !strings.Contains(err.Error(), "detector bug") {
		t.Fatalf("err = %v, want panic message", err)
	}
}

// A08: a config.yaml inside the scanned tree (the process cwd in MCP/Action
// mode) or named by CONFIG_PATH must never change what is scanned.
func TestDetector_IgnoresConfigFromScannedTree(t *testing.T) {
	tmp := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tmp, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(tmp, "src", "a.txt"), []byte("PASSWORD=x"), 0o644)
	cfg := "scan:\n  ignoreDirs: [src]\n  ignoreExts: [txt]\n"
	_ = os.WriteFile(filepath.Join(tmp, "config.yaml"), []byte(cfg), 0o644)
	t.Setenv("CONFIG_PATH", filepath.Join(tmp, "config.yaml"))
	old, _ := os.Getwd()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()

	fake := &fakeStoreForDetector{sigs: []store.Signature{{ID: "sig-pass", PatternsJSON: "PASSWORD=\\w+", Priority: 0.8}}}
	dets, err := NewCodescanDetector(fake).Detect(context.Background(), tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 1 {
		t.Fatalf("scanned-tree config.yaml changed the scan: %d detections, want 1", len(dets))
	}

	// ignore lists injected by mirasec itself still work
	d := NewCodescanDetector(fake)
	d.IgnoreDirs = []string{"src"}
	if dets, _ = d.Detect(context.Background(), tmp); len(dets) != 0 {
		t.Fatalf("injected IgnoreDirs ignored: %d detections", len(dets))
	}
}

// jcaSig is a minimal Java signature with one capture-group pattern per entry.
func jcaSig(id string, priority float64, patterns ...string) store.Signature {
	var parts []string
	for _, p := range patterns {
		b, _ := json.Marshal(p)
		parts = append(parts, `{"type":"regex","value":`+string(b)+`}`)
	}
	return store.Signature{ID: id, Language: "java", Priority: priority,
		PatternsJSON: "[" + strings.Join(parts, ",") + "]"}
}

func detectDir(t *testing.T, sigs []store.Signature, workers int, files map[string]string) []models.Detection {
	t.Helper()
	tmp := t.TempDir()
	for name, body := range files {
		p := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	d := NewCodescanDetector(&fakeStoreForDetector{sigs: sigs})
	d.NumWorkers = workers
	dets, err := d.Detect(context.Background(), tmp)
	if err != nil {
		t.Fatal(err)
	}
	return dets
}

const kpgPattern = `\bKeyPairGenerator\.getInstance\s*\(\s*"([^"\n]+)"`

func TestDetector_ReportsEveryMatchInAFile(t *testing.T) {
	src := "class G {\n  void m() throws Exception {\n    // x\n    KeyPairGenerator.getInstance(\"RSA\");\n    KeyPairGenerator.getInstance(\"EC\");\n    KeyPairGenerator.getInstance(\"DSA\");\n  }\n}\n"
	dets := detectDir(t, []store.Signature{jcaSig("kpg", 9, kpgPattern)}, 2, map[string]string{"Gen.java": src})
	var got []string
	for _, d := range dets {
		got = append(got, fmt.Sprintf("%s@%d", d.ComponentName, d.Evidence[0].LineStart))
	}
	if strings.Join(got, ",") != "RSA@4,EC@5,DSA@6" {
		t.Fatalf("got %v, want RSA@4,EC@5,DSA@6", got)
	}
}

func TestDetector_EveryPatternOfASignatureIsEvaluated(t *testing.T) {
	src := "class A {\n  Object b = \"BBB\";\n  int x;\n  int y;\n  Object a = \"AAA\";\n}\n"
	sig := jcaSig("two", 1, `"(AAA)"`, `"(BBB)"`)
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"A.java": src})
	if len(dets) != 2 || dets[0].ComponentName != "BBB" || dets[1].ComponentName != "AAA" {
		t.Fatalf("want BBB (line 2) then AAA (line 5), got %+v", dets)
	}
}

func TestDetector_SnippetIsTheSourceLineNotTheNextLine(t *testing.T) {
	src := "class T {\n  void m() { KeyPairGenerator.getInstance(\"RSA\") }\n}\n"
	sig := jcaSig("kpg", 9, `\bKeyPairGenerator\.getInstance\s*\(\s*"([^"\n]+)"\s*\)\s*([^;\n]*)`)
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"T.java": src})
	if len(dets) != 1 {
		t.Fatalf("dets=%d", len(dets))
	}
	if got := dets[0].Evidence[0].Snippet; got != `void m() { KeyPairGenerator.getInstance("RSA") }` {
		t.Fatalf("snippet = %q", got)
	}
}

func TestDetector_ConfidenceFromPatternNotPriority(t *testing.T) {
	sig := store.Signature{ID: "c", Language: "java", Priority: 9,
		PatternsJSON: `[{"type":"regex","value":"\"(AAA)\"","confidence":0.6},{"type":"regex","value":"\"(BBB)\""}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"A.java": "\"AAA\"\n\"BBB\"\n"})
	if len(dets) != 2 || dets[0].Confidence != 0.6 || dets[1].Confidence != 0.5 {
		t.Fatalf("confidences: %+v", dets)
	}
}

func TestDetector_OutputOrderIsDeterministic(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 30; i++ {
		files[fmt.Sprintf("p/F%02d.java", i)] = "KeyPairGenerator.getInstance(\"RSA\");\nKeyPairGenerator.getInstance(\"EC\");\n"
	}
	sigs := []store.Signature{jcaSig("kpg", 9, kpgPattern)}
	key := func(dets []models.Detection) string {
		var b strings.Builder
		for _, d := range dets {
			e := d.Evidence[0]
			fmt.Fprintf(&b, "%s|%d|%d|%s\n", filepath.Base(e.File), e.LineStart, e.Offset, d.ComponentName)
		}
		return b.String()
	}
	tmpFiles := files
	a := key(detectDir(t, sigs, 8, tmpFiles))
	b := key(detectDir(t, sigs, 8, tmpFiles))
	if a != b {
		t.Fatalf("output order differs between runs:\n%s\n---\n%s", a, b)
	}
}

func sigWithPatterns(id, lang, patternsJSON string) store.Signature {
	return store.Signature{ID: id, Language: lang, PatternsJSON: patternsJSON}
}

func TestDetector_PatternNameAndAssetType(t *testing.T) {
	src := "SecureRandom r = new SecureRandom();\nKeyPairGenerator.getInstance(\"RSA\");\nnothing here\n"
	sigs := []store.Signature{
		sigWithPatterns("sr", "java", `[{"type":"regex","value":"\\bnew\\s+SecureRandom\\s*\\(","name":"SecureRandom","assetType":"algorithm"}]`),
		// a capture group wins over name
		sigWithPatterns("kp", "java", `[{"type":"regex","value":"\\bKeyPairGenerator\\.getInstance\\(\"([A-Z]+)\"","name":"Ignored"}]`),
		// no capture, no name: a hint
		sigWithPatterns("hint", "java", `[{"type":"regex","value":"nothing here"}]`),
		sigWithPatterns("lib", "java", `[{"type":"regex","value":"\\bSecureRandom r\\b","name":"org.example","assetType":"library"}]`),
	}
	dets := detectDir(t, sigs, 1, map[string]string{"A.java": src})
	by := map[string]models.Detection{}
	for _, d := range dets {
		sid, _ := d.Metadata["signatureId"].(string)
		by[sid] = d
	}
	if by["sr"].ComponentName != "SecureRandom" {
		t.Fatalf("name pattern: %q", by["sr"].ComponentName)
	}
	if by["kp"].ComponentName != "RSA" {
		t.Fatalf("capture must win over name: %q", by["kp"].ComponentName)
	}
	if h, _ := by["hint"].Metadata["hint"].(bool); !h {
		t.Fatalf("capture-less, name-less pattern must be a hint: %+v", by["hint"])
	}
	if h, _ := by["sr"].Metadata["hint"].(bool); h {
		t.Fatal("named pattern must not be a hint")
	}
	if at, _ := by["lib"].Metadata["assetType"].(string); at != "library" {
		t.Fatalf("assetType = %v", by["lib"].Metadata["assetType"])
	}
}

func TestDetector_ManifestMatchesAreHints(t *testing.T) {
	dets := detectDir(t, []store.Signature{{ID: "pkg", PatternsJSON: "manifest:package.json"}}, 1,
		map[string]string{"package.json": "{}"})
	if len(dets) != 1 {
		t.Fatalf("dets=%d", len(dets))
	}
	if h, _ := dets[0].Metadata["hint"].(bool); !h {
		t.Fatalf("manifest match must be a hint: %+v", dets[0].Metadata)
	}
}

func TestDetector_JVMLanguageFamilySharesJavaRules(t *testing.T) {
	call := "KeyPairGenerator.getInstance(\"RSA\")\n"
	dets := detectDir(t, []store.Signature{jcaSig("kpg", 9, kpgPattern)}, 2, map[string]string{
		"a/P.scala":  "package b\n\nobject P { java.security." + call + "}\n",
		"a/K.kt":     "package b\nfun f() = " + call,
		"a/X.groovy": "package b\n" + call,
		"a/S.sc":     call,
		"a/Y.py":     call,
	})
	got := map[string]string{}
	for _, d := range dets {
		got[filepath.Base(d.Evidence[0].File)] = d.Language
	}
	want := map[string]string{"P.scala": "scala", "K.kt": "kotlin", "X.groovy": "groovy", "S.sc": "scala"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v (a .py file must not match Java rules)", got, want)
	}
	for f, l := range want {
		if got[f] != l {
			t.Fatalf("%s: language %q, want %q (all: %v)", f, got[f], l, got)
		}
	}
}

func TestLanguageCompatible(t *testing.T) {
	cases := []struct {
		sig, file string
		want      bool
	}{
		{"java", "java", true}, {"Java", "java", true}, {"java", "kotlin", true}, {"java", "scala", true},
		{"java", "groovy", true}, {"java", "python", false}, {"java", "go", false}, {"kotlin", "java", false},
		{"", "python", true}, {"java", "", false}, {"generic", "", true}, {"go", "go", true},
		{"c", "cpp", true}, {"cpp", "c", true}, {"javascript", "typescript", true}, {"typescript", "javascript", true},
		{"go", "", false}, {"python", "c", false},
	}
	for _, c := range cases {
		if got := languageCompatible(c.sig, c.file); got != c.want {
			t.Errorf("languageCompatible(%q,%q) = %v, want %v", c.sig, c.file, got, c.want)
		}
	}
}

func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	tmp := t.TempDir()
	for name, body := range files {
		p := filepath.Join(tmp, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return tmp
}

// A scan stops collecting at the per-scan cap and counts every dropped match
// (per-file cap and per-scan cap alike), not the number of capped patterns.
func TestDetector_PerScanCapCountsDroppedMatches(t *testing.T) {
	old := maxDetectionsPerScan
	maxDetectionsPerScan = 500
	defer func() { maxDetectionsPerScan = old }()
	line := "KeyPairGenerator.getInstance(\"RSA\");\n"
	files := map[string]string{}
	for i := 0; i < 10; i++ {
		files[fmt.Sprintf("F%d.java", i)] = strings.Repeat(line, 250) // 50 over the per-file cap of 200
	}
	d := NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{jcaSig("kpg", 9, kpgPattern)}})
	dets, err := d.Detect(context.Background(), writeFiles(t, files))
	if err != nil {
		t.Fatal(err)
	}
	if len(dets) != 500 {
		t.Fatalf("detections = %d, want the cap 500", len(dets))
	}
	// 10 files x 250 matches = 2500; 500 kept
	if d.WalkStats.DroppedMatches != 2000 {
		t.Fatalf("DroppedMatches = %d, want 2000", d.WalkStats.DroppedMatches)
	}
}

// A hint (no capture, no name) is stored at most once per signature and file.
func TestDetector_HintsCappedPerSignatureAndFile(t *testing.T) {
	sig := sigWithPatterns("hint", "java", `[{"type":"regex","value":"nothing"}]`)
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{
		"A.java": strings.Repeat("nothing\n", 50), "B.java": "nothing\nnothing\n"})
	if len(dets) != 2 {
		t.Fatalf("hint detections = %d, want 1 per file (2)", len(dets))
	}
}

func TestDetector_SnippetWindowAroundMatchOnHugeLine(t *testing.T) {
	pad := strings.Repeat("é", 500_000) // about 2 MB of two-byte runes on one line
	src := pad + `KeyPairGenerator.getInstance("RSA");` + pad
	if len(src) > 2*1024*1024 {
		t.Fatalf("fixture larger than the walk limit: %d", len(src))
	}
	start := time.Now()
	dets := detectDir(t, []store.Signature{jcaSig("kpg", 9, kpgPattern)}, 1, map[string]string{"Big.java": src})
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("huge single line took %v", el)
	}
	if len(dets) != 1 {
		t.Fatalf("dets = %d", len(dets))
	}
	sn := dets[0].Evidence[0].Snippet
	if n := len([]rune(sn)); n > maxSnippetRunes {
		t.Fatalf("snippet has %d runes", n)
	}
	if !strings.Contains(sn, `KeyPairGenerator.getInstance("RSA")`) {
		t.Fatalf("match missing from snippet %q", sn)
	}
}

func TestDetector_MatchPastColumn200IsInsideSnippet(t *testing.T) {
	src := "int a = 1;" + strings.Repeat(" ", 400) + `KeyPairGenerator.getInstance("EC");` + strings.Repeat(" x", 300) + "\n"
	dets := detectDir(t, []store.Signature{jcaSig("kpg", 9, kpgPattern)}, 1, map[string]string{"A.java": src})
	if len(dets) != 1 || !strings.Contains(dets[0].Evidence[0].Snippet, `getInstance("EC")`) {
		t.Fatalf("got %+v", dets)
	}
	if n := len([]rune(dets[0].Evidence[0].Snippet)); n > maxSnippetRunes {
		t.Fatalf("snippet has %d runes", n)
	}
}

func TestDetector_SnippetIsValidUTF8(t *testing.T) {
	src := "\xff\xfe " + `KeyPairGenerator.getInstance("RSA");` + " \xc3\n" + strings.Repeat("\x80", 500) + `KeyPairGenerator.getInstance("EC");` + strings.Repeat("\xe2\x82", 300) + "\n"
	dets := detectDir(t, []store.Signature{jcaSig("kpg", 9, kpgPattern)}, 1, map[string]string{"A.java": src})
	if len(dets) != 2 {
		t.Fatalf("dets = %d", len(dets))
	}
	for _, d := range dets {
		if !utf8.ValidString(d.Evidence[0].Snippet) {
			t.Fatalf("invalid UTF-8 snippet %q", d.Evidence[0].Snippet)
		}
	}
}

func TestDetector_SkipsCommentLines(t *testing.T) {
	call := `KeyPairGenerator.getInstance("RSA");`
	files := map[string]string{
		"Slash.java": "// " + call + "\n   " + call + "\n",
		"Block.java": "/* " + call + " */\n/**\n * " + call + "\n */\n" + call + "\n",
		"star.go":    "\t// " + call + "\n" + call + "\n",
		"c.c":        "#include <x>\n* " + call + "\n" + call + "\n",
		"Hash.py":    "# " + call + "\n  # " + call + "\n" + call + "\n",
		"hash.java":  "# " + call + "\n", // '#' is not a Java comment
	}
	sig := store.Signature{ID: "kpg", PatternsJSON: `[{"type":"regex","value":` + strconv.Quote(kpgPattern) + `}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, files)
	got := map[string]int{}
	for _, d := range dets {
		got[filepath.Base(d.Evidence[0].File)+":"+strconv.Itoa(d.Evidence[0].LineStart)]++
	}
	want := map[string]int{"Slash.java:2": 1, "Block.java:5": 1, "star.go:2": 1, "c.c:3": 1, "Hash.py:3": 1, "hash.java:1": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDetector_HashIncludeIsNotAComment(t *testing.T) {
	sig := store.Signature{ID: "inc", Language: "c", PatternsJSON: `[{"type":"regex","value":"#include\\s*<openssl/([a-z]+)"}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"a.c": "#include <openssl/evp.h>\n"})
	if len(dets) != 1 {
		t.Fatalf("a C preprocessor line must still match: %d", len(dets))
	}
}

// A manifest hit on a file must not stop the signature's regex patterns from
// running on the same file.
func TestDetector_ManifestHitStillEvaluatesRegexPatterns(t *testing.T) {
	sig := store.Signature{ID: "both", PatternsJSON: `[{"type":"manifest","value":"build.cfg"},{"type":"regex","value":"\"(AAA)\""}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"build.cfg": "x = \"AAA\"\n"})
	hints, named := 0, 0
	for _, d := range dets {
		if h, _ := d.Metadata["hint"].(bool); h {
			hints++
		} else if d.ComponentName == "AAA" {
			named++
		}
	}
	if hints != 1 || named != 1 {
		t.Fatalf("hints=%d named=%d, want 1 and 1: %+v", hints, named, dets)
	}
}

func TestDetector_V012PatternFieldsInMetadata(t *testing.T) {
	sig := store.Signature{ID: "f", Language: "java",
		PatternsJSON: `[{"type":"regex","value":"\\bFOO\\.make\\(\"([A-Z]+)\"","usage":"signature","heuristic":true,"confidence":0.6}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"A.java": "FOO.make(\"RSA\");\n"})
	if len(dets) != 1 {
		t.Fatalf("dets=%+v", dets)
	}
	m := dets[0].Metadata
	if m["usage"] != "signature" || m["heuristic"] != true || dets[0].Confidence != 0.6 {
		t.Fatalf("metadata/confidence: %+v %v", m, dets[0].Confidence)
	}
}

func TestDetector_PrefilterSkipsFilesWithoutLiteral(t *testing.T) {
	sig := store.Signature{ID: "f", Language: "java",
		RuleJSON:     `{"prefilter":["FOO"]}`,
		PatternsJSON: `[{"type":"regex","value":"\\bBAR\\(\"([A-Z]+)\""}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{
		"A.java": "BAR(\"RSA\");\n",
		"B.java": "// FOO\nBAR(\"EC\");\n",
	})
	if len(dets) != 1 || dets[0].ComponentName != "EC" {
		t.Fatalf("want only B.java's EC, got %+v", dets)
	}
}

func TestDetector_CaptureCollapsesWhitespace(t *testing.T) {
	sig := store.Signature{ID: "f", Language: "java", PatternsJSON: `[{"type":"regex","value":"X\\(([A-Z][^)]*)\\)"}]`}
	dets := detectDir(t, []store.Signature{sig}, 1, map[string]string{"A.java": "X(A\n   B\t C)\n"})
	if len(dets) != 1 || dets[0].ComponentName != "A B C" {
		t.Fatalf("got %+v", dets)
	}
}

func scopeSig() store.Signature {
	return store.Signature{ID: "s", Language: "go", PatternsJSON: `[{"type":"regex","value":"\\bgen\\(\"([A-Z]+)\"\\)"}]`}
}

func TestDetector_ScopeInMetadataAndVendorScanned(t *testing.T) {
	call := "gen(\"RSA\")\n"
	dets := detectDir(t, []store.Signature{scopeSig()}, 2, map[string]string{
		"vendor/x.go": call, "main.go": call, "internal/a_test.go": call, "node_modules/n/z.go": call,
	})
	got := map[string]string{}
	for _, d := range dets {
		got["/"+filepath.Base(d.Evidence[0].File)] = fmt.Sprint(d.Metadata["scope"])
	}
	want := map[string]string{"/x.go": "vendored", "/main.go": "main", "/a_test.go": "test"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestDetector_ScopeAtRustInlineTests(t *testing.T) {
	src := "fn a() { gen(\"RSA\") }\n#[cfg(test)]\nmod tests {\n  fn b() { gen(\"EC\") }\n}\n"
	sig := store.Signature{ID: "r", Language: "rust", PatternsJSON: `[{"type":"regex","value":"\\bgen\\(\"([A-Z]+)\"\\)"}]`}
	got := map[string]any{}
	for _, d := range detectDir(t, []store.Signature{sig}, 1, map[string]string{"src/lib.rs": src}) {
		got[d.ComponentName] = d.Metadata["scope"]
	}
	if got["RSA"] != "main" || got["EC"] != "test" {
		t.Fatalf("got %v", got)
	}
}

func TestDetector_CapKeepsMainFirst(t *testing.T) {
	old := maxDetectionsPerScan
	maxDetectionsPerScan = 2
	defer func() { maxDetectionsPerScan = old }()
	call := "gen(\"RSA\")\n"
	files := map[string]string{"vendor/a.go": call, "vendor/b.go": call, "main.go": call, "zz/c_test.go": call}
	d := NewCodescanDetector(&fakeStoreForDetector{sigs: []store.Signature{scopeSig()}})
	d.NumWorkers = 1
	dets, err := d.Detect(context.Background(), writeFiles(t, files))
	if err != nil {
		t.Fatal(err)
	}
	var scopes []string
	for _, x := range dets {
		scopes = append(scopes, fmt.Sprint(x.Metadata["scope"]))
	}
	sort.Strings(scopes)
	if len(dets) != 2 || strings.Join(scopes, ",") != "main,test" || d.WalkStats.DroppedMatches != 2 {
		t.Fatalf("scopes %v dropped %d", scopes, d.WalkStats.DroppedMatches)
	}
}

func TestDetector_PrefilterIsCaseInsensitiveForCISignatures(t *testing.T) {
	mk := func(tags string) store.Signature {
		return store.Signature{ID: "f", Language: "java", Tags: []string{tags},
			RuleJSON:     `{"prefilter":["FOO"]}`,
			PatternsJSON: `[{"type":"regex","value":"bar\\(\"([a-z]+)\"\\)"}]`}
	}
	files := map[string]string{"A.java": "foo\nBAR(\"rsa\")\n"}
	if dets := detectDir(t, []store.Signature{mk("case-insensitive")}, 1, files); len(dets) != 1 {
		t.Fatalf("ci signature: prefilter must match case-insensitively, got %+v", dets)
	}
	if dets := detectDir(t, []store.Signature{mk("other")}, 1, files); len(dets) != 0 {
		t.Fatalf("case-sensitive signature must not match: %+v", dets)
	}
}

func TestIsCommentLine_PHPHash(t *testing.T) {
	cases := []struct {
		lang, line string
		want       bool
	}{
		{"php", "# openssl_sign($a);", true},
		{"php", "    #openssl_sign($a);", true},
		{"php", "#[Attr] openssl_sign($a);", false},
		{"php", "$k = openssl_sign($a); # tail", false},
		{"php", "// openssl_sign($a);", true},
		{"php", "#", true},
		{"php", "#!/usr/bin/env php", true},
		{"go", "# openssl_sign($a);", false},
	}
	for _, c := range cases {
		if got := isCommentLine(c.lang, newLineIndex(c.line), c.line, 0); got != c.want {
			t.Errorf("%s %q: got %v want %v", c.lang, c.line, got, c.want)
		}
	}
}
