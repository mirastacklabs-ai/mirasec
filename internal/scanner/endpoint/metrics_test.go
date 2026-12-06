package endpoint

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/cache/valkeycache"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// minimal fake cache that returns a pre-populated EndpointScan
type fakeCacheHit struct {
	entry valkeycache.EndpointScan
}

func (f *fakeCacheHit) GetEndpointScan(ctx context.Context, key string) (valkeycache.EndpointScan, bool, error) {
	return f.entry, true, nil
}
func (f *fakeCacheHit) SetEndpointScan(ctx context.Context, key string, payload valkeycache.EndpointScan) error {
	return nil
}
func (f *fakeCacheHit) Stage(ctx context.Context, key string, payload valkeycache.StagedCBOM) error {
	return nil
}
func (f *fakeCacheHit) Release(ctx context.Context, key string) error { return nil }
func (f *fakeCacheHit) StageFileLanguages(ctx context.Context, key string, payload map[string]string) error {
	return nil
}

// simpleTest is a helper VulnerabilityTest used in tests
type simpleTest struct{ id string }

func (s *simpleTest) ID() string        { return s.id }
func (s *simpleTest) Name() string      { return "simple" }
func (s *simpleTest) IsOffensive() bool { return false }
func (s *simpleTest) Run(ctx context.Context, d *EndpointDetector, endpoint string, port int, protocol uint16, timeout time.Duration, serverName string) (VulnerabilityResult, error) {
	return VulnerabilityResult{ID: s.id, Name: "simple", CVE: "", Detected: true, Severity: "low"}, nil
}

// minimal fake store to satisfy required methods
type fakeStoreMetrics struct{}

func (f *fakeStoreMetrics) EnsureSchema(ctx context.Context) error                      { return nil }
func (f *fakeStoreMetrics) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (f *fakeStoreMetrics) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (f *fakeStoreMetrics) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (f *fakeStoreMetrics) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) StoreDetection(ctx context.Context, detection models.Detection) error {
	return nil
}
func (f *fakeStoreMetrics) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (f *fakeStoreMetrics) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreMetrics) CreateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStoreMetrics) UpdateSignature(ctx context.Context, s store.Signature) error { return nil }
func (f *fakeStoreMetrics) DeleteSignature(ctx context.Context, id string) error         { return nil }
func (f *fakeStoreMetrics) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}
func (f *fakeStoreMetrics) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (f *fakeStoreMetrics) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}

// GetEndpointScanReport stub for tests
func (f *fakeStoreMetrics) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}

// CreateEndpointScanReport stub for tests
func (f *fakeStoreMetrics) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}

// ListEndpointScanReports stub for tests
func (f *fakeStoreMetrics) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// Network discovery scan report methods
func (f *fakeStoreMetrics) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}
func (f *fakeStoreMetrics) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (f *fakeStoreMetrics) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// Network discovery ingestion no-ops for tests
func (f *fakeStoreMetrics) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreMetrics) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	return nil
}
func (f *fakeStoreMetrics) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	return nil
}
func (f *fakeStoreMetrics) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	return nil
}

func TestRunEndpointScan_Metrics_CacheHit(t *testing.T) {
	// replace package metrics with fresh instances for test isolation
	prometheusHTTPScans = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_scans_total_test", Help: "test scans"}, []string{"detector"})
	prometheusHTTPScanDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "endpoint_scan_duration_seconds_test", Help: "test duration"}, []string{"detector"})
	prometheusHTTPVulnDetected = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_vulnerabilities_detected_total_test", Help: "test vulns"}, []string{"detector", "test", "severity"})
	prometheusHTTPProtocols = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_protocols_detected_total_test", Help: "test protocols"}, []string{"detector", "protocol"})
	prometheusHTTPErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_errors_total_test", Help: "test errors"}, []string{"detector", "type"})

	// create detector with fake cache that returns TLS1.2 and TLS1.3
	entry := valkeycache.EndpointScan{Endpoint: "example.com:443", GeneratedAt: time.Now().UTC(), Protocols: []string{"TLS1.2", "TLS1.3"}, CipherSuites: []string{"TLS_AES_128_GCM_SHA256"}}
	cache := &fakeCacheHit{entry: entry}
	store := &fakeStoreMetrics{}
	det := &EndpointDetector{store: store, cache: cache}
	scanID := uuid.NewV5(models.NamespaceUUID, "test-scan")
	if err := det.RunEndpointScan(context.Background(), scanID, "example.com:443"); err != nil {
		t.Fatalf("RunEndpointScan failed: %v", err)
	}
	// assert scans counter incremented
	if got := testutil.ToFloat64(prometheusHTTPScans.WithLabelValues("endpoint")); got != 1 {
		t.Fatalf("expected scans=1, got %v", got)
	}
	// assert protocol counters incremented
	if got := testutil.ToFloat64(prometheusHTTPProtocols.WithLabelValues("endpoint", "TLS1.2")); got != 1 {
		t.Fatalf("expected TLS1.2=1, got %v", got)
	}
	if got := testutil.ToFloat64(prometheusHTTPProtocols.WithLabelValues("endpoint", "TLS1.3")); got != 1 {
		t.Fatalf("expected TLS1.3=1, got %v", got)
	}
	// assert duration histogram recorded at least one observation (collect and count)
	count := testutil.CollectAndCount(prometheusHTTPScanDuration)
	if count == 0 {
		t.Fatalf("expected histogram to have been observed, collect count = 0")
	}
}

func TestRunRegisteredVulnerabilities_IncrementsVulnMetrics(t *testing.T) {
	// replace package metrics for isolation
	prometheusHTTPScans = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_scans_total_test2", Help: "test scans"}, []string{"detector"})
	prometheusHTTPScanDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "endpoint_scan_duration_seconds_test2", Help: "test duration"}, []string{"detector"})
	prometheusHTTPVulnDetected = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_vulnerabilities_detected_total_test2", Help: "test vulns"}, []string{"detector", "test", "severity"})
	prometheusHTTPProtocols = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_protocols_detected_total_test2", Help: "test protocols"}, []string{"detector", "protocol"})
	prometheusHTTPErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "endpoint_errors_total_test2", Help: "test errors"}, []string{"detector", "type"})

	// isolate vuln registry
	old := vulnRegistry
	defer func() { vulnRegistry = old }()
	vulnRegistry = map[string]VulnerabilityTest{}

	// register a fake vulnerability test that reports Detected=true
	RegisterVulnerability(&simpleTest{id: "fakevuln"})

	// run vulnerabilities
	store := &fakeStoreMetrics{}
	det := &EndpointDetector{store: store}
	scanID := uuid.NewV5(models.NamespaceUUID, "test-scan")
	results, err := RunRegisteredVulnerabilities(context.Background(), det, scanID, "example.com:443", 443, tls.VersionTLS12, 2*time.Second, "")
	if err != nil {
		t.Fatalf("RunRegisteredVulnerabilities error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 vuln result, got %d", len(results))
	}
	// verify metric incremented
	if got := testutil.ToFloat64(prometheusHTTPVulnDetected.WithLabelValues("endpoint", "fakevuln", "low")); got != 1 {
		t.Fatalf("expected vuln metric=1, got %v", got)
	}
}
