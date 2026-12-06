package endpoint

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestNewEndpointDetector(t *testing.T) {
	// TODO: Add mock store and test constructor
}

// Start a mock TLS server for protocol testing
func startMockTLSServer(t *testing.T, minVersion, maxVersion uint16) (addr string, closeFunc func()) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		Certificates: []tls.Certificate{generateSelfSignedCert(t)},
	})
	if err != nil {
		t.Fatalf("failed to start TLS server: %v", err)
	}
	done := make(chan struct{})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					t.Logf("accept error: %v", err)
				}
				continue
			}
			go func(c net.Conn) {
				// Ensure TLS handshake is performed on server side before closing
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
				_ = c.Close()
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		close(done)
		_ = ln.Close()
	}
}

// Generate a programmatic self-signed certificate for testing (no PEM files)
func generateSelfSignedCert(t *testing.T) tls.Certificate {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("failed to generate serial number: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: serialNumber,
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         false,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{derBytes}, PrivateKey: priv}
}

func TestEnumerateSupportedProtocols(t *testing.T) {
	detector := &EndpointDetector{timeout: 2 * time.Second}
	// Start a TLS server supporting only TLS 1.2
	addr, closeServer := startMockTLSServer(t, tls.VersionTLS12, tls.VersionTLS12)
	defer closeServer()

	results := detector.EnumerateSupportedProtocols(addr, "")
	foundTLS12 := false
	for _, r := range results {
		if r.Name == "TLS1.2" && r.Supported {
			foundTLS12 = true
		}
	}
	if !foundTLS12 {
		t.Errorf("Expected TLS1.2 to be supported, got: %+v", results)
	}
}

func TestEnumerateSupportedProtocolsTimeout(t *testing.T) {
	detector := &EndpointDetector{timeout: 1 * time.Millisecond}
	// Use a non-routable address to force timeout
	results := detector.EnumerateSupportedProtocols("10.255.255.1:443", "")
	timedOut := false
	for _, r := range results {
		if r.Error != "" {
			timedOut = true
			break
		}
	}
	if !timedOut {
		t.Error("Expected timeout or error for unreachable endpoint")
	}
}

// minimal fake store that captures CreateCryptoAsset calls
type fakeStoreCapture struct {
	mu      sync.Mutex
	created []models.CryptoAsset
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
	return nil
}
func (f *fakeStoreCapture) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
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
	return nil, nil
}
func (f *fakeStoreCapture) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}
func (f *fakeStoreCapture) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (f *fakeStoreCapture) CreateQuantumFinding(ctx context.Context, q models.QuantumFinding) error {
	return nil
}

func (f *fakeStoreCapture) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	// capture or noop for tests
	return nil
}

func (f *fakeStoreCapture) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (f *fakeStoreCapture) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}

// GetEndpointScanReport stub for tests
func (f *fakeStoreCapture) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}

// CreateEndpointScanReport stub for tests
func (f *fakeStoreCapture) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}

// ListEndpointScanReports stub for tests
func (f *fakeStoreCapture) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}

// CreateNetworkDiscoveryScanReport stub for tests
func (f *fakeStoreCapture) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error {
	return nil
}

// ListNetworkDiscoveryScanReports stub for tests
func (f *fakeStoreCapture) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}

// GetNetworkDiscoveryScanReportByReportID stub for tests
func (f *fakeStoreCapture) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

func (f *fakeStoreCapture) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, a)
	return nil
}

// Network discovery ingestion no-ops for tests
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

func TestStoreProtocolResults(t *testing.T) {
	fake := &fakeStoreCapture{}
	det := &EndpointDetector{store: fake}
	results := []ProtocolResult{{Name: "TLS1.2", Supported: true, Error: ""}}
	scanID := uuid.NewV5(models.NamespaceUUID, "test-scan")
	if err := det.StoreProtocolResults(context.Background(), scanID, "example.com:443", results); err != nil {
		t.Fatalf("StoreProtocolResults error: %v", err)
	}
	if len(fake.created) != 1 {
		t.Fatalf("expected 1 crypto asset created, got %d", len(fake.created))
	}
	asset := fake.created[0]
	if asset.Name != "TLS1.2" || asset.AssetType != "tls-protocol" {
		t.Fatalf("unexpected asset: %+v", asset)
	}
	if s, ok := asset.Metadata["supported"].(bool); !ok || !s {
		t.Fatalf("expected supported=true in metadata, got %+v", asset.Metadata)
	}
}
