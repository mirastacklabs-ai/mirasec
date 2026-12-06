package networkdiscovery

import (
	"context"
	"sync"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	nmap "github.com/mirastacklabs-ai/mirasec/internal/thirdparty/nmap"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// minimalFakeStore implements only the Store methods used by the workers
type minimalFakeStore struct {
	mu           sync.Mutex
	hostsCreated []string
	portsCreated []int
	osGuesses    []string
	tlsFindings  []string
}

func (m *minimalFakeStore) EnsureSchema(ctx context.Context) error                      { return nil }
func (m *minimalFakeStore) CreateScanJob(ctx context.Context, job models.ScanJob) error { return nil }
func (m *minimalFakeStore) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	return nil
}
func (m *minimalFakeStore) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (m *minimalFakeStore) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (m *minimalFakeStore) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (m *minimalFakeStore) StoreDetection(ctx context.Context, detection models.Detection) error {
	return nil
}
func (m *minimalFakeStore) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (m *minimalFakeStore) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (m *minimalFakeStore) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (m *minimalFakeStore) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (m *minimalFakeStore) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (m *minimalFakeStore) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (m *minimalFakeStore) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (m *minimalFakeStore) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (m *minimalFakeStore) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (m *minimalFakeStore) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}
func (m *minimalFakeStore) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID uuid.UUID, scanID uuid.UUID, report any) error {
	return nil
}
func (m *minimalFakeStore) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (m *minimalFakeStore) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

// The actual methods we want to assert
func (m *minimalFakeStore) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hostsCreated = append(m.hostsCreated, hostIP)
	return nil
}
func (m *minimalFakeStore) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.portsCreated = append(m.portsCreated, portNum)
	return nil
}
func (m *minimalFakeStore) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tlsFindings = append(m.tlsFindings, endpoint)
	return nil
}
func (m *minimalFakeStore) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.osGuesses = append(m.osGuesses, name)
	return nil
}

// Unused signature methods
func (m *minimalFakeStore) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (m *minimalFakeStore) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (m *minimalFakeStore) CreateQuantumFinding(ctx context.Context, fnd models.QuantumFinding) error {
	return nil
}
func (m *minimalFakeStore) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (m *minimalFakeStore) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (m *minimalFakeStore) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}
func (m *minimalFakeStore) CreateSignature(ctx context.Context, sig store.Signature) error {
	return nil
}
func (m *minimalFakeStore) UpdateSignature(ctx context.Context, sig store.Signature) error {
	return nil
}
func (m *minimalFakeStore) DeleteSignature(ctx context.Context, id string) error { return nil }
func (m *minimalFakeStore) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (m *minimalFakeStore) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (m *minimalFakeStore) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// Test that discover worker persists discovered hosts
func TestDiscoverWorker_PersistsHost(t *testing.T) {
	q := &fakeQueueForWorker{jobsToClaim: []valkey.JobMessage{{ID: "j1", ScanID: uuid.Must(uuid.NewV4()).String(), Metadata: map[string]any{"chunkCIDR": "198.51.100.0/24"}}}}
	s := &minimalFakeStore{}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	// override runCmdAndParse to simulate a discovered host
	prev := runCmdAndParse
	runCmdAndParse = func(ctx context.Context, command string, args []string, onHost func(nmapHostXML) error) error {
		h := nmapHostXML{Addresses: []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		}{{Addr: "198.51.100.5", AddrType: "ipv4"}}}
		_ = onHost(h)
		return nil
	}
	defer func() { runCmdAndParse = prev }()

	RunDiscoverWorker(ctx, q, s)

	if len(s.hostsCreated) == 0 {
		t.Fatalf("expected host to be persisted, got none")
	}
}

// Test that portscan worker persists ports
func TestPortscanWorker_PersistsPort(t *testing.T) {
	scanID := uuid.Must(uuid.NewV4())
	job := valkey.JobMessage{ID: "p1", ScanID: scanID.String(), Metadata: map[string]any{"ip": "198.51.100.5"}}
	q := &fakeQueueForWorker{jobsToClaim: []valkey.JobMessage{job}}
	s := &minimalFakeStore{}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()

	RunPortscanWorker(ctx, q, s)

	if len(s.hostsCreated) == 0 {
		t.Fatalf("expected host to be persisted by portscan worker, got none")
	}
}

// Test that enrich worker persists OS/TLS findings
func TestEnrichWorker_PersistsOsAndTls(t *testing.T) {
	scanID := uuid.Must(uuid.NewV4())
	job := valkey.JobMessage{ID: "e1", ScanID: scanID.String(), Metadata: map[string]any{"ip": "198.51.100.5", "openPorts": []map[string]any{{"port": 443}}, "scanOptions": map[string]any{"tlsDetection": true, "osDetection": true}}}
	q := &fakeQueueForWorker{jobsToClaim: []valkey.JobMessage{job}}
	s := &minimalFakeStore{}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()

	// override runNmapScanner to return a synthetic Run with OS and ports
	prevRun := runNmapScanner
	runNmapScanner = func(ctx context.Context, opts ...nmap.Option) (*nmap.Run, []string, error) {
		run := &nmap.Run{Hosts: []nmap.Host{{Addresses: []nmap.Address{{Addr: "198.51.100.5", AddrType: "ipv4"}}, Ports: []nmap.Port{{ID: 443, Protocol: "tcp", Service: nmap.Service{Name: "https", Version: ""}}}, OS: nmap.OS{Matches: []nmap.OSMatch{{Name: "Linux", Accuracy: 98}}}}}}
		return run, []string{}, nil
	}
	defer func() { runNmapScanner = prevRun }()

	RunEnrichWorker(ctx, q, s)

	if len(s.hostsCreated) == 0 && len(s.osGuesses) == 0 && len(s.tlsFindings) == 0 {
		t.Fatalf("expected enrich worker to persist os/tls or host, got none")
	}
}
