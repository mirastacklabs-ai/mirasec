package networkdiscovery

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	"github.com/valkey-io/valkey-go/valkeycompat"
)

// fakeQueueForWorker mocks valkey.QueueClient for worker tests.
type fakeQueueForWorker struct {
	mu          sync.Mutex
	jobsToClaim []valkey.JobMessage
	nextIdx     int
	ackedJobs   []valkey.JobMessage
	failedJobs  []valkey.JobMessage
	published   []models.ProgressEvent
}

func (q *fakeQueueForWorker) Claim(ctx context.Context) (valkey.JobMessage, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.nextIdx >= len(q.jobsToClaim) {
		// No more jobs
		return valkey.JobMessage{}, nil
	}
	job := q.jobsToClaim[q.nextIdx]
	q.nextIdx++
	return job, nil
}

func (q *fakeQueueForWorker) Enqueue(ctx context.Context, job valkey.JobMessage) error {
	return nil
}

func (q *fakeQueueForWorker) Ack(ctx context.Context, msg valkey.JobMessage) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.ackedJobs = append(q.ackedJobs, msg)
	return nil
}

func (q *fakeQueueForWorker) Fail(ctx context.Context, msg valkey.JobMessage, reason error) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.failedJobs = append(q.failedJobs, msg)
	return nil
}

func (q *fakeQueueForWorker) Client() valkeycompat.Cmdable {
	return nil
}

func (q *fakeQueueForWorker) Publish(ctx context.Context, event models.ProgressEvent) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.published = append(q.published, event)
	return nil
}

func (q *fakeQueueForWorker) LastEvent(ctx context.Context, scanID string) (models.ProgressEvent, error) {
	return models.ProgressEvent{}, nil
}

// fakeStoreForWorker mocks store.Store for worker tests.
type fakeStoreForWorker struct {
	mu                sync.Mutex
	scanJobs          map[string]models.ScanJob
	scanStatuses      map[string]string
	createdReports    map[string]*NetworkDiscoveryReport
	updateStatusCalls int
	createReportCalls int
	createReportErr   error
}

func (s *fakeStoreForWorker) EnsureSchema(ctx context.Context) error { return nil }

func (s *fakeStoreForWorker) CreateScanJob(ctx context.Context, job models.ScanJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scanJobs[job.ID.String()] = job
	return nil
}

func (s *fakeStoreForWorker) UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.updateStatusCalls++
	s.scanStatuses[scanID.String()] = status
	return nil
}

func (s *fakeStoreForWorker) GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) AppendEvent(ctx context.Context, event models.ProgressEvent) error {
	return nil
}
func (s *fakeStoreForWorker) ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) StoreDetection(ctx context.Context, detection models.Detection) error {
	return nil
}
func (s *fakeStoreForWorker) StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error {
	return nil
}
func (s *fakeStoreForWorker) GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error {
	return nil
}
func (s *fakeStoreForWorker) GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error {
	return nil
}
func (s *fakeStoreForWorker) ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) CreateNetworkDiscoveryScanReport(ctx context.Context, reportID uuid.UUID, scanID uuid.UUID, report any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.createReportCalls++
	if s.createReportErr != nil {
		return s.createReportErr
	}
	if ndr, ok := report.(*NetworkDiscoveryReport); ok {
		s.createdReports[reportID.String()] = ndr
	}
	return nil
}
func (s *fakeStoreForWorker) CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error {
	return nil
}
func (s *fakeStoreForWorker) ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) CreateQuantumFinding(ctx context.Context, fnd models.QuantumFinding) error {
	return nil
}
func (s *fakeStoreForWorker) ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error {
	return nil
}
func (s *fakeStoreForWorker) ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error) {
	return nil, nil
}

// Network discovery ingestion helpers (added for worker persistence)
func (s *fakeStoreForWorker) CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// track persisted hosts via scanStatuses map for simplicity
	s.scanStatuses[hostIP] = "host_created"
	return nil
}
func (s *fakeStoreForWorker) CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// record port creation in createdReports keyed by host+port for test visibility
	key := hostIP + ":" + fmt.Sprintf("%d", portNum)
	if s.createdReports == nil {
		s.createdReports = make(map[string]*NetworkDiscoveryReport)
	}
	s.scanStatuses[key] = "port_created"
	return nil
}
func (s *fakeStoreForWorker) CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scanStatuses[endpoint] = "tls_found"
	return nil
}
func (s *fakeStoreForWorker) CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scanStatuses[hostIP] = "os_guessed"
	return nil
}

// Missing methods to satisfy store.Store interface
func (s *fakeStoreForWorker) ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error) {
	return "", nil
}

func (s *fakeStoreForWorker) CreateSignature(ctx context.Context, sig store.Signature) error {
	return nil
}
func (s *fakeStoreForWorker) UpdateSignature(ctx context.Context, sig store.Signature) error {
	return nil
}
func (s *fakeStoreForWorker) DeleteSignature(ctx context.Context, id string) error { return nil }
func (s *fakeStoreForWorker) GetSignature(ctx context.Context, id string) (*store.Signature, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) ListSignatures(ctx context.Context, language string, limit int, offset int) ([]store.Signature, error) {
	return nil, nil
}
func (s *fakeStoreForWorker) SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]store.Signature, error) {
	return nil, nil
}

// fakeScannerForWorker mocks the Scanner interface.
type fakeScannerForWorker struct {
	shouldFail bool
	callCount  int
	lastSubnet string
	lastOpts   ScanOptions
}

func (s *fakeScannerForWorker) Scan(ctx context.Context, subnet string, opts ScanOptions, publisher func(any) error) (*NetworkDiscoveryReport, error) {
	s.callCount++
	s.lastSubnet = subnet
	s.lastOpts = opts

	if s.shouldFail {
		return nil, errors.New("fake scan error")
	}

	// Optionally publish a small progress event to simulate streaming
	if publisher != nil {
		evID := uuid.Must(uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:%s", subnet)), nil)
		_ = publisher(models.ProgressEvent{ID: evID, ScanID: uuid.Nil, Timestamp: time.Now().UTC(), Type: "host", Payload: map[string]any{"ip": subnet}})
	}

	return &NetworkDiscoveryReport{
		Network:     subnet,
		Netmask:     "/24",
		Ports:       opts.Ports,
		SubmittedAt: time.Now().UTC(),
		Results:     []DiscoveredEndpoint{},
	}, nil
}

func TestRunNetworkDiscoveryWorker_ProcessesJob(t *testing.T) {
	// Create a job message
	scanID := uuid.Must(uuid.NewV4())
	job := valkey.JobMessage{
		ID:     uuid.Must(uuid.NewV4()).String(),
		ScanID: scanID.String(),
		Metadata: map[string]any{
			"subnet": "192.0.2.0/24",
			"scanOptions": map[string]any{
				"timeoutSeconds":   300,
				"ports":            "1-1024",
				"serviceDetection": true,
				"tlsDetection":     true,
				"osDetection":      true,
			},
		},
	}

	queue := &fakeQueueForWorker{
		jobsToClaim: []valkey.JobMessage{job},
	}
	store := &fakeStoreForWorker{
		scanJobs:       make(map[string]models.ScanJob),
		scanStatuses:   make(map[string]string),
		createdReports: make(map[string]*NetworkDiscoveryReport),
	}
	scanner := &fakeScannerForWorker{}

	// Run worker in goroutine with cancel after first job
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond) // Let worker process the job
		cancel()
	}()

	RunNetworkDiscoveryWorker(ctx, queue, store, scanner)

	// Verify scanner was called
	if scanner.callCount != 1 {
		t.Fatalf("expected scanner to be called once, got %d", scanner.callCount)
	}
	if scanner.lastSubnet != "192.0.2.0/24" {
		t.Fatalf("expected subnet 192.0.2.0/24, got %s", scanner.lastSubnet)
	}

	// Verify report was created
	if store.createReportCalls != 1 {
		t.Fatalf("expected 1 report creation, got %d", store.createReportCalls)
	}

	// Verify status updates
	if store.updateStatusCalls < 2 {
		t.Fatalf("expected at least 2 status updates (running, completed), got %d", store.updateStatusCalls)
	}

	// Verify job was acked
	if len(queue.ackedJobs) != 1 {
		t.Fatalf("expected job to be acked, got %d acked", len(queue.ackedJobs))
	}
}

func TestRunNetworkDiscoveryWorker_HandlesScanError(t *testing.T) {
	scanID := uuid.Must(uuid.NewV4())
	job := valkey.JobMessage{
		ID:     uuid.Must(uuid.NewV4()).String(),
		ScanID: scanID.String(),
		Metadata: map[string]any{
			"subnet": "192.0.2.0/24",
		},
	}

	queue := &fakeQueueForWorker{
		jobsToClaim: []valkey.JobMessage{job},
	}
	store := &fakeStoreForWorker{
		scanJobs:       make(map[string]models.ScanJob),
		scanStatuses:   make(map[string]string),
		createdReports: make(map[string]*NetworkDiscoveryReport),
	}
	scanner := &fakeScannerForWorker{shouldFail: true}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	RunNetworkDiscoveryWorker(ctx, queue, store, scanner)

	// Verify job was failed
	if len(queue.failedJobs) != 1 {
		t.Fatalf("expected job to be failed, got %d failed", len(queue.failedJobs))
	}

	// Verify status was set to failed
	if status, ok := store.scanStatuses[scanID.String()]; !ok || status != "failed" {
		t.Fatalf("expected scan status to be 'failed', got %s", status)
	}
}

func TestRunNetworkDiscoveryWorker_NoJobsAvailable(t *testing.T) {
	// Empty job queue
	queue := &fakeQueueForWorker{jobsToClaim: []valkey.JobMessage{}}
	store := &fakeStoreForWorker{
		scanJobs:       make(map[string]models.ScanJob),
		scanStatuses:   make(map[string]string),
		createdReports: make(map[string]*NetworkDiscoveryReport),
	}
	scanner := &fakeScannerForWorker{}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	RunNetworkDiscoveryWorker(ctx, queue, store, scanner)

	// Verify scanner was never called
	if scanner.callCount != 0 {
		t.Fatalf("expected scanner not to be called, got %d calls", scanner.callCount)
	}
}
