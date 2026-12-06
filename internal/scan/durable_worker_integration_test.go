package scan

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

type integrationStubEngine struct {
	mu          sync.Mutex
	invocations int
}

func (s *integrationStubEngine) Name() string                    { return "stub" }
func (s *integrationStubEngine) Start(ctx context.Context) error { return nil }
func (s *integrationStubEngine) Stop(ctx context.Context) error  { return nil }
func (s *integrationStubEngine) ProcessScan(ctx context.Context, input any) (string, error) {
	s.mu.Lock()
	s.invocations++
	s.mu.Unlock()
	return "stub-id", nil
}

func TestDurableWorkerIntegration_ExecutesEachScanExactlyOnce(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	ws, err := store.NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := ws.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = ws.Close() }()

	eng := &integrationStubEngine{}
	pm := NewProcessManager(eng, ws, nil, nil, nil)
	pm.SetDurableQueueDispatch(true)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	go func() {
		if err := RunDurableScanWorker(ctx, ws, pm, config.JobQueueConfig{Enabled: true}); err != nil && !errors.Is(err, context.Canceled) {
			t.Logf("durable worker stopped: %v", err)
		}
	}()

	scanID, _, err := pm.RequestScan(context.Background(), ScanRequest{
		GitURL:            "https://github.com/example/repo",
		ProjectIdentifier: "verify-oss",
		Branch:            "main",
	})
	if err != nil {
		t.Fatalf("RequestScan: %v", err)
	}

	deadline := time.Now().Add(8 * time.Second)
	var job *models.ScanJob
	for time.Now().Before(deadline) {
		j, err := ws.GetScanJob(context.Background(), scanID)
		if err != nil {
			t.Fatalf("GetScanJob: %v", err)
		}
		if j != nil && (j.Status == models.ScanStatusCompleted || j.Status == models.ScanStatusFailed) {
			job = j
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if job == nil {
		t.Fatalf("job did not reach terminal status within deadline")
	}
	if job.StartedAt == nil {
		t.Fatalf("startedAt is nil")
	}
	if job.FinishedAt == nil {
		t.Fatalf("finishedAt is nil")
	}

	eng.mu.Lock()
	invocations := eng.invocations
	eng.mu.Unlock()
	if invocations != 1 {
		t.Fatalf("expected exactly 1 engine invocation, got %d", invocations)
	}
}
