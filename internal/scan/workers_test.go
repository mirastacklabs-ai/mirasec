package scan

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestRunScanWorkers_ClaimsAllScanTypes(t *testing.T) {
	st := newSQLite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pm := NewProcessManager(&fakeEngine{}, st, bus.New(st.AppendEvent, 0), DispatchQueue)

	var mu sync.Mutex
	ran := map[string]int{}
	types := []string{ScanTypeSourceCode, ScanTypeEndpoint, models.ScanTypeNetworkDiscovery}
	ids := map[string]uuid.UUID{}
	for _, ty := range types {
		ty := ty
		pm.SetRunner(ty, func(ctx context.Context, job models.ScanJob) error {
			mu.Lock()
			ran[ty]++
			mu.Unlock()
			return nil
		})
		id := uuid.NewV5(models.NamespaceUUID, "job:"+ty)
		ids[ty] = id
		if err := st.CreateScanJob(ctx, models.ScanJob{ID: id, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{"scanType": ty}}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- RunScanWorkers(ctx, st, pm, config.JobQueueConfig{Workers: 2, PollIntervalMS: 10, ClaimLeaseSeconds: 3600})
	}()
	for _, ty := range types {
		waitStatus(t, st, ids[ty], models.ScanStatusCompleted)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("RunScanWorkers: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("workers did not stop")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, ty := range types {
		if ran[ty] != 1 {
			t.Fatalf("type %s ran %d times, want 1", ty, ran[ty])
		}
	}
}
