package scan

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestRunScanWorkers_ClaimsAllScanTypes(t *testing.T) {
	st := newSQLite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pm := newWorkerPM(t, st, DispatchQueue)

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

// newWorkerPM builds a ProcessManager whose cleanup waits for every inline job
// goroutine (Stop joins them). A job's terminal event is written after its
// status flips to completed, so a test that returns on the status alone races
// the store close and the TempDir removal. Cleanups run last-in first-out, so
// this one, registered after newSQLite, runs before the store closes.
func newWorkerPM(t *testing.T, st interface {
	store.Store
	store.ScanJobQueue
}, d Dispatch) *ProcessManager {
	t.Helper()
	pm := NewProcessManager(&fakeEngine{}, st, bus.New(st.AppendEvent, 0), d)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pm.Stop(ctx); err != nil {
			t.Errorf("ProcessManager.Stop: %v", err)
		}
	})
	return pm
}

func startWorkers(ctx context.Context, st interface {
	store.Store
	store.ScanJobQueue
}, pm *ProcessManager, cfg config.JobQueueConfig) <-chan error {
	done := make(chan error, 1)
	go func() { done <- RunScanWorkers(ctx, st, pm, cfg) }()
	return done
}

func TestRunScanWorkers_HeartbeatKeepsLongQueueJobFromRequeue(t *testing.T) {
	st := newSQLite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pm := newWorkerPM(t, st, DispatchQueue)
	var runs atomic.Int32
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		runs.Add(1)
		time.Sleep(4500 * time.Millisecond) // > 2x the 2s lease
		return nil
	})
	id, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	done := startWorkers(ctx, st, pm, config.JobQueueConfig{Workers: 2, PollIntervalMS: 20, ClaimLeaseSeconds: 2})
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if j, _ := st.GetScanJob(ctx, id); j != nil && j.Status == models.ScanStatusCompleted {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	waitWorkers(t, done)
	if n := runs.Load(); n != 1 {
		t.Fatalf("job ran %d times, want 1 (requeued while alive)", n)
	}
	if j, _ := st.GetScanJob(context.Background(), id); j.Status != models.ScanStatusCompleted {
		t.Fatalf("status %q", j.Status)
	}
}

func TestRunScanWorkers_LiveInlineJobSurvivesStart(t *testing.T) {
	st := newSQLite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pm := newWorkerPM(t, st, DispatchInline)
	release := make(chan struct{})
	started := make(chan struct{})
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		close(started)
		<-release
		return nil
	})
	id, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	time.Sleep(1100 * time.Millisecond) // timestamps have 1s resolution; make started_at strictly older than "now"
	done := startWorkers(ctx, st, pm, config.JobQueueConfig{Workers: 1, PollIntervalMS: 20, ClaimLeaseSeconds: 3600})
	time.Sleep(200 * time.Millisecond)
	if j, _ := st.GetScanJob(ctx, id); j.Status != models.ScanStatusRunning {
		t.Fatalf("live inline job status %q, want running", j.Status)
	}
	close(release)
	waitStatus(t, st, id, models.ScanStatusCompleted)
	cancel()
	waitWorkers(t, done)
}

func TestRunScanWorkers_ExpiredInlineJobIsFailedInterrupted(t *testing.T) {
	st := newSQLite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pm := newWorkerPM(t, st, DispatchQueue)
	old := time.Now().UTC().Add(-2 * time.Hour)
	id := uuid.NewV5(models.NamespaceUUID, "dead-inline")
	if err := st.CreateScanJob(ctx, models.ScanJob{ID: id, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: old, Metadata: map[string]any{"executor": "inline"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateScanStatus(ctx, id, models.ScanStatusRunning, &old, nil); err != nil {
		t.Fatal(err)
	}
	done := startWorkers(ctx, st, pm, config.JobQueueConfig{Workers: 1, PollIntervalMS: 20, ClaimLeaseSeconds: 60})
	waitStatus(t, st, id, models.ScanStatusFailed)
	if j, _ := st.GetScanJob(ctx, id); j.Metadata["error"] != "interrupted" {
		t.Fatalf("metadata %v", j.Metadata)
	}
	cancel()
	waitWorkers(t, done)
}

func waitWorkers(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("RunScanWorkers: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("workers did not stop")
	}
}

// A panicking job must not kill the worker: it ends failed and the next job runs.
func TestRunScanWorkers_PanicDoesNotKillWorker(t *testing.T) {
	st := newSQLite(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pm := newWorkerPM(t, st, DispatchQueue)
	pm.SetRunner("boom", func(ctx context.Context, job models.ScanJob) error { panic("kaboom") })
	pm.SetRunner("ok", func(ctx context.Context, job models.ScanJob) error { return nil })
	mk := func(ty string) uuid.UUID {
		id := uuid.NewV5(models.NamespaceUUID, "job:"+ty)
		if err := st.CreateScanJob(ctx, models.ScanJob{ID: id, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{"scanType": ty}}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	boom := mk("boom")
	done := make(chan error, 1)
	go func() {
		done <- RunScanWorkers(ctx, st, pm, config.JobQueueConfig{Workers: 1, PollIntervalMS: 10, ClaimLeaseSeconds: 3600})
	}()
	waitStatus(t, st, boom, models.ScanStatusFailed)
	ok := mk("ok")
	waitStatus(t, st, ok, models.ScanStatusCompleted)
	cancel()
	waitWorkers(t, done)
}
