package scan

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

type stubEngine struct{}

func (s *stubEngine) Name() string                                               { return "stub" }
func (s *stubEngine) Start(ctx context.Context) error                            { return nil }
func (s *stubEngine) Stop(ctx context.Context) error                             { return nil }
func (s *stubEngine) ProcessScan(ctx context.Context, input any) (string, error) { return "stub", nil }

type fakeScanJobQueue struct {
	mu           sync.Mutex
	jobs         []*models.ScanJob
	claimIndex   int
	claimCount   int
	requeueCount int64
	requeueError error
	claimError   error
}

func (f *fakeScanJobQueue) ClaimPendingScanJob(ctx context.Context, startedAt time.Time, excludeScanType string, limit int) (*models.ScanJob, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.claimError != nil {
		return nil, false, f.claimError
	}
	if f.claimIndex >= len(f.jobs) {
		return nil, false, nil
	}
	job := f.jobs[f.claimIndex]
	f.claimIndex++
	f.claimCount++
	return job, true, nil
}

func (f *fakeScanJobQueue) RequeueStaleRunningScanJobs(ctx context.Context, cutoff time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.requeueError != nil {
		return 0, f.requeueError
	}
	count := f.requeueCount
	f.requeueCount = 0
	return count, nil
}

func TestRunDurableScanWorker_ExecutesClaimedJobExactlyOnce(t *testing.T) {
	job := &models.ScanJob{ID: models.NewScanID("url", "main", "abc"), Status: models.ScanStatusPending}
	queue := &fakeScanJobQueue{jobs: []*models.ScanJob{job}}
	pm := NewProcessManager(&stubEngine{}, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- RunDurableScanWorker(ctx, queue, pm, config.JobQueueConfig{
			PollIntervalMS:    10,
			ClaimLeaseSeconds: 3600,
			BatchSize:         10,
		})
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("RunDurableScanWorker: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop")
	}

	queue.mu.Lock()
	claimCount := queue.claimCount
	queue.mu.Unlock()
	if claimCount != 1 {
		t.Errorf("claimCount = %d, want 1", claimCount)
	}
}

func TestRunDurableScanWorker_StopsOnContextCancel(t *testing.T) {
	queue := &fakeScanJobQueue{}
	pm := NewProcessManager(&stubEngine{}, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- RunDurableScanWorker(ctx, queue, pm, config.JobQueueConfig{
			PollIntervalMS:    10,
			ClaimLeaseSeconds: 3600,
			BatchSize:         10,
		})
	}()

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop after context cancellation")
	}
}

func TestRunDurableScanWorker_RequeuesStaleJobsOnLeaseTick(t *testing.T) {
	queue := &fakeScanJobQueue{requeueCount: 2}
	pm := NewProcessManager(&stubEngine{}, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- RunDurableScanWorker(ctx, queue, pm, config.JobQueueConfig{
			PollIntervalMS:    10,
			ClaimLeaseSeconds: 1,
			BatchSize:         10,
		})
	}()

	time.Sleep(1500 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("RunDurableScanWorker: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop")
	}

	queue.mu.Lock()
	requeueCount := queue.requeueCount
	queue.mu.Unlock()
	if requeueCount != 0 {
		t.Errorf("requeueCount = %d, want 0 after consumption", requeueCount)
	}
}

func TestRunDurableScanWorker_ContinuesAfterClaimError(t *testing.T) {
	queue := &fakeScanJobQueue{claimError: errors.New("transient claim error")}
	pm := NewProcessManager(&stubEngine{}, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		done <- RunDurableScanWorker(ctx, queue, pm, config.JobQueueConfig{
			PollIntervalMS:    10,
			ClaimLeaseSeconds: 3600,
			BatchSize:         10,
		})
	}()

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not stop")
	}
}
