package scan

import (
	"context"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// RunScanWorkers polls the SQL-backed scan_jobs table for pending queue jobs and
// runs them through pm, which routes each job by its scan type. It starts
// cfg.Workers workers (runtime.NumCPU() when <= 0) plus one lease loop that
// requeues stale running jobs, and blocks until ctx ends.
func RunScanWorkers(ctx context.Context, q store.ScanJobQueue, pm *ProcessManager, cfg config.JobQueueConfig) error {
	workers := cfg.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	logging.Logger.Infow("scan workers started", "workers", workers)
	pm.SetLease(cfg.ClaimLease())

	// Inline jobs whose heartbeat expired belong to a dead process.
	if n, err := q.FailStaleInlineJobs(ctx, time.Now().UTC().Add(-cfg.ClaimLease()), "interrupted"); err != nil {
		logging.Logger.Errorw("scan workers: fail stale inline jobs", "error", err)
	} else if n > 0 {
		logging.Logger.Infow("scan workers: failed interrupted inline jobs", "count", n)
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			workerLoop(ctx, q, pm, cfg)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		leaseLoop(ctx, q, cfg)
	}()
	wg.Wait()
	logging.Logger.Infow("scan workers stopped")
	return ctx.Err()
}

func workerLoop(ctx context.Context, q store.ScanJobQueue, pm *ProcessManager, cfg config.JobQueueConfig) {
	ticker := time.NewTicker(cfg.PollInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		// Drain: keep claiming while jobs are available.
		for ctx.Err() == nil {
			job, ok, err := q.ClaimPendingScanJob(ctx, time.Now().UTC(), cfg.EffectiveBatchSize())
			if err != nil {
				logging.Logger.Errorw("scan worker claim error", "error", err)
				break
			}
			if !ok {
				break
			}
			logging.Logger.Infow("scan worker claimed job", "scanId", job.ID.String())
			if err := runClaimedSafely(ctx, pm, *job); err != nil {
				logging.Logger.Errorw("scan worker job failed", "scanId", job.ID.String(), "error", err)
			}
		}
	}
}

// runClaimedSafely keeps a panic outside the job runner (which execute already
// recovers) from killing the worker loop and the process.
func runClaimedSafely(ctx context.Context, pm *ProcessManager, job models.ScanJob) (err error) {
	defer func() {
		if r := recover(); r != nil {
			logging.Logger.Errorw("scan worker panicked", "scanId", job.ID.String(), "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	return pm.RunClaimedJob(ctx, job)
}

func leaseLoop(ctx context.Context, q store.ScanJobQueue, cfg config.JobQueueConfig) {
	ticker := time.NewTicker(cfg.ClaimLease())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			count, err := q.RequeueStaleRunningScanJobs(ctx, time.Now().UTC().Add(-cfg.ClaimLease()))
			if err != nil {
				logging.Logger.Errorw("scan workers requeue error", "error", err)
				continue
			}
			if count > 0 {
				logging.Logger.Infow("scan workers requeued stale jobs", "count", count)
			}
		}
	}
}
