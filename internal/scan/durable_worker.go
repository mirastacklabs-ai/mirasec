package scan

import (
	"context"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// RunDurableScanWorker polls the SQL-backed scan_jobs table for pending jobs
// and executes them. It is the sole executor of source-code and endpoint
// scans when no Valkey queue is configured. Network-discovery jobs are never
// claimed here; they are executed by networkdiscovery.RunDiscoverWorker.
func RunDurableScanWorker(ctx context.Context, q store.ScanJobQueue, manager *ProcessManager, cfg config.JobQueueConfig) error {
	logging.Logger.Infow("durable scan worker started")
	ticker := time.NewTicker(cfg.PollInterval())
	defer ticker.Stop()
	leaseTicker := time.NewTicker(cfg.ClaimLease())
	defer leaseTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			logging.Logger.Infow("durable scan worker stopped")
			return ctx.Err()
		case <-ticker.C:
			job, ok, err := q.ClaimPendingScanJob(ctx, time.Now().UTC(), models.ScanTypeNetworkDiscovery, cfg.EffectiveBatchSize())
			if err != nil {
				logging.Logger.Errorw("durable scan worker claim error", "error", err)
				continue
			}
			if !ok {
				continue
			}
			logging.Logger.Infow("durable scan worker claimed job", "scanId", job.ID.String())
			if err := manager.RunClaimedJob(ctx, *job); err != nil {
				logging.Logger.Errorw("durable scan worker job failed", "scanId", job.ID.String(), "error", err)
			}
		case <-leaseTicker.C:
			count, err := q.RequeueStaleRunningScanJobs(ctx, time.Now().UTC().Add(-cfg.ClaimLease()))
			if err != nil {
				logging.Logger.Errorw("durable scan worker requeue error", "error", err)
				continue
			}
			if count > 0 {
				logging.Logger.Infow("durable scan worker requeued stale jobs", "count", count)
			}
		}
	}
}
