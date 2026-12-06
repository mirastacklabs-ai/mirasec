package networkdiscovery

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// RunNetworkDiscoveryWorker continuously claims jobs from Valkey and executes
// network discovery scans using the provided scanner. It persists reports and
// updates scan status in the store.
func RunNetworkDiscoveryWorker(ctx context.Context, q valkey.QueueClient, st store.Store, scanner Scanner) {
	if q == nil || st == nil || scanner == nil {
		logging.Logger.Warn("network discovery worker missing dependencies; not starting")
		return
	}
	for {
		select {
		case <-ctx.Done():
			logging.Logger.Info("network discovery worker shutting down")
			return
		default:
		}
		job, err := q.Claim(ctx)
		if err != nil {
			logging.Logger.Errorw("failed to claim job", "error", err)
			time.Sleep(1 * time.Second)
			continue
		}
		// no message available
		if job.ID == "" && job.ScanID == "" {
			continue
		}
		logging.Logger.Infow("claimed network discovery job", "id", job.ID, "scanId", job.ScanID)
		logging.Logger.Debugw("network discovery job metadata", "id", job.ID, "scanId", job.ScanID, "metadata", job.Metadata)

		// parse scanID
		scanUUID, err := uuid.FromString(job.ScanID)
		if err != nil {
			logging.Logger.Errorw("invalid scan id in job", "scanId", job.ScanID, "err", err)
			_ = q.Fail(ctx, job, fmt.Errorf("invalid scan id: %w", err))
			continue
		}

		// extract metadata
		subnet := ""
		var opts ScanOptions
		var providedReportID uuid.UUID
		var submittedAtStr string
		if job.Metadata != nil {
			if s, ok := job.Metadata["subnet"].(string); ok {
				subnet = s
			}
			if so, ok := job.Metadata["scanOptions"]; ok {
				// marshal/unmarshal to the ScanOptions struct
				if b, err := json.Marshal(so); err == nil {
					_ = json.Unmarshal(b, &opts)
				}
			}
			if rid, ok := job.Metadata["reportId"].(string); ok {
				if parsed, perr := uuid.FromString(rid); perr == nil {
					providedReportID = parsed
				}
			}
			if s, ok := job.Metadata["submittedAt"].(string); ok {
				submittedAtStr = s
			}
		}
		if subnet == "" {
			// If the job isn't intended for network discovery (no subnet and
			// no explicit scanType marker), skip it by acknowledging the
			// message for this consumer group so other workers can process it.
			// Previously we failed such jobs which pushed unrelated jobs to the
			// DLQ; that caused source-code scan jobs to be misclassified as
			// network discovery failures.
			if job.Metadata != nil {
				if stype, ok := job.Metadata["scanType"].(string); ok && stype != "network-discovery" {
					logging.Logger.Debugw("skipping job not intended for network discovery", "scanId", scanUUID.String(), "scanType", stype)
					_ = q.Ack(ctx, job)
					continue
				}
			}
			logging.Logger.Debugw("job missing subnet metadata; skipping for network discovery", "scanId", scanUUID.String())
			_ = q.Ack(ctx, job)
			continue
		}

		logging.Logger.Debugw("parsed network discovery job", "scanId", scanUUID.String(), "subnet", subnet, "options", opts, "providedReportId", providedReportID, "submittedAt", submittedAtStr)

		// update scan status to running
		startedAt := time.Now().UTC()
		logging.Logger.Debugw("updating scan status to running", "scanId", scanUUID.String(), "startedAt", startedAt)
		_ = st.UpdateScanStatus(ctx, scanUUID, "running", &startedAt, nil)
		// publish running event if possible
		_ = q.Publish(ctx, models.ProgressEvent{ID: uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:%s:%s", scanUUID, startedAt.Format(time.RFC3339))), ScanID: scanUUID, Timestamp: startedAt, Type: "status", Payload: map[string]any{"status": "running", "startedAt": startedAt.Format(time.RFC3339)}})

		// Execute the scan with a context that respects parent cancellation
		logging.Logger.Debugw("starting nmap scan", "scanId", scanUUID.String(), "subnet", subnet, "opts", opts)
		// publisher wraps valkey.Publish to accept a generic payload from the scanner
		publisher := func(payload any) error {
			// expect the scanner to send models.ProgressEvent or compatible payload
			if ev, ok := payload.(models.ProgressEvent); ok {
				return q.Publish(ctx, ev)
			}
			// unknown payload type: ignore
			return nil
		}

		report, err := scanner.Scan(ctx, subnet, opts, publisher)
		if err != nil {
			logging.Logger.Errorw("scanner returned error", "scanId", scanUUID.String(), "error", err)
		}
		if err != nil {
			logging.Logger.Errorw("network discovery scan failed", "scanId", scanUUID.String(), "err", err)
			finishedAt := time.Now().UTC()
			_ = st.UpdateScanStatus(ctx, scanUUID, "failed", &startedAt, &finishedAt)
			_ = q.Fail(ctx, job, err)
			_ = q.Publish(ctx, models.ProgressEvent{ID: uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:%s:%s", scanUUID, finishedAt.Format(time.RFC3339))), ScanID: scanUUID, Timestamp: finishedAt, Type: "status", Payload: map[string]any{"status": "failed", "startedAt": startedAt.Format(time.RFC3339), "finishedAt": finishedAt.Format(time.RFC3339)}})
			continue
		}

		// Persist report. Prefer reportId provided in the job metadata; otherwise
		// generate a deterministic fallback using the submission timestamp when available.
		var reportID uuid.UUID
		if providedReportID != uuid.Nil {
			reportID = providedReportID
		} else {
			// attempt to use submittedAt from metadata as part of the fallback seed
			seedTs := time.Now().UTC()
			if submittedAtStr != "" {
				if parsed, perr := time.Parse(time.RFC3339Nano, submittedAtStr); perr == nil {
					seedTs = parsed
				}
			}
			seed := fmt.Sprintf("network-discovery:report:%s:%s:%s:%s", subnet, opts.Ports, seedTs.Format(time.RFC3339Nano), scanUUID.String())
			reportID = uuid.Must(uuid.NewV5(models.NamespaceUUID, seed), nil)
		}
		report.ScanID = scanUUID
		report.ReportID = reportID
		if submittedAtStr != "" {
			if parsed, perr := time.Parse(time.RFC3339Nano, submittedAtStr); perr == nil {
				report.SubmittedAt = parsed
			} else {
				report.SubmittedAt = time.Now().UTC()
			}
		} else {
			report.SubmittedAt = time.Now().UTC()
		}
		logging.Logger.Debugw("persisting network discovery report", "scanId", scanUUID.String(), "reportId", reportID.String())
		if err := st.CreateNetworkDiscoveryScanReport(ctx, reportID, scanUUID, report); err != nil {
			logging.Logger.Errorw("failed to persist network discovery report", "scanId", scanUUID.String(), "err", err)
			finishedAt := time.Now().UTC()
			_ = st.UpdateScanStatus(ctx, scanUUID, "failed", &startedAt, &finishedAt)
			_ = q.Fail(ctx, job, err)
			continue
		}
		logging.Logger.Debugw("network discovery report persisted", "scanId", scanUUID.String(), "reportId", reportID.String())

		// mark completed
		finishedAt := time.Now().UTC()
		_ = st.UpdateScanStatus(ctx, scanUUID, "completed", &startedAt, &finishedAt)
		_ = q.Ack(ctx, job)
		_ = q.Publish(ctx, models.ProgressEvent{ID: uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:%s:%s", scanUUID, finishedAt.Format(time.RFC3339))), ScanID: scanUUID, Timestamp: finishedAt, Type: "status", Payload: map[string]any{"status": "completed", "startedAt": startedAt.Format(time.RFC3339), "finishedAt": finishedAt.Format(time.RFC3339), "reportId": reportID.String()}})
		logging.Logger.Infow("network discovery job completed", "scanId", scanUUID.String(), "reportId", reportID.String())
		logging.Logger.Debugw("published completed event", "scanId", scanUUID.String(), "reportId", reportID.String())
	}
}
