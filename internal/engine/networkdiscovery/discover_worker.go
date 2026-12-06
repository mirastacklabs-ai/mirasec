package networkdiscovery

import (
	"context"
	"fmt"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// package-level indirection for testability
var runCmdAndParse = RunCmdAndParse

// RunDiscoverWorker consumes DISCOVER_SUBNET_CHUNK tasks and performs a
// lightweight host discovery (-sn) for the provided chunk. For each live
// host discovered it publishes a ProgressEvent and enqueues a PORTSCAN_HOST
// task for downstream port scanning.
func RunDiscoverWorker(ctx context.Context, q valkey.QueueClient, st store.Store) {
	if q == nil {
		logging.Logger.Warn("discover worker missing dependencies; not starting")
		return
	}
	for {
		select {
		case <-ctx.Done():
			logging.Logger.Info("discover worker shutting down")
			return
		default:
		}

		job, err := q.Claim(ctx)
		if err != nil {
			logging.Logger.Errorw("discover worker failed to claim job", "err", err)
			time.Sleep(1 * time.Second)
			continue
		}
		if job.ID == "" && job.ScanID == "" {
			continue
		}

		logging.Logger.Infow("discover worker claimed job", "id", job.ID, "scanId", job.ScanID)

		scanUUID, err := uuid.FromString(job.ScanID)
		if err != nil {
			logging.Logger.Errorw("discover worker invalid scan id", "scanId", job.ScanID, "err", err)
			_ = q.Fail(ctx, job, fmt.Errorf("invalid scan id: %w", err))
			continue
		}

		// Expect chunkCIDR in metadata
		chunkCIDR := ""
		var scanOptions any
		if job.Metadata != nil {
			if s, ok := job.Metadata["chunkCIDR"].(string); ok {
				chunkCIDR = s
			}
			if so, ok := job.Metadata["scanOptions"]; ok {
				scanOptions = so
			}
		}
		if chunkCIDR == "" {
			logging.Logger.Debugw("discover job missing chunkCIDR; acking and skipping", "scanId", scanUUID.String())
			_ = q.Ack(ctx, job)
			continue
		}

		// Acquire global nmap semaphore before spawning nmap process
		if err := AcquireNmap(ctx); err != nil {
			logging.Logger.Errorw("discover worker failed to acquire nmap semaphore", "err", err)
			_ = q.Fail(ctx, job, err)
			continue
		}

		// Build nmap args for discovery streaming XML
		args := []string{"-oX", "-", "-sn", "--host-timeout", "5s", chunkCIDR}
		// Run command and parse hosts
		onHost := func(h nmapHostXML) error {
			// extract preferred IPv4 address
			ipAddr := ""
			for _, a := range h.Addresses {
				if strings.ToLower(a.AddrType) == "ipv4" {
					ipAddr = a.Addr
					break
				}
			}
			if ipAddr == "" && len(h.Addresses) > 0 {
				ipAddr = h.Addresses[0].Addr
			}
			if ipAddr == "" {
				return nil
			}
			// metrics: discovered host
			HostsUpTotal.Inc()

			// persist host to store (best-effort)
			if st != nil {
				if err := st.CreateHost(ctx, scanUUID, ipAddr, map[string]any{"chunkCIDR": chunkCIDR}); err != nil {
					logging.Logger.Warnw("discover worker failed to persist host", "err", err, "ip", ipAddr)
				}
			}

			// publish host discovered event
			evID := uuid.Must(uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:discover:%s:%s", scanUUID.String(), ipAddr)), nil)
			ev := models.ProgressEvent{ID: evID, ScanID: scanUUID, Timestamp: time.Now().UTC(), Type: "host_discovered", Payload: map[string]any{"ip": ipAddr, "chunk": chunkCIDR}}
			if err := q.Publish(ctx, ev); err != nil {
				logging.Logger.Warnw("discover worker failed to publish event", "err", err, "ip", ipAddr)
			}

			// enqueue portscan host job
			jobMsg := valkey.JobMessage{ScanID: scanUUID.String(), Metadata: map[string]any{"ip": ipAddr, "scanType": "network-discovery"}}
			if scanOptions != nil {
				jobMsg.Metadata["scanOptions"] = scanOptions
			}
			if err := q.Enqueue(ctx, jobMsg); err != nil {
				logging.Logger.Errorw("discover worker failed to enqueue portscan job", "err", err, "ip", ipAddr)
			}
			return nil
		}

		// Run streaming nmap in a cancellable context derived from parent
		start := time.Now()
		runCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		err = runCmdAndParse(runCtx, "nmap", args, onHost)
		cancel()
		// record chunk duration
		ChunkDurationSeconds.Observe(time.Since(start).Seconds())
		// release semaphore now (ensure release regardless of error)
		if err != nil {
			NmapErrorsTotal.Inc()
		}
		ReleaseNmap()

		if err != nil {
			logging.Logger.Errorw("discover worker nmap discovery failed", "err", err, "chunk", chunkCIDR)
			_ = q.Fail(ctx, job, err)
			continue
		}

		// ack the processed chunk
		_ = q.Ack(ctx, job)
		logging.Logger.Infow("discover worker completed chunk", "scanId", scanUUID.String(), "chunk", chunkCIDR)
	}
}
