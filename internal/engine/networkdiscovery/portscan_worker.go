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
	nmap "github.com/mirastacklabs-ai/mirasec/internal/thirdparty/nmap"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// Indirection to allow faking scanner runs in unit tests.
var runNmapScanner = func(ctx context.Context, opts ...nmap.Option) (*nmap.Run, []string, error) {
	scanner, serr := nmap.NewScanner(ctx, opts...)
	if serr != nil {
		return nil, nil, serr
	}
	run, warningsPtr, err := scanner.Run()
	var warnings []string
	if warningsPtr != nil {
		warnings = *warningsPtr
	}
	return run, warnings, err
}

// RunPortscanWorker consumes PORTSCAN_HOST tasks, runs a conservative port
// scan for the provided IP, publishes per-host progress events and enqueues
// an enrich job for hosts with open ports.
func RunPortscanWorker(ctx context.Context, q valkey.QueueClient, st store.Store) {
	if q == nil {
		logging.Logger.Warn("portscan worker missing dependencies; not starting")
		return
	}
	for {
		select {
		case <-ctx.Done():
			logging.Logger.Info("portscan worker shutting down")
			return
		default:
		}

		job, err := q.Claim(ctx)
		if err != nil {
			logging.Logger.Errorw("portscan worker failed to claim job", "err", err)
			time.Sleep(1 * time.Second)
			continue
		}
		if job.ID == "" && job.ScanID == "" {
			continue
		}
		logging.Logger.Infow("portscan worker claimed job", "id", job.ID, "scanId", job.ScanID)

		scanUUID, err := uuid.FromString(job.ScanID)
		if err != nil {
			logging.Logger.Errorw("portscan worker invalid scan id", "scanId", job.ScanID, "err", err)
			_ = q.Fail(ctx, job, fmt.Errorf("invalid scan id: %w", err))
			continue
		}

		// extract metadata
		ip := ""
		var opts ScanOptions
		if job.Metadata != nil {
			if s, ok := job.Metadata["ip"].(string); ok {
				ip = s
			}
			if so, ok := job.Metadata["scanOptions"]; ok {
				if b, merr := json.Marshal(so); merr == nil {
					_ = json.Unmarshal(b, &opts)
				}
			}
		}
		if ip == "" {
			logging.Logger.Debugw("portscan job missing ip; acking and skipping", "scanId", scanUUID.String())
			_ = q.Ack(ctx, job)
			continue
		}

		// persist host (best-effort)
		if st != nil {
			if err := st.CreateHost(ctx, scanUUID, ip, nil); err != nil {
				logging.Logger.Warnw("portscan failed to persist host", "err", err, "ip", ip)
			}
		}

		// respect the global nmap semaphore
		if err := AcquireNmap(ctx); err != nil {
			logging.Logger.Errorw("portscan failed to acquire nmap semaphore", "err", err)
			_ = q.Fail(ctx, job, err)
			continue
		}

		// build nmap options
		ports := opts.Ports
		if ports == "" {
			ports = "1-1024"
		}
		nmapOpts := []nmap.Option{nmap.WithTargets(ip), nmap.WithSkipHostDiscovery(), nmap.WithPorts(ports)}
		if opts.ServiceDetection {
			nmapOpts = append(nmapOpts, nmap.WithServiceInfo())
		}

		// per-host timeout
		hostTimeout := 30 * time.Second
		if opts.PortIdleTimeoutSeconds > 0 {
			hostTimeout = time.Duration(opts.PortIdleTimeoutSeconds) * time.Second
		}
		runCtx, cancel := context.WithTimeout(ctx, hostTimeout+15*time.Second)
		defer cancel()

		run, warnings, rerr := runNmapScanner(runCtx, nmapOpts...)
		// release semaphore immediately after the nmap invocation finishes
		ReleaseNmap()
		if rerr != nil {
			logging.Logger.Debugw("portscan nmap run error", "ip", ip, "err", rerr, "warnings", warnings)
			_ = q.Fail(ctx, job, rerr)
			continue
		}

		// collect ports
		openPorts := []map[string]any{}
		for _, h := range run.Hosts {
			for _, p := range h.Ports {
				openPorts = append(openPorts, map[string]any{"port": int(p.ID), "protocol": p.Protocol, "service": p.Service.Name})
				// metrics: count discovered ports
				PortsFoundTotal.Inc()
				// persist port to store (best-effort)
				if st != nil {
					if err := st.CreatePort(ctx, scanUUID, ip, int(p.ID), p.Protocol, p.Service.Name, 1.0, false, nil); err != nil {
						logging.Logger.Warnw("portscan failed to persist port", "err", err, "ip", ip, "port", p.ID)
					}
				}
			}
		}

		// publish progress event for this host
		evID := uuid.Must(uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:portscan:%s:%s", scanUUID.String(), ip)), nil)
		ev := models.ProgressEvent{ID: evID, ScanID: scanUUID, Timestamp: time.Now().UTC(), Type: "host_ports", Payload: map[string]any{"ip": ip, "openPorts": openPorts}}
		if err := q.Publish(ctx, ev); err != nil {
			logging.Logger.Warnw("portscan failed to publish event", "err", err, "ip", ip)
		}

		// enqueue enrich job if ports were found
		if len(openPorts) > 0 {
			meta := map[string]any{"ip": ip, "openPorts": openPorts, "scanType": "enrich"}
			if opts.ServiceDetection || opts.TLSDetection || opts.OSDetection {
				meta["scanOptions"] = opts
			}
			jobMsg := valkey.JobMessage{ScanID: scanUUID.String(), Metadata: meta}
			if err := q.Enqueue(ctx, jobMsg); err != nil {
				logging.Logger.Errorw("portscan failed to enqueue enrich job", "err", err, "ip", ip)
			}
		}

		_ = q.Ack(ctx, job)
		logging.Logger.Infow("portscan completed", "scanId", scanUUID.String(), "ip", ip, "openPorts", len(openPorts))
	}
}
