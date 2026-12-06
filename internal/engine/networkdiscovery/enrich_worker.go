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

var osDetectSem chan struct{}

func acquireOSDetect() {
	if osDetectSem == nil {
		osDetectSem = make(chan struct{}, 1)
	}
	osDetectSem <- struct{}{}
}

func releaseOSDetect() {
	if osDetectSem == nil {
		return
	}
	select {
	case <-osDetectSem:
	default:
	}
}

// RunEnrichWorker consumes enrich tasks and runs heavier scans (service/TLS/OS).
func RunEnrichWorker(ctx context.Context, q valkey.QueueClient, st store.Store) {
	if q == nil {
		logging.Logger.Warn("enrich worker missing dependencies; not starting")
		return
	}
	for {
		select {
		case <-ctx.Done():
			logging.Logger.Info("enrich worker shutting down")
			return
		default:
		}

		job, err := q.Claim(ctx)
		if err != nil {
			logging.Logger.Errorw("enrich worker failed to claim job", "err", err)
			time.Sleep(1 * time.Second)
			continue
		}
		if job.ID == "" && job.ScanID == "" {
			continue
		}
		logging.Logger.Infow("enrich worker claimed job", "id", job.ID, "scanId", job.ScanID)

		scanUUID, err := uuid.FromString(job.ScanID)
		if err != nil {
			logging.Logger.Errorw("enrich worker invalid scan id", "scanId", job.ScanID, "err", err)
			_ = q.Fail(ctx, job, fmt.Errorf("invalid scan id: %w", err))
			continue
		}

		// parse metadata
		ip := ""
		var opts ScanOptions
		var openPorts any
		if job.Metadata != nil {
			if s, ok := job.Metadata["ip"].(string); ok {
				ip = s
			}
			if op, ok := job.Metadata["openPorts"]; ok {
				openPorts = op
			}
			if so, ok := job.Metadata["scanOptions"]; ok {
				if b, merr := json.Marshal(so); merr == nil {
					_ = json.Unmarshal(b, &opts)
				}
			}
		}
		if ip == "" {
			logging.Logger.Debugw("enrich job missing ip; acking and skipping", "scanId", scanUUID.String())
			_ = q.Ack(ctx, job)
			continue
		}

		// acquire nmap semaphore
		if err := AcquireNmap(ctx); err != nil {
			logging.Logger.Errorw("enrich failed to acquire nmap semaphore", "err", err)
			_ = q.Fail(ctx, job, err)
			continue
		}

		// throttle OS detection separately if requested
		wantOS := opts.OSDetection
		if wantOS {
			acquireOSDetect()
		}

		// build options
		nmapOpts := []nmap.Option{nmap.WithTargets(ip), nmap.WithSkipHostDiscovery()}
		if opts.Ports != "" {
			nmapOpts = append(nmapOpts, nmap.WithPorts(opts.Ports))
		}
		if opts.ServiceDetection {
			nmapOpts = append(nmapOpts, nmap.WithServiceInfo())
		}
		if opts.TLSDetection {
			if nseAvailable() {
				nmapOpts = append(nmapOpts, nmap.WithScripts("ssl-cert", "ssl-enum-ciphers"))
			} else {
				logging.Logger.Warnw("NSE scripts not available; skipping TLS scripts", "ip", ip)
			}
		}
		if wantOS {
			nmapOpts = append(nmapOpts, nmap.WithOSDetection())
		}

		// per-host timeout for enrich is larger
		timeout := 60 * time.Second
		if opts.TimeoutSeconds > 0 {
			timeout = time.Duration(opts.TimeoutSeconds) * time.Second
		}
		runCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		run, warnings, rerr := runNmapScanner(runCtx, nmapOpts...)
		if wantOS {
			releaseOSDetect()
		}
		// release global semaphore after run
		ReleaseNmap()
		if rerr != nil {
			logging.Logger.Debugw("enrich nmap run error", "ip", ip, "err", rerr, "warnings", warnings)
			_ = q.Fail(ctx, job, rerr)
			continue
		}

		// gather findings
		findings := map[string]any{"ip": ip, "openPorts": openPorts, "services": []any{}, "os": nil}
		if run != nil && len(run.Hosts) > 0 {
			h := run.Hosts[0]
			svcList := []any{}
			for _, p := range h.Ports {
				svcList = append(svcList, map[string]any{"port": int(p.ID), "protocol": p.Protocol, "service": p.Service.Name, "version": p.Service.Version})
			}
			findings["services"] = svcList
			if wantOS && len(h.OS.Matches) > 0 {
				findings["os"] = map[string]any{"name": h.OS.Matches[0].Name, "accuracy": h.OS.Matches[0].Accuracy}
			}
		}

		evID := uuid.Must(uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:enrich:%s:%s", scanUUID.String(), ip)), nil)
		ev := models.ProgressEvent{ID: evID, ScanID: scanUUID, Timestamp: time.Now().UTC(), Type: "host_enrich", Payload: findings}
		if err := q.Publish(ctx, ev); err != nil {
			logging.Logger.Warnw("enrich worker failed to publish event", "err", err, "ip", ip)
		}

		// Persist OS guess if available
		if st != nil && wantOS && run != nil && len(run.Hosts) > 0 && len(run.Hosts[0].OS.Matches) > 0 {
			osm := run.Hosts[0].OS.Matches[0]
			if err := st.CreateOsGuess(ctx, scanUUID, ip, osm.Name, osm.Accuracy); err != nil {
				logging.Logger.Warnw("enrich worker failed to persist os guess", "err", err, "ip", ip)
			}
		}

		// Persist TLS findings if TLS detection requested and scripts returned data
		if st != nil && opts.TLSDetection && run != nil && len(run.Hosts) > 0 {
			h := run.Hosts[0]
			for _, p := range h.Ports {
				// if p.Service has TLS indication or script output contains ssl, create a TlsFinding
				evidence := map[string]any{"service": p.Service.Name, "version": p.Service.Version}
				if p.Service.Name == "https" || p.Service.Name == "ssl" || p.Service.Name == "tls" {
					_ = st.CreateTlsFinding(ctx, scanUUID, ip, int(p.ID), "", "", "", evidence)
				}
				// mark port as TLS if service appears TLS-y
				if p.Service.Name == "https" || p.Service.Name == "ssl" || p.Service.Name == "tls" {
					if err := st.CreatePort(ctx, scanUUID, ip, int(p.ID), p.Protocol, p.Service.Name, 1.0, true, nil); err != nil {
						logging.Logger.Warnw("enrich worker failed to persist tls port", "err", err, "ip", ip, "port", p.ID)
					}
				}
			}
		}

		_ = q.Ack(ctx, job)
		logging.Logger.Infow("enrich worker completed", "scanId", scanUUID.String(), "ip", ip)
	}
}
