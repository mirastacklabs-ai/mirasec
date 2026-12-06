package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	uuid "github.com/gofrs/uuid/v5"

	"github.com/mirastacklabs-ai/mirasec/internal/engine"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	endpoint "github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// ScanRequest describes parameters required to launch a scan.
type ScanRequest struct {
	ProjectIdentifier string         `json:"projectIdentifier"`
	GitURL            string         `json:"gitUrl"`
	Path              string         `json:"-"` // set by trusted callers only (CLI, MCP), never decoded from JSON
	Branch            string         `json:"branch,omitempty"`
	Revision          string         `json:"revision,omitempty"`
	RequestedBy       string         `json:"requestedBy,omitempty"`
	Metadata          map[string]any `json:"metadata,omitempty"`
}

// ProcessManager persists scan metadata and dispatches engine work.
type ProcessManager struct {
	engine           engine.Engine
	endpointDetector *endpoint.EndpointDetector
	store            store.Store
	// Separate queue clients for different scan types. Nil values mean
	// the manager will execute jobs immediately instead of enqueueing.
	sourceQueue   valkey.QueueClient
	endpointQueue valkey.QueueClient
	networkQueue  valkey.QueueClient

	workerCtx context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	// durableQueueDispatch, when true, means a durable SQL-backed worker owns
	// job execution: RequestScan and RequestEndpointScan persist the job as
	// pending and return without executing it.
	durableQueueDispatch bool
}

// NewProcessManager constructs a manager backed by the provided dependencies.
func NewProcessManager(e engine.Engine, s store.Store, sourceQ, endpointQ, networkQ valkey.QueueClient) *ProcessManager {
	pm := &ProcessManager{engine: e, store: s, sourceQueue: sourceQ, endpointQueue: endpointQ, networkQueue: networkQ}
	return pm
}

// SetEndpointDetector sets the HTTP endpoint detector for endpoint scans.
func (pm *ProcessManager) SetEndpointDetector(d *endpoint.EndpointDetector) {
	pm.endpointDetector = d
}

// SetDurableQueueDispatch enables durable-queue ownership of job execution.
// It must be called before Start and is mutually exclusive with configured
// Valkey queues.
func (pm *ProcessManager) SetDurableQueueDispatch(enabled bool) {
	pm.durableQueueDispatch = enabled
}

// RunClaimedJob executes a job that a durable queue worker has already
// transitioned to running. It performs no status transition of its own on
// entry.
func (pm *ProcessManager) RunClaimedJob(ctx context.Context, job models.ScanJob) error {
	return pm.runJob(ctx, job)
}

// Start readies the store schema and begins queue polling when configured.
func (pm *ProcessManager) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	pm.workerCtx, pm.cancel = context.WithCancel(ctx)
	if pm.store != nil {
		if err := pm.store.EnsureSchema(pm.workerCtx); err != nil {
			logging.Logger.Errorw("failed to ensure store schema", "error", err)
		}
	}
	// Start dedicated queue workers for each configured queue so each
	// scan type uses its own consumer group and worker pool.
	if pm.sourceQueue != nil {
		pm.wg.Add(1)
		go func() {
			defer pm.wg.Done()
			pm.queueWorker(pm.workerCtx, pm.sourceQueue)
		}()
	}
	if pm.endpointQueue != nil {
		pm.wg.Add(1)
		go func() {
			defer pm.wg.Done()
			pm.queueWorker(pm.workerCtx, pm.endpointQueue)
		}()
	}
	if pm.networkQueue != nil {
		pm.wg.Add(1)
		go func() {
			defer pm.wg.Done()
			pm.queueWorker(pm.workerCtx, pm.networkQueue)
		}()
	}
}

// localPathKey is the job metadata key that holds the folder of a local-path
// scan. RequestScan sets it and strips it from caller-supplied metadata.
const localPathKey = "sourcePath"

// RequestScan persists the job metadata and enqueues or executes the work.
func (pm *ProcessManager) RequestScan(ctx context.Context, req ScanRequest) (uuid.UUID, uuid.UUID, error) {
	hasURL := strings.TrimSpace(req.GitURL) != ""
	hasPath := strings.TrimSpace(req.Path) != ""
	if hasURL == hasPath {
		return uuid.Nil, uuid.Nil, fmt.Errorf("exactly one of gitUrl or path is required")
	}
	source := req.GitURL
	if hasPath {
		abs, err := filepath.Abs(req.Path)
		if err != nil {
			return uuid.Nil, uuid.Nil, fmt.Errorf("invalid path: %w", err)
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			return uuid.Nil, uuid.Nil, fmt.Errorf("path %q is not a readable directory", req.Path)
		}
		req.Path = abs
		source = abs
	}
	if strings.TrimSpace(req.ProjectIdentifier) == "" {
		req.ProjectIdentifier = strings.TrimSuffix(filepath.Base(strings.TrimRight(source, "/")), ".git")
	}
	if strings.TrimSpace(req.ProjectIdentifier) == "" {
		return uuid.Nil, uuid.Nil, fmt.Errorf("projectIdentifier is required")
	}
	if hasURL && req.Branch == "" {
		req.Branch = "main"
	}
	// Include the API request timestamp and project identifier as part of
	// the scan name used to generate the UUID. This ensures submissions
	// are uniquely identified by gitUrl + projectIdentifier + submission time.
	ts := time.Now().UTC()
	logging.Logger.Debugw("requesting source scan", "gitUrl", req.GitURL, "projectIdentifier", req.ProjectIdentifier, "requestedBy", req.RequestedBy, "branch", req.Branch, "revision", req.Revision)
	scanID := models.NewScanIDFromSubmission(source, req.ProjectIdentifier, ts)
	// Provisional CBOM ID (will be replaced by real CBOM id after generation)
	cbomName := fmt.Sprintf("cbom:provisional:%s:%s", scanID.String(), ts)
	cbomID := uuid.NewV5(models.NamespaceUUID, cbomName)
	// ensure metadata contains provisional cbom id so it is persisted with the job
	// copy caller metadata without the internal local-path keys, so only
	// RequestScan can ever point a job at a folder
	meta := make(map[string]any, len(req.Metadata)+3)
	for k, v := range req.Metadata {
		if k == "path" || k == localPathKey {
			continue
		}
		meta[k] = v
	}
	req.Metadata = meta
	req.Metadata["cbomId"] = cbomID.String()
	// mark as a source code (CBOM) scan so downstream workers and status
	// routing can distinguish scan types.
	req.Metadata["scanType"] = "sourcecode"
	if hasPath {
		req.Metadata[localPathKey] = req.Path
	}

	job := models.ScanJob{
		ID:                scanID,
		GitURL:            req.GitURL,
		ProjectIdentifier: req.ProjectIdentifier,
		Branch:            req.Branch,
		Revision:          req.Revision,
		RequestedBy:       req.RequestedBy,
		Status:            models.ScanStatusPending,
		CreatedAt:         time.Now().UTC(),
		Metadata:          req.Metadata,
	}
	if pm.store != nil {
		if err := pm.store.CreateScanJob(ctx, job); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		logging.Logger.Infow("persisted scan job", "scanId", job.ID.String())
		logging.Logger.Debugw("persisted ScanJob to store", "scanId", job.ID.String(), "metadata", job.Metadata)
	}
	if pm.sourceQueue != nil {
		if err := pm.sourceQueue.Enqueue(ctx, valkey.JobMessage{
			ScanID:            job.ID.String(),
			GitURL:            job.GitURL,
			Revision:          job.Revision,
			Branch:            job.Branch,
			RequestedBy:       job.RequestedBy,
			ProjectIdentifier: job.ProjectIdentifier,
			Metadata:          job.Metadata,
		}); err != nil {
			logging.Logger.Errorw("failed to enqueue job", "scanId", job.ID.String(), "error", err)
			return scanID, cbomID, err
		}
		logging.Logger.Infow("enqueued scan job to source queue", "scanId", job.ID.String())
		logging.Logger.Debugw("enqueued job to sourceQueue", "scanId", job.ID.String(), "queueMetadata", job.Metadata)
	} else if pm.durableQueueDispatch {
		logging.Logger.Infow("job queued for durable worker", "scanId", job.ID.String())
	} else {
		go func() {
			workerCtx := pm.requestContext(ctx)
			if err := pm.runJob(workerCtx, job); err != nil {
				logging.Logger.Errorw("scan failed", "scanId", job.ID.String(), "error", err)
			}
		}()
		logging.Logger.Infow("executing scan job immediately", "scanId", job.ID.String())
	}
	return scanID, cbomID, nil
}

// RequestEndpointScan requests an endpoint scan (deterministic scan ID derived from endpoint)
func (pm *ProcessManager) RequestEndpointScan(ctx context.Context, endpoint string, sni string, offensive bool, projectIdentifier string) (uuid.UUID, uuid.UUID, error) {
	if strings.TrimSpace(endpoint) == "" {
		return uuid.Nil, uuid.Nil, fmt.Errorf("endpoint is required")
	}
	// Use endpoint as projectIdentifier if not provided
	if strings.TrimSpace(projectIdentifier) == "" {
		projectIdentifier = endpoint
	}
	// Generate unique scan ID including timestamp to allow multiple scans of the same endpoint
	ts := time.Now().UTC()
	scanID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint:%s:%s", endpoint, ts.Format(time.RFC3339Nano)))
	// Deterministically derive reportID now so it can be returned to clients immediately
	reportID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpointScanReport:%s:%s:%s", endpoint, ts.Format(time.RFC3339Nano), scanID.String()))
	job := models.ScanJob{
		ID:                scanID,
		GitURL:            "", // GitURL is for code scans only
		ProjectIdentifier: projectIdentifier,
		Status:            models.ScanStatusPending,
		CreatedAt:         ts,
		Metadata:          map[string]any{"scanType": "endpoint", "endpoint": endpoint, "sni": sni, "offensive": offensive, "reportId": reportID.String()},
	}
	logging.Logger.Debugw("requesting endpoint scan", "scanId", job.ID.String(), "endpoint", endpoint, "sni", sni, "project", projectIdentifier, "reportId", reportID.String())
	if pm.store != nil {
		if err := pm.store.CreateScanJob(ctx, job); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		// Ensure metadata is visible even if the initial create did not persist
		// the full metadata payload (defensive: UpdateScanMetadata is best-effort).
		meta := map[string]any{"scanType": "endpoint", "endpoint": endpoint, "sni": sni, "offensive": offensive, "reportId": reportID.String()}
		if err := pm.store.UpdateScanMetadata(ctx, job.ID, meta); err != nil {
			logging.Logger.Errorw("failed to update scan metadata after create", "scanId", job.ID.String(), "error", err)
		}
		logging.Logger.Infow("persisted endpoint scan job", "scanId", job.ID.String(), "endpoint", endpoint, "project", projectIdentifier)
	}
	if pm.endpointQueue != nil {
		if err := pm.endpointQueue.Enqueue(ctx, valkey.JobMessage{ScanID: job.ID.String(), GitURL: "", ProjectIdentifier: projectIdentifier, Metadata: job.Metadata}); err != nil {
			logging.Logger.Errorw("failed to enqueue endpoint job", "scanId", job.ID.String(), "error", err)
			return scanID, reportID, err
		}
		logging.Logger.Infow("enqueued endpoint scan job to endpoint queue", "scanId", job.ID.String())
		logging.Logger.Debugw("enqueued job to endpointQueue", "scanId", job.ID.String(), "metadata", job.Metadata)
	} else if pm.durableQueueDispatch {
		logging.Logger.Infow("job queued for durable worker", "scanId", job.ID.String())
	} else {
		go func() {
			workerCtx := pm.requestContext(ctx)
			if err := pm.runJob(workerCtx, job); err != nil {
				logging.Logger.Errorw("endpoint scan failed", "scanId", job.ID.String(), "error", err)
			}
		}()
		logging.Logger.Infow("executing endpoint scan job immediately", "scanId", job.ID.String())
	}
	return scanID, reportID, nil
}

func (pm *ProcessManager) queueWorker(ctx context.Context, q valkey.QueueClient) {
	if q == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		logging.Logger.Debugw("queueWorker awaiting claim")
		msg, err := q.Claim(ctx)
		if err != nil {
			logging.Logger.Errorw("queue claim failed", "error", err)
			time.Sleep(1 * time.Second)
			continue
		}
		// empty message means nothing to process
		if msg.ID == "" {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		logging.Logger.Debugw("queueWorker claimed message", "msgId", msg.ID, "scanId", msg.ScanID)
		job, err := pm.jobFromMessage(msg)
		if err != nil {
			logging.Logger.Errorw("invalid queue job", "msgId", msg.ID, "error", err)
			_ = q.Ack(ctx, msg)
			continue
		}
		logging.Logger.Debugw("queueWorker dispatching job to runJob", "scanId", job.ID.String())
		if err := pm.runJob(ctx, job); err != nil {
			logging.Logger.Errorw("runJob failed", "scanId", job.ID.String(), "error", err)
			_ = q.Fail(ctx, msg, err)
			_ = q.Ack(ctx, msg)
			continue
		}
		_ = q.Ack(ctx, msg)
		logging.Logger.Debugw("queueWorker acknowledged message", "msgId", msg.ID, "scanId", job.ID.String())
	}
}

func (pm *ProcessManager) runJob(ctx context.Context, job models.ScanJob) error {
	logging.Logger.Infow("starting scan job", "scanId", job.ID.String())
	start := time.Now().UTC()
	pm.updateStatus(ctx, job.ID, models.ScanStatusRunning, &start, nil)

	var err error
	// Route based on scanType metadata (endpoint vs repository/code scan)
	scanType := ""
	if job.Metadata != nil {
		if v, ok := job.Metadata["scanType"].(string); ok {
			scanType = v
		}
	}

	if scanType == "endpoint" {
		if pm.endpointDetector == nil {
			err = fmt.Errorf("endpoint detector not configured")
		} else {
			// Extract endpoint, SNI and offensive flags from metadata
			endpoint := ""
			sni := ""
			offensive := false
			if job.Metadata != nil {
				if v, ok := job.Metadata["endpoint"].(string); ok {
					endpoint = v
				}
				if v, ok := job.Metadata["sni"].(string); ok {
					sni = v
				}
				if v, ok := job.Metadata["offensive"].(bool); ok {
					offensive = v
				}
			}
			if endpoint == "" {
				err = fmt.Errorf("endpoint missing from metadata")
			} else {
				pm.endpointDetector.SetOffensiveTests(offensive)
				logging.Logger.Infow("routing to endpoint scanner", "scanId", job.ID.String(), "endpoint", endpoint, "project", job.ProjectIdentifier, "sni", sni, "offensive", offensive)
				err = pm.endpointDetector.RunEndpointScan(ctx, job.ID, endpoint)
				// After the endpoint detector completes, attempt to aggregate
				// results into a single JSON report and persist it to the store
				if pm.store != nil {
					// gather certificates and crypto assets
					certs := []any{}
					cryptoAssets, _ := pm.store.ListCryptoAssets(ctx, job.ID, 1000, 0)
					for _, a := range cryptoAssets {
						if a.AssetType == "certificate-signature" {
							certs = append(certs, a.Metadata)
						}
					}
					// quantum findings
					quantums, _ := pm.store.ListQuantumFindings(ctx, job.ID, 1000, 0)
					// vulnerabilities
					vulns, _ := pm.store.ListTLSVulnerabilities(ctx, job.ID, 1000, 0)
					// assemble report
					report := map[string]any{
						"scanId":          job.ID.String(),
						"endpoint":        endpoint,
						"generatedAt":     time.Now().UTC().Format(time.RFC3339),
						"certificates":    certs,
						"quantumFindings": quantums,
						"cryptoAssets":    cryptoAssets,
						"vulnerabilities": vulns,
					}
					b, merr := json.Marshal(report)
					if merr == nil {
						certsB, _ := json.Marshal(certs)
						quantB, _ := json.Marshal(quantums)
						cryptoB, _ := json.Marshal(cryptoAssets)
						vulnsB, _ := json.Marshal(vulns)
						var ridUUID uuid.UUID
						if rid, ok := job.Metadata["reportId"].(string); ok {
							if parsed, perr := uuid.FromString(rid); perr == nil {
								ridUUID = parsed
							} else {
								logging.Logger.Warnw("invalid reportId in metadata, generating fallback report id", "scanId", job.ID.String(), "error", perr)
								ridUUID = uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpointScanReport:%s:%s:%s", endpoint, time.Now().UTC().Format(time.RFC3339Nano), job.ID.String()))
							}
						} else {
							ridUUID = uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpointScanReport:%s:%s:%s", endpoint, time.Now().UTC().Format(time.RFC3339Nano), job.ID.String()))
						}
						rep := models.EndpointScanReport{
							ID:               ridUUID,
							ScanID:           job.ID,
							Endpoint:         endpoint,
							Generated:        time.Now().UTC(),
							ReportJSON:       string(b),
							CertificatesJson: certsB,
							QuantumJson:      quantB,
							CryptoJson:       cryptoB,
							VulnerJson:       vulnsB,
						}
						// compute per-target grouping and attach to the report
						{
							assetTarget := map[string]string{}
							targetsMap := map[string]map[string][]any{}
							for _, a := range cryptoAssets {
								target := endpoint
								if len(a.Evidence) > 0 && a.Evidence[0].File != "" {
									target = a.Evidence[0].File
								}
								assetTarget[a.ID.String()] = target
								m := targetsMap[target]
								if m == nil {
									m = map[string][]any{"certificates": {}, "cryptoAssets": {}, "protocols": {}, "vulnerabilities": {}, "quantumFindings": {}}
									targetsMap[target] = m
								}
								if a.AssetType == "certificate-signature" {
									m["certificates"] = append(m["certificates"], a.Metadata)
								} else {
									m["cryptoAssets"] = append(m["cryptoAssets"], a)
								}
								if a.AssetType == "tls-protocol" {
									m["protocols"] = append(m["protocols"], a.Name)
								}
							}
							for _, q := range quantums {
								t := assetTarget[q.AssetID.String()]
								if t == "" {
									t = endpoint
								}
								m := targetsMap[t]
								if m == nil {
									m = map[string][]any{"certificates": {}, "cryptoAssets": {}, "protocols": {}, "vulnerabilities": {}, "quantumFindings": {}}
									targetsMap[t] = m
								}
								m["quantumFindings"] = append(m["quantumFindings"], q)
							}
							for _, v := range vulns {
								t := fmt.Sprintf("%s:%d", v.Endpoint, v.Port)
								if t == ":0" || t == ":" {
									t = endpoint
								}
								m := targetsMap[t]
								if m == nil {
									m = map[string][]any{"certificates": {}, "cryptoAssets": {}, "protocols": {}, "vulnerabilities": {}, "quantumFindings": {}}
									targetsMap[t] = m
								}
								m["vulnerabilities"] = append(m["vulnerabilities"], v)
							}
							targetsArr := make([]map[string]any, 0, len(targetsMap))
							for t, m := range targetsMap {
								summary := map[string]any{"vulnerabilities": len(m["vulnerabilities"])}
								targetsArr = append(targetsArr, map[string]any{
									"target":          t,
									"generatedAt":     time.Now().UTC().Format(time.RFC3339),
									"protocols":       m["protocols"],
									"certificates":    m["certificates"],
									"cryptoAssets":    m["cryptoAssets"],
									"vulnerabilities": m["vulnerabilities"],
									"quantumFindings": m["quantumFindings"],
									"summary":         summary,
								})
							}
							targetsB, _ := json.Marshal(targetsArr)
							rep.TargetsJson = targetsB
						}
						if cerr := pm.store.CreateEndpointScanReport(ctx, rep); cerr != nil {
							logging.Logger.Errorw("failed to persist endpoint scan report", "scanId", job.ID.String(), "error", cerr)
						}
						if err == nil {
							err = pm.buildEndpointCBOM(ctx, job, rep)
						}
					} else {
						logging.Logger.Warnw("failed to marshal endpoint scan report", "scanId", job.ID.String(), "error", merr)
						if err == nil {
							err = fmt.Errorf("endpoint cbom: marshal report: %w", merr)
						}
					}
				}
			}
		}
	} else {
		// Repository/code scan - use CBOM engine
		logging.Logger.Infow("routing to CBOM engine", "scanId", job.ID.String(), "repo", job.GitURL, "project", job.ProjectIdentifier)
		_, err = pm.engine.ProcessScan(ctx, pm.engineInput(job))
	}

	finish := time.Now().UTC()
	status := models.ScanStatusCompleted
	if err != nil {
		status = models.ScanStatusFailed
	}
	pm.updateStatus(ctx, job.ID, status, nil, &finish)
	logging.Logger.Infow("scan job finished", "scanId", job.ID.String(), "status", status, "duration", finish.Sub(start))
	return err
}

func (pm *ProcessManager) updateStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) {
	// Construct ProgressEvent for status updates
	now := time.Now().UTC()
	ev := models.ProgressEvent{
		ID:        uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("event:%s:%s", scanID, now.Format(time.RFC3339Nano))),
		ScanID:    scanID,
		Timestamp: now,
		Type:      "STATUS",
		Payload:   map[string]any{"status": status},
	}
	if startedAt != nil {
		ev.Payload["startedAt"] = startedAt.Format(time.RFC3339)
	}
	if finishedAt != nil {
		ev.Payload["finishedAt"] = finishedAt.Format(time.RFC3339)
	}
	// Publish to the appropriate Valkey queue based on scanType when possible.
	// If a store is available, try to fetch the ScanJob to determine the scanType
	// (endpoint | network-discovery | sourcecode). Fall back to the previous
	// preference ordering if the job or metadata cannot be retrieved.
	publishTo := func(q valkey.QueueClient) {
		if q == nil {
			return
		}
		if err := q.Publish(ctx, ev); err != nil {
			logging.Logger.Errorw("failed to publish status event", "scanId", scanID.String(), "error", err)
		}
	}
	// attempt to determine scanType from persisted ScanJob
	var scanType string
	if pm.store != nil {
		if job, err := pm.store.GetScanJob(ctx, scanID); err == nil && job != nil {
			if job.Metadata != nil {
				if v, ok := job.Metadata["scanType"].(string); ok {
					scanType = v
				}
			}
		}
	}
	switch scanType {
	case "endpoint":
		publishTo(pm.endpointQueue)
	case "network-discovery":
		publishTo(pm.networkQueue)
	case "sourcecode", "":
		// default to source queue when unknown/empty (preserves prior behaviour)
		publishTo(pm.sourceQueue)
	default:
		// unknown scanType: fall back to source -> endpoint -> network
		if pm.sourceQueue != nil {
			publishTo(pm.sourceQueue)
		} else if pm.endpointQueue != nil {
			publishTo(pm.endpointQueue)
		} else {
			publishTo(pm.networkQueue)
		}
	}
	// Persist as a durable ScanEvent in the store (if available)
	if pm.store != nil {
		if err := pm.store.AppendEvent(ctx, ev); err != nil {
			logging.Logger.Errorw("failed to append scan event", "scanId", scanID.String(), "error", err)
		}
		// Also update the ScanJob status and timestamps so status is visible
		// when clients query the ScanJob directly (e.g., GET /api/v1/scan/{scanId}).
		if err := pm.store.UpdateScanStatus(ctx, scanID, status, startedAt, finishedAt); err != nil {
			logging.Logger.Errorw("failed to update scan status on job", "scanId", scanID.String(), "error", err)
		}
	}
}

func (pm *ProcessManager) jobFromMessage(msg valkey.JobMessage) (models.ScanJob, error) {
	if msg.ScanID == "" {
		return models.ScanJob{}, fmt.Errorf("scanId is required")
	}
	// GitURL can be empty for endpoint scans (metadata contains the endpoint)
	id, err := uuid.FromString(msg.ScanID)
	if err != nil {
		return models.ScanJob{}, err
	}
	j := models.ScanJob{
		ID:                id,
		GitURL:            msg.GitURL,
		Branch:            msg.Branch,
		Revision:          msg.Revision,
		RequestedBy:       msg.RequestedBy,
		ProjectIdentifier: msg.ProjectIdentifier,
		Metadata:          msg.Metadata,
	}
	logging.Logger.Debugw("constructed ScanJob from message", "scanId", j.ID.String(), "projectIdentifier", j.ProjectIdentifier, "metadata", j.Metadata)
	return j, nil
}

func (pm *ProcessManager) engineInput(job models.ScanJob) map[string]any {
	input := map[string]any{"scanId": job.ID.String()}
	if p, ok := job.Metadata[localPathKey].(string); ok && p != "" && job.GitURL == "" {
		input["path"] = p
	} else {
		input["repo"] = job.GitURL
	}
	if job.Branch != "" {
		input["branch"] = job.Branch
	}
	if job.Revision != "" {
		input["revision"] = job.Revision
	}
	if job.RequestedBy != "" {
		input["requestedBy"] = job.RequestedBy
	}
	if job.ProjectIdentifier != "" {
		input["projectIdentifier"] = job.ProjectIdentifier
	}
	return input
}

func (pm *ProcessManager) requestContext(ctx context.Context) context.Context {
	if pm.workerCtx != nil {
		return pm.workerCtx
	}
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// Stop cancels workers and waits for shutdown.
func (pm *ProcessManager) Stop(ctx context.Context) error {
	if pm.cancel != nil {
		pm.cancel()
	}
	pm.wg.Wait()
	return nil
}
