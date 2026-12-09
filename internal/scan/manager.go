package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	uuid "github.com/gofrs/uuid/v5"

	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/engine"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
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

// Scan types routed by the manager.
const (
	ScanTypeSourceCode = "sourcecode"
	ScanTypeEndpoint   = "endpoint"
)

// Dispatch selects how requested scans are executed.
type Dispatch int

const (
	// DispatchInline runs a scan in a goroutine of the requesting process (mcp, scan).
	DispatchInline Dispatch = iota
	// DispatchQueue leaves jobs pending for RunScanWorkers to claim (serve).
	DispatchQueue
)

// Runner executes one claimed or inline job.
type Runner func(ctx context.Context, job models.ScanJob) error

// ProcessManager persists scan metadata and dispatches engine work.
type ProcessManager struct {
	engine           engine.Engine
	endpointDetector *endpoint.EndpointDetector
	store            store.Store
	bus              *bus.Bus
	dispatch         Dispatch

	mu      sync.RWMutex
	runners map[string]Runner

	workerCtx context.Context
	cancel    context.CancelFunc
	closed    bool
	lease     time.Duration
	wg        sync.WaitGroup
	jobs      map[uuid.UUID]context.CancelCauseFunc // running jobs by scan ID
}

// defaultLease is the liveness lease used until SetLease overrides it.
const defaultLease = 300 * time.Second

// terminalWriteTimeout bounds the final status/event writes of a job.
const terminalWriteTimeout = 10 * time.Second

// NewProcessManager constructs a manager backed by the provided dependencies.
// b may be nil, in which case events are persisted straight to the store.
func NewProcessManager(e engine.Engine, s store.Store, b *bus.Bus, d Dispatch) *ProcessManager {
	pm := &ProcessManager{engine: e, store: s, bus: b, dispatch: d, runners: map[string]Runner{}, lease: defaultLease, jobs: map[uuid.UUID]context.CancelCauseFunc{}}
	pm.workerCtx, pm.cancel = context.WithCancel(context.Background())
	pm.runners[ScanTypeSourceCode] = pm.runSourceJob
	pm.runners[ScanTypeEndpoint] = pm.runEndpointJob
	return pm
}

// SetRunner registers (or replaces) the runner for a scan type.
func (pm *ProcessManager) SetRunner(scanType string, r Runner) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	pm.runners[scanType] = r
}

// Lease returns the liveness lease currently in effect.
func (pm *ProcessManager) Lease() time.Duration {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.lease
}

// SetLease sets the liveness lease; running jobs heartbeat every lease/3.
func (pm *ProcessManager) SetLease(d time.Duration) {
	if d <= 0 {
		return
	}
	pm.mu.Lock()
	pm.lease = d
	pm.mu.Unlock()
}

// SetEndpointDetector sets the HTTP endpoint detector for endpoint scans.
func (pm *ProcessManager) SetEndpointDetector(d *endpoint.EndpointDetector) {
	pm.endpointDetector = d
}

// errCancelled is the cancellation cause set by CancelScan.
var errCancelled = errors.New("cancelled")

// errClaimLost is the cancellation cause when the job's lease expired and
// another worker took it over.
var errClaimLost = errors.New("claim lost")

// RunClaimedJob executes a job that a queue worker has already transitioned to
// running. Stop cancels it and waits for it to finish; after Stop it errors.
func (pm *ProcessManager) RunClaimedJob(ctx context.Context, job models.ScanJob) error {
	pm.mu.Lock()
	if pm.closed {
		pm.mu.Unlock()
		return errManagerStopped
	}
	pm.wg.Add(1)
	pm.mu.Unlock()
	defer pm.wg.Done()
	return pm.runJob(ctx, job)
}

// CancelScan cancels a job running in this process. It reports whether a
// running job was found; the job ends failed with metadata error "cancelled".
func (pm *ProcessManager) CancelScan(id uuid.UUID) bool {
	pm.mu.RLock()
	cancel, ok := pm.jobs[id]
	pm.mu.RUnlock()
	if ok {
		cancel(errCancelled)
	}
	return ok
}

// Start readies the store schema and binds the manager's base context to ctx.
func (pm *ProcessManager) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	pm.mu.Lock()
	pm.cancel()
	pm.workerCtx, pm.cancel = context.WithCancel(ctx)
	pm.closed = false
	wctx := pm.workerCtx
	pm.mu.Unlock()
	if pm.store != nil {
		if err := pm.store.EnsureSchema(wctx); err != nil {
			logging.Logger.Errorw("failed to ensure store schema", "error", err)
		}
	}
}

// localPathKey is the job metadata key that holds the folder of a local-path
// scan. RequestScan sets it and strips it from caller-supplied metadata.
const localPathKey = "sourcePath"

// RequestScan persists the job metadata and enqueues or executes the work.
func (pm *ProcessManager) RequestScan(ctx context.Context, req ScanRequest) (uuid.UUID, uuid.UUID, error) {
	if pm.isClosed() {
		return uuid.Nil, uuid.Nil, errManagerStopped
	}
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
	// An empty branch means the remote default branch; the engine records the real name.
	// Each submission gets a fresh time-ordered UUIDv7 scan ID.
	ts := time.Now().UTC()
	logging.Logger.Debugw("requesting source scan", "gitUrl", req.GitURL, "projectIdentifier", req.ProjectIdentifier, "requestedBy", req.RequestedBy, "branch", req.Branch, "revision", req.Revision)
	scanID := models.NewScanIDFromSubmission(source, req.ProjectIdentifier, ts)
	// Provisional CBOM ID (will be replaced by real CBOM id after generation)
	cbomID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("cbom:provisional:%s", scanID.String()))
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
	req.Metadata["scanType"] = ScanTypeSourceCode
	pm.markExecutor(req.Metadata)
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
	if err := pm.launch(ctx, job, "scan failed"); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return scanID, cbomID, nil
}

// RequestEndpointScan requests an endpoint scan (deterministic scan ID derived from endpoint)
func (pm *ProcessManager) RequestEndpointScan(ctx context.Context, endpoint string, sni string, offensive bool, projectIdentifier string) (uuid.UUID, uuid.UUID, error) {
	if pm.isClosed() {
		return uuid.Nil, uuid.Nil, errManagerStopped
	}
	if strings.TrimSpace(endpoint) == "" {
		return uuid.Nil, uuid.Nil, fmt.Errorf("endpoint is required")
	}
	// Use endpoint as projectIdentifier if not provided
	if strings.TrimSpace(projectIdentifier) == "" {
		projectIdentifier = endpoint
	}
	// Each endpoint scan gets a fresh UUIDv7 so repeated scans of one endpoint never collide
	ts := time.Now().UTC()
	scanID := models.NewEventID()
	// Allocate the reportID now so it can be returned to clients immediately
	reportID := models.NewEventID()
	job := models.ScanJob{
		ID:                scanID,
		GitURL:            "", // GitURL is for code scans only
		ProjectIdentifier: projectIdentifier,
		Status:            models.ScanStatusPending,
		CreatedAt:         ts,
		Metadata:          map[string]any{"scanType": ScanTypeEndpoint, "endpoint": endpoint, "sni": sni, "offensive": offensive, "reportId": reportID.String()},
	}
	pm.markExecutor(job.Metadata)
	logging.Logger.Debugw("requesting endpoint scan", "scanId", job.ID.String(), "endpoint", endpoint, "sni", sni, "project", projectIdentifier, "reportId", reportID.String())
	if pm.store != nil {
		if err := pm.store.CreateScanJob(ctx, job); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		// Ensure metadata is visible even if the initial create did not persist
		// the full metadata payload (defensive: UpdateScanMetadata is best-effort).
		meta := map[string]any{"scanType": ScanTypeEndpoint, "endpoint": endpoint, "sni": sni, "offensive": offensive, "reportId": reportID.String()}
		pm.markExecutor(meta)
		if err := pm.store.UpdateScanMetadata(ctx, job.ID, meta); err != nil {
			logging.Logger.Errorw("failed to update scan metadata after create", "scanId", job.ID.String(), "error", err)
		}
		logging.Logger.Infow("persisted endpoint scan job", "scanId", job.ID.String(), "endpoint", endpoint, "project", projectIdentifier)
	}
	if err := pm.launch(ctx, job, "endpoint scan failed"); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	return scanID, reportID, nil
}

// markExecutor tags inline jobs so queue workers never claim them. In queue
// mode it removes any caller-supplied executor so the job stays claimable.
func (pm *ProcessManager) markExecutor(meta map[string]any) {
	if pm.dispatch == DispatchInline {
		meta["executor"] = "inline"
		return
	}
	delete(meta, "executor")
}

var errManagerStopped = errors.New("process manager is stopped")

func (pm *ProcessManager) isClosed() bool {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.closed
}

// launch runs the job in the background for inline dispatch; for queue dispatch
// the job stays pending until a worker claims it. It errors after Stop.
func (pm *ProcessManager) launch(ctx context.Context, job models.ScanJob, failMsg string) error {
	pm.mu.Lock()
	if pm.closed {
		pm.mu.Unlock()
		return errManagerStopped
	}
	if pm.dispatch != DispatchInline {
		pm.mu.Unlock()
		logging.Logger.Infow("job queued for scan worker", "scanId", job.ID.String())
		return nil
	}
	runCtx := pm.requestContextLocked(ctx)
	pm.wg.Add(1)
	pm.mu.Unlock()
	go func() {
		defer pm.wg.Done()
		if err := pm.runJob(runCtx, job); err != nil {
			logging.Logger.Errorw(failMsg, "scanId", job.ID.String(), "error", err)
		}
	}()
	logging.Logger.Infow("executing scan job inline", "scanId", job.ID.String())
	return nil
}

func (pm *ProcessManager) runJob(ctx context.Context, job models.ScanJob) error {
	logging.Logger.Infow("starting scan job", "scanId", job.ID.String())
	// The job ends with the caller's context, with Stop, or with CancelScan.
	ctx, cancel := context.WithCancelCause(ctx)
	pm.mu.Lock()
	stopOnClose := context.AfterFunc(pm.workerCtx, func() { cancel(nil) })
	pm.jobs[job.ID] = cancel
	pm.mu.Unlock()
	defer func() {
		stopOnClose()
		pm.mu.Lock()
		delete(pm.jobs, job.ID)
		pm.mu.Unlock()
		cancel(nil)
	}()
	start := time.Now().UTC()
	if job.ClaimToken != "" {
		// The claim already wrote running; a store write here could revive a
		// job that was requeued meanwhile. Only announce it.
		pm.publishStatus(ctx, job.ID, models.ScanStatusRunning, &start, nil)
	} else {
		pm.updateStatus(ctx, job.ID, models.ScanStatusRunning, &start, nil)
	}

	// Route based on scanType metadata (endpoint vs repository/code scan)
	scanType := ""
	if job.Metadata != nil {
		if v, ok := job.Metadata["scanType"].(string); ok {
			scanType = v
		}
	}

	// lost is closed by the heartbeat when another worker owns the job.
	lost := make(chan struct{})
	stopBeat := pm.startHeartbeat(ctx, job.ID, job.ClaimToken, func() {
		logging.Logger.Warnw("scan job claim lost; stopping", "scanId", job.ID.String())
		close(lost)
		cancel(errClaimLost)
	})
	defer stopBeat()
	err := pm.execute(ctx, job, scanType)
	stopBeat()
	select {
	case <-lost:
		// Another worker owns the job: no error record, no terminal write, no event.
		return err
	default:
	}
	// Deregister before the terminal write: once a client can observe the final
	// status, CancelScan must already report the job as gone.
	pm.mu.Lock()
	delete(pm.jobs, job.ID)
	pm.mu.Unlock()

	finish := time.Now().UTC()
	status := models.ScanStatusCompleted
	errReason := ""
	// The terminal write must survive cancellation of the job context (Stop).
	tctx, tcancel := context.WithTimeout(context.WithoutCancel(ctx), terminalWriteTimeout)
	defer tcancel()
	if err != nil {
		status = models.ScanStatusFailed
		reason := err.Error()
		if errors.Is(context.Cause(ctx), errCancelled) {
			reason = errCancelled.Error()
		}
		if _, isQueue := pm.store.(store.ScanJobQueue); !isQueue {
			pm.recordError(tctx, job.ID, reason)
		}
		errReason = reason
	}
	pm.finishJob(tctx, job.ID, job.ClaimToken, status, errReason, finish)
	logging.Logger.Infow("scan job finished", "scanId", job.ID.String(), "status", status, "duration", finish.Sub(start))
	return err
}

// recordError stores the failure reason in the job metadata so status queries
// can report it. It runs before the terminal status write.
func (pm *ProcessManager) recordError(ctx context.Context, id uuid.UUID, reason string) {
	if pm.store == nil {
		return
	}
	j, err := pm.store.GetScanJob(ctx, id)
	if err != nil || j == nil {
		return
	}
	meta := make(map[string]any, len(j.Metadata)+1)
	for k, v := range j.Metadata {
		meta[k] = v
	}
	meta["error"] = reason
	if err := pm.store.UpdateScanMetadata(ctx, id, meta); err != nil {
		logging.Logger.Warnw("failed to record scan error", "scanId", id.String(), "error", err)
	}
}

// execute routes a job to the runner registered for its scan type.
// A panic in the runner fails the job with the panic message; the stack goes to
// the log only.
func (pm *ProcessManager) execute(ctx context.Context, job models.ScanJob, scanType string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			logging.Logger.Errorw("scan job panicked", "scanId", job.ID.String(), "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	if scanType == "" {
		scanType = ScanTypeSourceCode
	}
	pm.mu.RLock()
	r := pm.runners[scanType]
	pm.mu.RUnlock()
	if r == nil {
		return fmt.Errorf("no runner for scan type %q", scanType)
	}
	return r(ctx, job)
}

// claimLost reports whether the job's claim was taken over by another worker.
func claimLost(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errClaimLost)
}

// runSourceJob runs a repository scan through the CBOM engine.
func (pm *ProcessManager) runSourceJob(ctx context.Context, job models.ScanJob) error {
	logging.Logger.Infow("routing to CBOM engine", "scanId", job.ID.String(), "repo", job.GitURL, "project", job.ProjectIdentifier)
	_, err := pm.engine.ProcessScan(ctx, pm.engineInput(job))
	return err // the engine persists its own results; see the lease-window note in docs/setup.md
}

// runEndpointJob runs an endpoint scan and persists its aggregated report.
func (pm *ProcessManager) runEndpointJob(ctx context.Context, job models.ScanJob) error {
	var err error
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
			if claimLost(ctx) {
				return err // another worker owns the job: persist nothing
			}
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
							ridUUID = models.NewEventID()
						}
					} else {
						ridUUID = models.NewEventID()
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
					if claimLost(ctx) {
						return err
					}
					if cerr := pm.store.CreateEndpointScanReport(ctx, rep); cerr != nil {
						logging.Logger.Errorw("failed to persist endpoint scan report", "scanId", job.ID.String(), "error", cerr)
					}
					if err == nil && !claimLost(ctx) {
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
	return err
}

// startHeartbeat refreshes the job's liveness timestamp every lease/3 until the
// returned stop function is called. The lease is re-read on every check, so a
// SetLease after the job started takes effect within a second.
func (pm *ProcessManager) startHeartbeat(ctx context.Context, id uuid.UUID, token string, onLost func()) func() {
	q, ok := pm.store.(store.ScanJobQueue)
	if !ok {
		return func() {}
	}
	interval := func() time.Duration {
		pm.mu.RLock()
		defer pm.mu.RUnlock()
		return pm.lease / 3
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		last := time.Now()
		for {
			wait := interval()
			if wait <= 0 || wait > time.Second {
				wait = time.Second
			}
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
			if time.Since(last) < interval() {
				continue
			}
			last = time.Now()
			hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), terminalWriteTimeout)
			applied, err := q.HeartbeatScanJob(hctx, id, token, time.Now().UTC())
			cancel()
			if err != nil {
				logging.Logger.Warnw("scan heartbeat failed", "scanId", id.String(), "error", err)
			} else if !applied {
				onLost()
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
		})
	}
}

// finishJob writes the terminal status (only if the job is still running) and
// publishes the final scan.status event.
func (pm *ProcessManager) finishJob(ctx context.Context, id uuid.UUID, token, status, errReason string, finishedAt time.Time) {
	if q, ok := pm.store.(store.ScanJobQueue); ok {
		applied, err := q.FinishScanJob(ctx, id, token, status, errReason, finishedAt)
		if err != nil {
			logging.Logger.Errorw("failed to finish scan job", "scanId", id.String(), "error", err)
		}
		if !applied {
			logging.Logger.Warnw("scan job no longer running; terminal status not written", "scanId", id.String(), "status", status)
			return
		}
		pm.publishStatus(ctx, id, status, nil, &finishedAt)
		return
	}
	pm.updateStatus(ctx, id, status, nil, &finishedAt)
}

func (pm *ProcessManager) updateStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) {
	pm.publishStatus(ctx, scanID, status, startedAt, finishedAt)
	if pm.store != nil {
		// Also update the ScanJob status and timestamps so status is visible
		// when clients query the ScanJob directly (e.g., GET /api/v1/scan/{scanId}).
		if err := pm.store.UpdateScanStatus(ctx, scanID, status, startedAt, finishedAt); err != nil {
			logging.Logger.Errorw("failed to update scan status on job", "scanId", scanID.String(), "error", err)
		}
	}
}

// publishStatus emits a scan.status event on the bus (which persists it), or
// straight to the store when there is no bus.
func (pm *ProcessManager) publishStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) {
	// Construct ProgressEvent for status updates
	now := time.Now().UTC()
	ev := models.ProgressEvent{
		ID:        models.NewEventID(),
		ScanID:    scanID,
		Timestamp: now,
		Type:      "scan.status",
		Payload:   map[string]any{"status": status},
	}
	if startedAt != nil {
		ev.Payload["startedAt"] = startedAt.Format(time.RFC3339)
	}
	if finishedAt != nil {
		ev.Payload["finishedAt"] = finishedAt.Format(time.RFC3339)
	}
	// Publish on the bus, which persists the event through store.AppendEvent.
	if pm.bus != nil {
		pm.bus.Publish(ctx, ev)
	} else if pm.store != nil {
		if err := pm.store.AppendEvent(ctx, ev); err != nil {
			logging.Logger.Errorw("failed to append scan event", "scanId", scanID.String(), "error", err)
		}
	}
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

// requestContextLocked picks the context an inline job runs under; pm.mu must be held.
func (pm *ProcessManager) requestContextLocked(ctx context.Context) context.Context {
	if pm.workerCtx != nil {
		return pm.workerCtx
	}
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

// Stop cancels workers (including running scans: SIGINT/SIGTERM on a CLI or
// server process ends in-flight scans as failed) and waits for them until ctx
// ends, returning ctx.Err() if jobs are still running. Later launches fail.
func (pm *ProcessManager) Stop(ctx context.Context) error {
	pm.mu.Lock()
	pm.closed = true
	cancel := pm.cancel
	pm.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		pm.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
