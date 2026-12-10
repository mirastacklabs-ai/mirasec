// Package app is the shared core behind `mirasec mcp`, `mirasec scan` and
// `mirasec serve`: it owns the store, event bus, cache, engines and process
// manager, and exposes the scan operations the front ends call.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/cache"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/engine"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/cbom"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	gitscan "github.com/mirastacklabs-ai/mirasec/internal/scan/git"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
)

// retiredSignatures are codescan signatures removed from the embedded set. A
// stored signature is purged only while it still equals what the embedded set
// shipped (isOurs); a user's signature that reuses the id is kept.
var retiredSignatures = map[string]func(store.Signature) bool{
	"manifest-gradle-gav": func(s store.Signature) bool {
		// the row v0.1.0 seeded; TestRetiredPredicate_MatchesGoldenRow ties this to the shipped file
		return s.Version == "" && s.Priority == 7 &&
			s.Description == "Detect Gradle/Maven GAV-like entries in manifests/build files" &&
			strings.Join(s.Tags, ",") == "manifest,gav" &&
			s.PatternsJSON == gradleGAVPatterns
	},
}

// gradleGAVPatterns is the stored patterns JSON of the shipped manifest-gradle-gav.
const gradleGAVPatterns = `[{"signatureId":"gradle-gav-1","type":"manifest","value":"group:"},{"signatureId":"pom-gav-1","type":"manifest","value":"\u003cgroupId\u003e"}]`

// purgeRetiredSignatures removes retired embedded signatures from data dirs of
// older versions. The store has no metadata table to record "purge ran", so the
// content check is the guard: once purged, nothing matches and no delete runs.
func purgeRetiredSignatures(ctx context.Context, st store.Store) {
	for id, isOurs := range retiredSignatures {
		sig, err := st.GetSignature(ctx, id)
		if err != nil {
			logging.Logger.Warnw("look up retired signature", "id", id, "error", err)
			continue
		}
		if sig == nil || !isOurs(*sig) {
			continue
		}
		if err := st.DeleteSignature(ctx, id); err != nil {
			logging.Logger.Warnw("delete retired signature", "id", id, "error", err)
		}
	}
}

// pageSize is the page used when draining paged store listings.
const pageSize = 500

// Options configures New.
type Options struct {
	// DataDir holds mirasec.db and an optional config.yaml; see ResolveDataDir.
	DataDir string
	// ConfigPath is an explicit config file; a missing file is an error. Empty
	// means <DataDir>/config.yaml when present, otherwise defaults plus env.
	ConfigPath string
	// SignaturesDir, when set (or via signatures.base_dir), overrides the
	// embedded signatures with a directory holding codescan/ and endpointscan/.
	SignaturesDir string
	// ExcludeDirs and ExcludeExts add to scan.excludeDirs / scan.excludeExts
	// of the config (the CLI's --exclude-dir and --exclude-ext).
	ExcludeDirs, ExcludeExts []string
	// Dispatch selects inline execution (mcp, scan) or the SQL queue (serve).
	Dispatch scan.Dispatch
	// GitPolicy, if set, decides the process's git host policy from the
	// resolved config. New applies it (clone-time checks, restricted go-git
	// transports) before any scan worker starts. Nil means unrestricted.
	GitPolicy func(config.Config) gitscan.Policy
}

// App wires the store, bus, process manager and engines of one process.
type App struct {
	// ConfigFile is the config file in use, empty when running on defaults.
	ConfigFile string
	Config     config.Config
	Store      store.Store
	Bus        *bus.Bus
	PM         *scan.ProcessManager
	Cache      cache.CacheClient // in-memory cache shared with the engines (used by the HTTP CBOM upload handler)

	gitPolicy gitscan.Policy
	eng       engine.Engine
	pool      *endpoint.TLSConnPool
	cancel    context.CancelFunc
	workers   sync.WaitGroup
	once      sync.Once
}

// New opens the store, seeds signatures and starts the process manager (and,
// in queue mode, the scan workers). Close releases everything.
func New(ctx context.Context, opts Options) (*App, error) {
	dataDir, err := ResolveDataDir(opts.DataDir)
	if err != nil {
		return nil, err
	}
	cfgPath := opts.ConfigPath
	if cfgPath == "" {
		if p := filepath.Join(dataDir, "config.yaml"); fileExists(p) {
			cfgPath = p
		}
	}
	cfg, err := config.Resolve(cfgPath)
	if err != nil {
		return nil, err
	}
	exDirs, exExts, err := config.NormalizeExcludes(
		append(append([]string(nil), cfg.Scan.ExcludeDirs...), opts.ExcludeDirs...),
		append(append([]string(nil), cfg.Scan.ExcludeExts...), opts.ExcludeExts...))
	if err != nil {
		return nil, err
	}
	cfg.Scan.ExcludeDirs, cfg.Scan.ExcludeExts = exDirs, exExts
	if cfg.Storage.NormalizedDriver() == "sqlite" && cfg.Storage.SQLite.Path == "" {
		cfg.Storage.SQLite.Path = filepath.Join(dataDir, "mirasec.db")
	}

	st, err := store.NewStore(cfg.Storage)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	a := &App{Config: cfg, Store: st, ConfigFile: cfgPath}
	if opts.GitPolicy != nil {
		a.gitPolicy = opts.GitPolicy(cfg)
	}
	ok := false
	defer func() {
		if !ok {
			_ = a.Close()
		}
	}()
	if err := st.EnsureSchema(ctx); err != nil {
		return nil, fmt.Errorf("store schema: %w", err)
	}

	sigDir := opts.SignaturesDir
	if sigDir == "" {
		sigDir = cfg.Signatures.BaseDir
	}
	var sigFS fs.FS = sigfs.FS
	if sigDir != "" {
		sigFS = os.DirFS(sigDir)
	}
	for _, base := range []string{"codescan", "endpointscan"} {
		seed := signatures.SeedSignatures
		if sigDir == "" {
			// the embedded rules must all load: a skipped pack is a false clean
			seed = signatures.SeedEmbeddedSignatures
		}
		if created, updated, serr := seed(ctx, st, sigFS, base); serr != nil {
			if sigDir == "" {
				return nil, fmt.Errorf("seed embedded signatures (%s): %w", base, serr)
			}
			logging.Logger.Errorw("seed signatures; continuing", "error", serr, "path", base)
		} else {
			logging.Logger.Infow("seeded signatures", "created", created, "updated", updated, "path", base)
		}
	}
	if sigDir == "" {
		// signatures retired from the embedded set must not survive in data dirs of older versions
		purgeRetiredSignatures(ctx, st)
	}
	if err := signatures.LoadQuantumSignatures(ctx, st); err != nil {
		logging.Logger.Errorw("load quantum signatures; using hardcoded fallback", "error", err)
	} else {
		qsigs := map[string][]endpoint.QuantumSignaturePattern{}
		for id, patterns := range signatures.GetQuantumSignatureCache() {
			for _, p := range patterns {
				qsigs[id] = append(qsigs[id], endpoint.QuantumSignaturePattern{SignatureID: p.SignatureID, Value: p.Value, Match: p.Match, Metadata: p.Metadata})
			}
		}
		endpoint.SetQuantumSignatures(qsigs)
	}

	a.Bus = bus.New(st.AppendEvent, 0)
	memCache := cache.NewMemory(5*time.Minute, 10000)
	a.Cache = memCache
	a.eng = cbom.New(st, memCache, cfg.Quantum.PolicyPath, cbom.WithIgnores(cfg.Scan.ExcludeDirs, cfg.Scan.ExcludeExts), cbom.WithSourceLanguages(cfg.Scanning.SourceCodeLanguages), cbom.WithGitPolicy(a.gitPolicy))
	a.PM = scan.NewProcessManager(a.eng, st, a.Bus, opts.Dispatch)
	a.PM.SetLease(cfg.Storage.JobQueue.ClaimLease()) // every mode, so heartbeats match the lease
	det := endpoint.NewEndpointDetector(st)
	det.SetCache(memCache)
	a.pool = endpoint.NewTLSConnPool(10, 30*time.Second)
	det.SetConnPool(a.pool)
	a.PM.SetEndpointDetector(det)

	// go-git's transports are process-global: restrict them before anything
	// can clone, and never undo it (the process exits with the server).
	gitscan.InstallRestrictedTransports(a.gitPolicy)

	runCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	if err := a.eng.Start(runCtx); err != nil {
		return nil, fmt.Errorf("engine start: %w", err)
	}
	a.PM.Start(runCtx)

	q, isQueue := st.(store.ScanJobQueue)
	switch {
	case opts.Dispatch == scan.DispatchQueue:
		if !isQueue {
			return nil, fmt.Errorf("scan queue not supported for driver %q", cfg.Storage.Driver)
		}
		a.workers.Add(1)
		go func() {
			defer a.workers.Done()
			if err := scan.RunScanWorkers(runCtx, q, a.PM, cfg.Storage.JobQueue); err != nil && !errors.Is(err, context.Canceled) {
				logging.Logger.Errorw("scan workers stopped", "error", err)
			}
		}()
	case isQueue:
		// Inline jobs whose process died are never resumed: mark them failed.
		if n, err := q.FailStaleInlineJobs(ctx, time.Now().UTC().Add(-cfg.Storage.JobQueue.ClaimLease()), "interrupted"); err != nil {
			logging.Logger.Errorw("fail stale inline jobs", "error", err)
		} else if n > 0 {
			logging.Logger.Infow("failed interrupted inline jobs", "count", n)
		}
	}
	ok = true
	return a, nil
}

// GitPolicy returns the git host policy this App enforces on every clone.
func (a *App) GitPolicy() gitscan.Policy { return a.gitPolicy }

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}

// Close stops workers and running jobs, waits for them, and releases the store.
// It is safe to call more than once.
func (a *App) Close() error {
	var err error
	a.once.Do(func() {
		if a.cancel != nil {
			a.cancel()
		}
		a.workers.Wait()
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if a.PM != nil {
			_ = a.PM.Stop(sctx)
		}
		if a.eng != nil {
			_ = a.eng.Stop(sctx)
		}
		if a.pool != nil {
			a.pool.Close()
		}
		if c, ok := a.Store.(io.Closer); ok {
			err = c.Close()
		}
	})
	return err
}

// SourceScanRequest selects a local folder or a git repository to scan.
// Exactly one of Path and GitURL must be set.
type SourceScanRequest struct{ Path, GitURL, Branch, ProjectName string }

// ScanSource starts a source-code scan and returns its scan ID.
func (a *App) ScanSource(ctx context.Context, r SourceScanRequest) (uuid.UUID, error) {
	id, _, err := a.PM.RequestScan(ctx, scan.ScanRequest{ProjectIdentifier: r.ProjectName, GitURL: r.GitURL, Path: r.Path, Branch: r.Branch})
	return id, err
}

// ScanEndpoint starts a TLS endpoint scan (host:port) and returns its scan ID.
func (a *App) ScanEndpoint(ctx context.Context, target, sni string) (uuid.UUID, error) {
	id, _, err := a.PM.RequestEndpointScan(ctx, target, sni, a.Config.Scanning.OffensiveTests, "")
	return id, err
}

// isTerminal reports whether a scan status is final.
func isTerminal(status string) bool {
	return status == models.ScanStatusCompleted || status == models.ScanStatusFailed
}

// Wait blocks until the scan is terminal or timeout elapses, then returns the
// job (status still RUNNING/PENDING on timeout, with a nil error). A cancelled
// ctx returns its error. onEvent, if set, receives the scan's progress events.
func (a *App) Wait(ctx context.Context, scanID uuid.UUID, timeout time.Duration, onEvent func(models.ProgressEvent)) (*models.ScanJob, error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Subscribe before reading the status so no transition is missed.
	events := a.Bus.Subscribe(sctx, scanID)
	job, err := a.Status(ctx, scanID)
	if err != nil || isTerminal(job.Status) {
		return job, err
	}
	var deadline <-chan time.Time
	if timeout > 0 {
		t := time.NewTimer(timeout)
		defer t.Stop()
		deadline = t.C
	}
	poll := time.NewTicker(500 * time.Millisecond) // covers jobs run by another process
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline:
			return a.Status(ctx, scanID)
		case ev, open := <-events:
			if !open {
				events = nil
				continue
			}
			if onEvent != nil {
				onEvent(ev)
			}
			if ev.Type != "scan.status" {
				continue
			}
		case <-poll.C:
		}
		if job, err = a.Status(ctx, scanID); err != nil || isTerminal(job.Status) {
			return job, err
		}
	}
}

// Cancel cancels a scan running in this process and reports whether it found one.
func (a *App) Cancel(scanID uuid.UUID) bool { return a.PM.CancelScan(scanID) }

// Status returns the scan job, or an error when the scan does not exist.
func (a *App) Status(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error) {
	job, err := a.Store.GetScanJob(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("get scan %s: %w", scanID, err)
	}
	if job == nil {
		return nil, fmt.Errorf("scan %s not found", scanID)
	}
	return job, nil
}

// CBOMForScan returns the CBOM produced by a scan.
func (a *App) CBOMForScan(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error) {
	env, err := a.Store.GetCBOM(ctx, scanID)
	if err != nil {
		return nil, fmt.Errorf("get cbom for scan %s: %w", scanID, err)
	}
	if env == nil {
		return nil, fmt.Errorf("no CBOM for scan %s (not finished or failed)", scanID)
	}
	return env, nil
}

// CBOMByID returns a CBOM by its own ID.
func (a *App) CBOMByID(ctx context.Context, cbomID uuid.UUID) (*models.CBOMEnvelope, error) {
	env, err := a.Store.GetCBOMByObjectID(ctx, cbomID)
	if err != nil {
		return nil, fmt.Errorf("get cbom %s: %w", cbomID, err)
	}
	if env == nil {
		return nil, fmt.Errorf("cbom %s not found", cbomID)
	}
	return env, nil
}

// ListScans returns up to limit recent scans (newest first), optionally only
// those of one scan type ("sourcecode" or "endpoint"). limit <= 0 means 20.
func (a *App) ListScans(ctx context.Context, limit int, scanType string) ([]models.ScanJob, error) {
	if limit <= 0 {
		limit = 20
	}
	var out []models.ScanJob
	for off := 0; len(out) < limit; off += pageSize {
		page, err := a.Store.ListScanJobs(ctx, pageSize, off)
		if err != nil {
			return nil, fmt.Errorf("list scans: %w", err)
		}
		for _, j := range page {
			if t, _ := j.Metadata["scanType"].(string); scanType == "" || t == scanType {
				if out = append(out, j); len(out) == limit {
					break
				}
			}
		}
		if len(page) < pageSize {
			break
		}
	}
	return out, nil
}

// QuantumFindings returns every quantum finding of a scan.
func (a *App) QuantumFindings(ctx context.Context, scanID uuid.UUID) ([]models.QuantumFinding, error) {
	var out []models.QuantumFinding
	for off := 0; ; off += pageSize {
		page, err := a.Store.ListQuantumFindings(ctx, scanID, pageSize, off)
		if err != nil {
			return nil, fmt.Errorf("list quantum findings: %w", err)
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
	}
}

// ListSignatures returns the stored signatures, optionally for one language.
func (a *App) ListSignatures(ctx context.Context, language string) ([]store.Signature, error) {
	var out []store.Signature
	for off := 0; ; off += pageSize {
		page, err := a.Store.ListSignatures(ctx, language, pageSize, off)
		if err != nil {
			return nil, fmt.Errorf("list signatures: %w", err)
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
	}
}

// Assets returns every crypto asset of a scan keyed by id.
func (a *App) Assets(ctx context.Context, scanID uuid.UUID) (map[uuid.UUID]models.CryptoAsset, error) {
	return a.assetsByID(ctx, scanID)
}
