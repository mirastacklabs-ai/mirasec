package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	apidocs "github.com/mirastacklabs-ai/mirasec/api"
	api "github.com/mirastacklabs-ai/mirasec/internal/api"
	"github.com/mirastacklabs-ai/mirasec/internal/cache/valkeycache"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/cbom"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/networkdiscovery"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/scanner/endpoint"
	"github.com/mirastacklabs-ai/mirasec/internal/signatures"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	sigfs "github.com/mirastacklabs-ai/mirasec/signatures"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	httpSwagger "github.com/swaggo/http-swagger"
	"github.com/valkey-io/valkey-go/valkeycompat"
)

func main() {
	// Initialize structured logging and route standard library `log` to zap.
	// Existing calls like `log.Printf`/`log.Fatalf` will be forwarded to zap
	// so we can adopt structured logging without modifying every call site.
	logger := logging.InitLogger()
	if logger != nil {
		defer func() { _ = logger.Sync() }()
	}

	cfg, err := config.Load("")
	if err != nil {
		logging.Logger.Fatalf("config load failed: %v", err)
	}
	port := cfg.Server.Port
	if p := os.Getenv("MIRASEC_PORT"); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	if port == 0 {
		port = 8020
	}
	ws, err := store.NewStore(cfg.Storage)
	if err != nil {
		logging.Logger.Fatalf("store initialization failed: %v", err)
	}

	if serr := ws.EnsureSchema(context.Background()); serr != nil {
		logging.Logger.Fatalf("store schema initialization failed: %v", serr)
	}

	// Seed signatures from disk into the store (strict mode: fail startup on error)
	sigBase := "codescan"
	if seedsCreated, seedsUpdated, serr := seedSignatures(ws, sigfs.FS, sigBase); serr != nil {
		logging.Logger.Errorw("seed signatures encountered errors; continuing", "error", serr, "created", seedsCreated, "updated", seedsUpdated, "path", sigBase)
	} else {
		logging.Logger.Infow("seeded signatures", "created", seedsCreated, "updated", seedsUpdated, "path", sigBase)
	}

	// Additionally seed HTTP endpoint scanner signatures if present
	httpSigPath := "endpointscan"
	if hc, hu, herr := seedSignatures(ws, sigfs.FS, httpSigPath); herr != nil {
		logging.Logger.Errorw("seed endpointscan signatures encountered errors; continuing", "error", herr, "created", hc, "updated", hu, "path", httpSigPath)
	} else {
		logging.Logger.Infow("seeded endpointscan signatures", "created", hc, "updated", hu, "path", httpSigPath)
	}

	// Load quantum classification signatures into memory cache for cipher parser
	if qerr := signatures.LoadQuantumSignatures(context.Background(), ws); qerr != nil {
		logging.Logger.Errorw("failed to load quantum signatures; will use hardcoded fallback", "error", qerr)
	} else {
		// Transfer quantum signatures to endpoint package
		qCache := signatures.GetQuantumSignatureCache()
		// Convert to the format expected by endpoint
		endpointCache := make(map[string][]endpoint.QuantumSignaturePattern)
		for sigID, patterns := range qCache {
			for _, p := range patterns {
				endpointCache[sigID] = append(endpointCache[sigID], endpoint.QuantumSignaturePattern{
					SignatureID: p.SignatureID,
					Value:       p.Value,
					Match:       p.Match,
					Metadata:    p.Metadata,
				})
			}
		}
		endpoint.SetQuantumSignatures(endpointCache)
		logging.Logger.Info("quantum signatures loaded and transferred to endpoint scanner")
	}

	// Configure three distinct queues (source-code, endpoint, network)
	qSource, qEndpoint, qNetwork := (*valkey.Queue)(nil), (*valkey.Queue)(nil), (*valkey.Queue)(nil)
	var qerr error
	if cfg.Valkey.URL != "" {
		// Allow overrides from config for per-scan-type streams; fall back
		// to the canonical names if not provided.
		streamSource := cfg.Valkey.StreamSource
		if strings.TrimSpace(streamSource) == "" {
			streamSource = "sourcecodescan"
		}
		streamEndpoint := cfg.Valkey.StreamEndpoint
		if strings.TrimSpace(streamEndpoint) == "" {
			streamEndpoint = "endpointscan"
		}
		streamNetwork := cfg.Valkey.StreamNetwork
		if strings.TrimSpace(streamNetwork) == "" {
			streamNetwork = "networkdiscoveryscan"
		}

		qSource, qerr = configureQueueWithStream(cfg, streamSource)
		if qerr != nil {
			logging.Logger.Errorw("source valkey queue unavailable", "error", qerr)
		}
		qEndpoint, qerr = configureQueueWithStream(cfg, streamEndpoint)
		if qerr != nil {
			logging.Logger.Errorw("endpoint valkey queue unavailable", "error", qerr)
		}
		qNetwork, qerr = configureQueueWithStream(cfg, streamNetwork)
		if qerr != nil {
			logging.Logger.Errorw("network valkey queue unavailable", "error", qerr)
		}
	}
	if qSource == nil && qEndpoint == nil && qNetwork == nil {
		logging.Logger.Warn("running without a Valkey queue - scans will execute immediately")
	} else {
		logging.Logger.Infow("valkey queues configured (per-scan-type)")
	}

	// Choose a backing client for the valkey cache (prefer source queue)
	var cache *valkeycache.Cache
	var cacheClient valkeycompat.Cmdable
	if qSource != nil {
		cacheClient = qSource.Client()
	} else if qEndpoint != nil {
		cacheClient = qEndpoint.Client()
	} else if qNetwork != nil {
		cacheClient = qNetwork.Client()
	}
	if cacheClient != nil {
		ttl := time.Duration(cfg.Valkey.CacheTTLSeconds) * time.Second
		if env := os.Getenv("VALKEY_CACHE_TTL"); env != "" {
			if s, err := strconv.Atoi(env); err == nil {
				ttl = time.Duration(s) * time.Second
			}
		}
		if ttl == 0 {
			ttl = 5 * time.Minute
		}
		cache = valkeycache.New(cacheClient, ttl)
		logging.Logger.Infow("valkey cache enabled", "ttl", ttl.String())
	}
	eng := cbom.New(ws, cache, cfg.Quantum.PolicyPath)
	// Do not pass `qNetwork` into the ProcessManager so the manager doesn't
	// compete with the dedicated network discovery worker for network queue
	// messages. The network discovery worker is started separately below.
	pm := scan.NewProcessManager(eng, ws, qSource, qEndpoint, nil)

	// Initialize HTTP endpoint scanner and wire to ProcessManager
	endpointDetector := endpoint.NewEndpointDetector(ws)
	if cache != nil {
		endpointDetector.SetCache(cache)
	}
	// Create and set connection pool for TLS scanning (maxIdle=10, idleTime=30s)
	connPool := endpoint.NewTLSConnPool(10, 30*time.Second)
	endpointDetector.SetConnPool(connPool)
	pm.SetEndpointDetector(endpointDetector)
	logging.Logger.Infow("endpoint scanner initialized and wired to ProcessManager")

	// Create a cancellable context that listens for termination signals so
	// workers and subprocesses can be cancelled cleanly.
	ctx := context.Background()
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	if err := eng.Start(ctx); err != nil {
		log.Fatalf("engine start failed: %v", err)
	}
	// Start durable scan job queue worker when Valkey is not configured.
	durableEnabled := qSource == nil && qEndpoint == nil && cfg.Storage.JobQueue.Enabled
	if durableEnabled {
		jobQueue, ok := ws.(store.ScanJobQueue)
		if !ok {
			logging.Logger.Fatalf("durable queue not supported for driver: %s", cfg.Storage.Driver)
		}
		pm.SetDurableQueueDispatch(true)
		go func() {
			if err := scan.RunDurableScanWorker(ctx, jobQueue, pm, cfg.Storage.JobQueue); err != nil && !errors.Is(err, context.Canceled) {
				logging.Logger.Errorw("durable scan worker stopped", "error", err)
			}
		}()
		logging.Logger.Info("durable scan worker started")
	}

	pm.Start(ctx)

	// Initialize and start the network discovery workers (dedicated queue)
	// Use the process-wide nmap semaphore to throttle concurrent nmap processes.
	if qNetwork != nil && ws != nil {
		// Initialize global semaphore with configured limit (fallback to 4)
		limit := cfg.Scanner.MaxConcurrentNmap
		if limit <= 0 {
			limit = 4
		}
		if err := networkdiscovery.InitGlobalNmapSemaphore(limit); err != nil {
			logging.Logger.Errorw("failed to init nmap semaphore", "error", err)
		}

		workers := cfg.Scanner.DiscoverWorkers
		if workers <= 0 {
			workers = 1
		}
		for i := 0; i < workers; i++ {
			go networkdiscovery.RunDiscoverWorker(ctx, qNetwork, ws)
		}
		logging.Logger.Infow("network discovery workers started", "workers", workers, "semaphore_limit", limit)
	} else {
		logging.Logger.Warn("network discovery workers not started: network queue or store unavailable")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api", api.HealthHandler)

	// Prometheus metrics endpoint
	// NOTE: Exposed at `/metrics` and compatible with Prometheus scrapers.
	// To scrape this service, add a scrape job in your Prometheus config:
	//
	// scrape_configs:
	//   - job_name: "mirasec"
	//     static_configs:
	//       - targets: ['<host>:<port>']
	//
	// Replace <host>:<port> with the address where this binary is reachable.
	mux.Handle("/metrics", promhttp.Handler())

	// POST /api/v1/scan - submit scanning request
	mux.HandleFunc("POST /api/v1/scan", api.MakeScanHandler(pm))
	// POST /api/v1/scan/endpoint - submit TLS endpoint scan
	mux.HandleFunc("POST /api/v1/scan/endpoint", api.MakeEndpointScanHandler(pm, ws))

	// GET /api/v1/scan/list - list scans
	mux.HandleFunc("GET /api/v1/scan/list", api.MakeListScanJobsHandler(ws))
	// GET /api/v1/scan/{scanId} - check scan status
	mux.HandleFunc("GET /api/v1/scan/{scanId}", api.MakeScanStatusHandler(ws, qSource))
	// GET /api/v1/scan/endpoint/{scanId}/certificates - list certs
	mux.HandleFunc("GET /api/v1/scan/endpoint/{scanId}/certificates", api.MakeEndpointCertificatesHandler(ws))
	// GET /api/v1/scan/endpoint/{scanId}/report - aggregated endpoint report
	mux.HandleFunc("GET /api/v1/scan/endpoint/{scanId}/report", api.MakeEndpointScanReportHandler(ws))

	// GET /api/v1/sourcecode-cbom/list - list all CBOMs
	mux.HandleFunc("GET /api/v1/sourcecode-cbom/list", api.MakeListCBOMsHandler(ws))
	// GET /api/v1/endpoint/scan/list - list endpoint scans
	mux.HandleFunc("GET /api/v1/endpoint/scan/list", api.MakeListEndpointScansHandler(ws))

	// POST /api/v1/sourcecode-cbom/{projectIdentifier} - store CBOM
	mux.HandleFunc("POST /api/v1/sourcecode-cbom/{projectIdentifier}", api.MakeCBOMHandler(ws, cache))

	// POST /api/v1/sourcecode-cbom/search - search CBOMs by gitUrl in request body
	mux.HandleFunc("POST /api/v1/sourcecode-cbom/search", api.MakeCBOMSearchByGitURLHandler(ws))

	// GET /api/v1/sourcecode-cbom/{cbomId} - retrieve CBOM details
	mux.HandleFunc("GET /api/v1/sourcecode-cbom/{cbomId}", api.MakeCBOMDetailHandler(ws))

	// Explicit endpoints (unambiguous):
	// GET /api/v1/sourcecode-cbom/scan/{scanId} - retrieve CBOM by scan id
	mux.HandleFunc("GET /api/v1/sourcecode-cbom/scan/{scanId}", api.MakeCBOMByScanHandler(ws))
	// GET /api/v1/sourcecode-cbom/id/{cbomId} - retrieve CBOM by stored object id
	mux.HandleFunc("GET /api/v1/sourcecode-cbom/id/{cbomId}", api.MakeCBOMByObjectIDHandler(ws))

	// Swagger UI - serve at /swagger/index.html and swagger files under /swagger/
	// Serve Swagger UI from the embedded assets provided by swaggo (no internet required)
	mux.Handle("/swagger/", httpSwagger.Handler(
		httpSwagger.URL("/api/openapi.yaml"),
	))
	// Keep /docs/ as a redirect for backward compatibility
	mux.HandleFunc("GET /docs/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/swagger/index.html", http.StatusFound)
	})
	mux.HandleFunc("GET /swagger/*", makeSwaggerFileHandler())

	// Serve openapi files at /api/openapi.json and /api/openapi.yaml so the
	// Swagger UI and other tools can fetch the API spec from the API path.
	mux.HandleFunc("/api/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(apidocs.OpenAPIDocJSON)
	})
	mux.HandleFunc("/api/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(apidocs.OpenAPIDocYAML)
	})
	// Signatures API (codescan)
	mux.HandleFunc("POST /api/v1/signatures/codescan", api.MakeCreateSignatureHandler(ws))
	mux.HandleFunc("GET /api/v1/signatures/codescan/", api.MakeGetSignatureHandler(ws))
	mux.HandleFunc("PUT /api/v1/signatures/codescan/", api.MakeUpdateSignatureHandler(ws))
	mux.HandleFunc("DELETE /api/v1/signatures/codescan/", api.MakeDeleteSignatureHandler(ws))
	mux.HandleFunc("GET /api/v1/signatures/codescan/list", api.MakeListSignaturesHandler(ws))
	mux.HandleFunc("GET /api/v1/signatures/codescan/search", api.MakeSearchSignaturesHandler(ws))
	mux.HandleFunc("POST /api/v1/signatures/codescan/search", api.MakeSearchSignaturesHandler(ws))

	// Crypto & Quantum read endpoints
	mux.HandleFunc("GET /api/v1/scans/{scanId}/crypto-assets", api.MakeListCryptoAssetsHandler(ws))
	mux.HandleFunc("GET /api/v1/scans/{scanId}/quantum-findings", api.MakeListQuantumFindingsHandler(ws))
	mux.HandleFunc("GET /api/v1/scan/endpoint/{scanId}/vulnerabilities", api.MakeListVulnerabilitiesHandler(ws))

	// Network Discovery endpoints
	mux.HandleFunc("POST /api/v1/network_discovery/scan", api.MakeNetworkDiscoveryScanHandler(ws, qNetwork))
	mux.HandleFunc("GET /api/v1/network_discovery/list", api.MakeNetworkDiscoveryListHandler(ws))
	mux.HandleFunc("POST /api/v1/network_discovery/report", api.MakeNetworkDiscoveryReportHandler(ws))

	// Default redirect from root to Swagger UI
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/swagger/index.html", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	shutdownSeconds := cfg.Server.ShutdownTimeoutSeconds
	if shutdownSeconds <= 0 {
		shutdownSeconds = 30
	}
	srv := &http.Server{
		Addr:    fmt.Sprintf(":%d", port),
		Handler: mux,
	}

	// graceful shutdown
	go func() {
		logging.Logger.Infow("listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logging.Logger.Fatalf("server error: %v", err)
		}
	}()

	// wait for interrupt (use context cancellation set up earlier)
	<-ctx.Done()

	ctxShutdown, cancel := context.WithTimeout(context.Background(), time.Duration(shutdownSeconds)*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctxShutdown)
	_ = pm.Stop(ctxShutdown)
	_ = eng.Stop(ctxShutdown)
	log.Println("shutdown complete")
}

func configureQueue(conf config.Config) (*valkey.Queue, error) {
	urlStr := strings.TrimSpace(conf.Valkey.URL)
	if urlStr == "" {
		return nil, nil
	}
	addr := urlStr
	if parsed, err := url.Parse(urlStr); err == nil && parsed.Host != "" {
		addr = parsed.Host
	}
	queueCfg := valkey.Config{Addr: addr}
	if p := strings.TrimSpace(conf.Valkey.Password); p != "" {
		queueCfg.Password = p
	} else if ak := strings.TrimSpace(conf.Valkey.APIKey); ak != "" {
		queueCfg.Password = ak
	}
	// Set queue stream/group settings with fallbacks
	if stream := strings.TrimSpace(conf.Valkey.Stream); stream != "" {
		queueCfg.Stream = stream
	} else {
		queueCfg.Stream = "scan.jobs" // default
	}
	if group := strings.TrimSpace(conf.Valkey.Group); group != "" {
		queueCfg.Group = group
	} else {
		queueCfg.Group = "scan-workers" // default
	}
	if consumer := strings.TrimSpace(conf.Valkey.Consumer); consumer != "" {
		queueCfg.Consumer = consumer
	} else {
		queueCfg.Consumer = fmt.Sprintf("worker-%d", time.Now().UnixNano()) // default
	}
	if dlq := strings.TrimSpace(conf.Valkey.DLQ); dlq != "" {
		queueCfg.DLQ = dlq
	} else {
		queueCfg.DLQ = queueCfg.Stream + ".dlq" // default
	}
	logging.Logger.Infow("configuring valkey queue", "stream", queueCfg.Stream, "group", queueCfg.Group, "consumer", queueCfg.Consumer)
	return valkey.NewQueue(queueCfg)
}

// configureQueueWithStream is a convenience wrapper to create a queue using
// the supplied config but override the stream name so different scan types
// can use separate streams/consumer groups.
func configureQueueWithStream(conf config.Config, stream string) (*valkey.Queue, error) {
	q, err := configureQueue(conf)
	if err != nil || q == nil {
		return nil, err
	}
	// If a custom stream was requested, create a new queue using the same
	// connection parameters but the specified stream name.
	// Note: valkey.NewQueue expects a Config; rebuild minimal config.
	urlStr := strings.TrimSpace(conf.Valkey.URL)
	if urlStr == "" {
		return nil, nil
	}
	addr := urlStr
	if parsed, err := url.Parse(urlStr); err == nil && parsed.Host != "" {
		addr = parsed.Host
	}
	queueCfg := valkey.Config{Addr: addr}
	if p := strings.TrimSpace(conf.Valkey.Password); p != "" {
		queueCfg.Password = p
	} else if ak := strings.TrimSpace(conf.Valkey.APIKey); ak != "" {
		queueCfg.Password = ak
	}
	queueCfg.Stream = stream
	if group := strings.TrimSpace(conf.Valkey.Group); group != "" {
		queueCfg.Group = group
	} else {
		queueCfg.Group = "scan-workers"
	}
	queueCfg.Consumer = fmt.Sprintf("%s-%d", queueCfg.Group, time.Now().UnixNano())
	queueCfg.DLQ = queueCfg.Stream + ".dlq"
	return valkey.NewQueue(queueCfg)
}

// seedSignatures calls the signatures loader and returns counts or an error.
func seedSignatures(st store.Store, fsys fs.FS, baseDir string) (int, int, error) {
	ctx := context.Background()
	if serr := st.EnsureSchema(ctx); serr != nil {
		logging.Logger.Errorw("store EnsureSchema failed; skipping signature seeding", "error", serr)
		return 0, 0, nil
	}
	created, updated, err := signatures.SeedSignatures(ctx, st, fsys, baseDir)
	return created, updated, err
}

// (removed unused makeSwaggerUIHandler to satisfy linters)

// makeSwaggerFileHandler returns an HTTP handler that serves Swagger JSON files
func makeSwaggerFileHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Determine file name from either /swagger/<file> or /api/<file>
		// Accept both for backward compatibility and tests that call the
		// handler directly with /api/openapi.json
		file := strings.TrimPrefix(r.URL.Path, "/swagger/")
		if file == r.URL.Path {
			file = strings.TrimPrefix(r.URL.Path, "/api/")
		}

		switch file {
		case "doc.json":
			// Redirect older swaggo doc.json path to new openapi.json
			http.Redirect(w, r, "/api/openapi.json", http.StatusFound)
			return
		case "openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(apidocs.OpenAPIDocJSON)
		case "openapi.yaml", "openapi.yml":
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write(apidocs.OpenAPIDocYAML)
		default:
			http.NotFound(w, r)
		}
	}
}
