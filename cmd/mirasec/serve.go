package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	apidocs "github.com/mirastacklabs-ai/mirasec/api"
	api "github.com/mirastacklabs-ai/mirasec/internal/api"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	httpSwagger "github.com/swaggo/http-swagger"
)

// defaultServeAddr keeps the unauthenticated API on loopback unless asked otherwise.
const defaultServeAddr = "127.0.0.1:8020"

func init() {
	register("serve", command{
		Summary: "run the HTTP API (loopback by default; no authentication)",
		Run:     runServe,
	})
}

func runServe(ctx context.Context, args []string, _, stderr io.Writer) int {
	var cf commonFlags
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cf.bind(fs)
	addr := fs.String("addr", defaultServeAddr, "listen address")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "mirasec serve: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if l := logging.InitLogger(); l != nil {
		defer func() { _ = l.Sync() }()
	}
	a, err := cf.newApp(ctx, scan.DispatchQueue)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec serve: %v\n", err)
		return 2
	}
	// Close stops the scan workers and waits for running jobs (pm.Stop)
	// before the process exits.
	defer func() { _ = a.Close() }()
	if err := serveHTTP(ctx, a, *addr, stderr, nil); err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec serve: %v\n", err)
		return 1
	}
	return 0
}

// serveHTTP listens on addr and serves until ctx ends, then shuts down
// gracefully. ready, if non-nil, receives the bound address.
func serveHTTP(ctx context.Context, a *app.App, addr string, stderr io.Writer, ready chan<- net.Addr) error {
	if host, _, err := net.SplitHostPort(addr); err != nil || !isLoopbackHost(host) {
		_, _ = fmt.Fprintf(stderr, "WARNING: mirasec serve has no authentication; exposing on %s\n", addr)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	if ready != nil {
		ready <- ln.Addr()
	}
	_, _ = fmt.Fprintf(stderr, "mirasec serve listening on %s\n", ln.Addr())
	srv := &http.Server{
		Handler:           newServeMux(a),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx }, // ends SSE streams on shutdown
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	secs := a.Config.Server.ShutdownTimeoutSeconds
	if secs <= 0 {
		secs = 30
	}
	sctx, cancel := context.WithTimeout(context.Background(), time.Duration(secs)*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		return err
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// newServeMux wires the HTTP API. There are no network-scan routes in v0.1 and
// no route accepts a local filesystem path.
func newServeMux(a *app.App) http.Handler {
	ws := a.Store
	mux := http.NewServeMux()
	mux.HandleFunc("/api", api.HealthHandler)
	mux.Handle("/metrics", promhttp.Handler())

	mux.HandleFunc("POST /api/v1/scan", api.MakeScanHandler(a.PM))
	mux.HandleFunc("POST /api/v1/scan/endpoint", api.MakeEndpointScanHandler(a.PM, ws))
	mux.HandleFunc("GET /api/v1/scan/list", api.MakeListScanJobsHandler(ws))
	mux.HandleFunc("GET /api/v1/scan/{scanId}", api.MakeScanStatusHandler(ws))
	mux.HandleFunc("GET /api/v1/scan/{scanId}/events", api.MakeScanEventsHandler(ws, a.Bus))
	mux.HandleFunc("GET /api/v1/scan/endpoint/{scanId}/certificates", api.MakeEndpointCertificatesHandler(ws))
	mux.HandleFunc("GET /api/v1/scan/endpoint/{scanId}/report", api.MakeEndpointScanReportHandler(ws))

	mux.HandleFunc("GET /api/v1/sourcecode-cbom/list", api.MakeListCBOMsHandler(ws))
	mux.HandleFunc("GET /api/v1/endpoint/scan/list", api.MakeListEndpointScansHandler(ws))
	mux.HandleFunc("POST /api/v1/sourcecode-cbom/{projectIdentifier}", api.MakeCBOMHandler(ws, a.Cache))
	mux.HandleFunc("POST /api/v1/sourcecode-cbom/search", api.MakeCBOMSearchByGitURLHandler(ws))
	mux.HandleFunc("GET /api/v1/sourcecode-cbom/{cbomId}", api.MakeCBOMDetailHandler(ws))
	mux.HandleFunc("GET /api/v1/sourcecode-cbom/scan/{scanId}", api.MakeCBOMByScanHandler(ws))
	mux.HandleFunc("GET /api/v1/sourcecode-cbom/id/{cbomId}", api.MakeCBOMByObjectIDHandler(ws))

	mux.Handle("/swagger/", httpSwagger.Handler(httpSwagger.URL("/api/openapi.yaml")))
	mux.HandleFunc("GET /docs/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/swagger/index.html", http.StatusFound)
	})
	mux.HandleFunc("GET /swagger/*", makeSwaggerFileHandler())
	mux.HandleFunc("/api/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(apidocs.OpenAPIDocJSON)
	})
	mux.HandleFunc("/api/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(apidocs.OpenAPIDocYAML)
	})

	mux.HandleFunc("POST /api/v1/signatures/codescan", api.MakeCreateSignatureHandler(ws))
	mux.HandleFunc("GET /api/v1/signatures/codescan/", api.MakeGetSignatureHandler(ws))
	mux.HandleFunc("PUT /api/v1/signatures/codescan/", api.MakeUpdateSignatureHandler(ws))
	mux.HandleFunc("DELETE /api/v1/signatures/codescan/", api.MakeDeleteSignatureHandler(ws))
	mux.HandleFunc("GET /api/v1/signatures/codescan/list", api.MakeListSignaturesHandler(ws))
	mux.HandleFunc("GET /api/v1/signatures/codescan/search", api.MakeSearchSignaturesHandler(ws))
	mux.HandleFunc("POST /api/v1/signatures/codescan/search", api.MakeSearchSignaturesHandler(ws))

	mux.HandleFunc("GET /api/v1/scans/{scanId}/crypto-assets", api.MakeListCryptoAssetsHandler(ws))
	mux.HandleFunc("GET /api/v1/scans/{scanId}/quantum-findings", api.MakeListQuantumFindingsHandler(ws))
	mux.HandleFunc("GET /api/v1/scan/endpoint/{scanId}/vulnerabilities", api.MakeListVulnerabilitiesHandler(ws))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/swagger/index.html", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	return mux
}
