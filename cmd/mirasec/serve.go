package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	apidocs "github.com/mirastacklabs-ai/mirasec/api"
	api "github.com/mirastacklabs-ai/mirasec/internal/api"
	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	gitscan "github.com/mirastacklabs-ai/mirasec/internal/scan/git"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	httpSwagger "github.com/swaggo/http-swagger"
)

// defaultServeAddr keeps the unauthenticated API on loopback unless asked otherwise.
const defaultServeAddr = "127.0.0.1:8020"

// Request body limits (the API has no authentication, so bound what one request can allocate).
const (
	maxBodyBytes     = 1 << 20  // 1 MiB: scan requests, searches, signatures
	maxCBOMBodyBytes = 10 << 20 // 10 MiB: CBOM uploads
)

// resolveServeAddr returns the explicit --addr if given, else loopback on
// MIRASEC_PORT, then the configured server port, then 8020.
func resolveServeAddr(flagAddr string, cfgPort int) string {
	if flagAddr != "" {
		return flagAddr
	}
	port := cfgPort
	if n, err := strconv.Atoi(os.Getenv("MIRASEC_PORT")); err == nil && n > 0 {
		port = n
	}
	if port <= 0 {
		return defaultServeAddr
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// limitBodies caps request bodies: 413 when exceeded. The body is buffered up
// to the limit so overflow is detected before a handler maps it to a 400.
func limitBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		limit := int64(maxBodyBytes)
		if strings.HasPrefix(r.URL.Path, "/api/v1/sourcecode-cbom/") && r.Method == http.MethodPost {
			limit = maxCBOMBodyBytes
		}
		if r.ContentLength > limit {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		_ = r.Body.Close()
		if err != nil {
			http.Error(w, "unable to read request body", http.StatusBadRequest)
			return
		}
		if int64(len(b)) > limit {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		next.ServeHTTP(w, r)
	})
}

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
	addr := fs.String("addr", "", "listen address (default 127.0.0.1:$MIRASEC_PORT, else server.port from config, else 127.0.0.1:8020)")
	var allowedHosts stringList
	fs.Var(&allowedHosts, "allowed-host", "extra Host header name to accept (repeatable); on a non-loopback --addr only the bind host and these are accepted")
	allowPrivateGit := fs.Bool("allow-private-git-hosts", false, "on a non-loopback --addr, accept ssh git URLs and private/loopback/link-local git hosts (default: rejected; config server.allow_private_git_hosts)")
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
	opts := cf.options(scan.DispatchQueue)
	// The git host policy is decided from the flags and the resolved config
	// inside app.New, which applies it (clone-time checks, restricted go-git
	// transports) before any scan worker starts and never undoes it.
	opts.GitPolicy = func(cfg config.Config) gitscan.Policy {
		return serveGitPolicy(*addr, *allowPrivateGit, cfg)
	}
	a, err := app.New(ctx, opts)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec serve: %v\n", err)
		return 2
	}
	// Close stops the scan workers and waits for running jobs (pm.Stop)
	// before the process exits.
	defer func() { _ = a.Close() }()
	if *allowPrivateGit {
		a.Config.Server.AllowPrivateGitHosts = true
	}
	listen := resolveServeAddr(*addr, a.Config.Server.Port)
	if err := serveHTTP(ctx, a, listen, []string(allowedHosts), stderr, nil); err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec serve: %v\n", err)
		return 1
	}
	return 0
}

// serveHTTP listens on addr and serves until ctx ends, then shuts down
// gracefully. ready, if non-nil, receives the bound address.
func serveHTTP(ctx context.Context, a *app.App, addr string, allowedHosts []string, stderr io.Writer, ready chan<- net.Addr) error {
	if host, _, err := net.SplitHostPort(addr); err != nil || !isLoopbackHost(host) {
		_, _ = fmt.Fprintf(stderr, "WARNING: mirasec serve has no authentication; exposing on %s (add --allowed-host NAME for each Host name clients use)\n", addr)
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
		Handler:           newGuardedHandler(a, addr, allowedHosts),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,                                 // no WriteTimeout: it would kill SSE streams (they set per-write deadlines)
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
	return newServeMuxWithPolicy(a, api.GitPolicy{})
}

func newServeMuxWithPolicy(a *app.App, gitPolicy api.GitPolicy) http.Handler {
	ws := a.Store
	mux := http.NewServeMux()
	mux.HandleFunc("/api", api.HealthHandler)
	mux.Handle("/metrics", promhttp.Handler())

	mux.HandleFunc("POST /api/v1/scan", api.MakeScanHandlerWithPolicy(a.PM, gitPolicy))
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
	return limitBodies(mux)
}

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}
