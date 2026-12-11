package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/scan"
)

func TestServe_DefaultLoopback(t *testing.T) {
	if defaultServeAddr != "127.0.0.1:8020" {
		t.Fatalf("default addr %q", defaultServeAddr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var errb bytes.Buffer
	var c commonFlags
	c.DataDir = t.TempDir()
	a, err := c.newApp(ctx, scan.DispatchQueue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, a, "0.0.0.0:0", nil, &errb, nil) }()
	time.Sleep(300 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errb.String(), "WARNING: mirasec serve has no authentication; exposing on 0.0.0.0:0") {
		t.Fatalf("no warning: %q", errb.String())
	}
}

func TestServe_NoWarningOnLoopback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var errb bytes.Buffer
	c := commonFlags{DataDir: t.TempDir()}
	a, err := c.newApp(ctx, scan.DispatchQueue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, a, "127.0.0.1:0", nil, &errb, ready) }()
	addr := <-ready
	resp, err := http.Get("http://" + addr.String() + "/api")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "ok") {
		t.Fatalf("health: %d %s", resp.StatusCode, b)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(errb.String(), "WARNING") {
		t.Fatalf("unexpected warning %q", errb.String())
	}
}

func TestServer_ExistingRoutesStillRegistered(t *testing.T) {
	c := commonFlags{DataDir: t.TempDir()}
	a, err := c.newApp(context.Background(), scan.DispatchQueue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	h := newServeMux(a)
	for _, p := range []string{"/api", "/api/openapi.yaml", "/api/openapi.json", "/api/v1/scan/list", "/api/v1/signatures/codescan/list"} {
		rr := doGet(h, p)
		if rr != 200 {
			t.Errorf("GET %s = %d", p, rr)
		}
	}
	// No network routes in v0.1.
	if rr := doGet(h, "/api/v1/network_discovery/scan"); rr == 200 || rr == 202 {
		t.Errorf("network route present: %d", rr)
	}
}

func TestServer_EventsRouteAndNoLocalPathOverHTTP(t *testing.T) {
	c := commonFlags{DataDir: t.TempDir()}
	a, err := c.newApp(context.Background(), scan.DispatchQueue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	h := newServeMux(a)
	if code := doGet(h, "/api/v1/scan/not-a-uuid/events"); code != 400 {
		t.Errorf("events route: %d", code)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/scan", strings.NewReader(`{"projectIdentifier":"p","path":"/etc"}`)))
	if rr.Code != 400 {
		t.Errorf("local path via HTTP: %d %s", rr.Code, rr.Body.String())
	}
}

func TestResolveServeAddr(t *testing.T) {
	t.Setenv("MIRASEC_PORT", "")
	if got := resolveServeAddr("", 0); got != "127.0.0.1:8020" {
		t.Errorf("default %q", got)
	}
	if got := resolveServeAddr("", 9100); got != "127.0.0.1:9100" {
		t.Errorf("cfg port %q", got)
	}
	t.Setenv("MIRASEC_PORT", "9200")
	if got := resolveServeAddr("", 9100); got != "127.0.0.1:9200" {
		t.Errorf("env port %q", got)
	}
	if got := resolveServeAddr("0.0.0.0:7000", 9100); got != "0.0.0.0:7000" {
		t.Errorf("explicit %q", got)
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func TestRunServe_DefaultAddrHonoursMirasecPort(t *testing.T) {
	port := freePort(t)
	t.Setenv("MIRASEC_PORT", port)
	ctx, cancel := context.WithCancel(context.Background())
	var out, errb bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- runServe(ctx, []string{"--data-dir", t.TempDir()}, &out, &errb) }()
	var resp *http.Response
	var err error
	// Startup seeds every signature pack first; slow Windows runners need well over 5s.
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); {
		resp, err = http.Get("http://127.0.0.1:" + port + "/api")
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		cancel()
		<-done
		t.Fatalf("not listening on MIRASEC_PORT: %v\n%s", err, errb.String())
	}
	_ = resp.Body.Close()
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestServe_ShutdownClosesOpenSSEStreams(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	c := commonFlags{DataDir: t.TempDir()}
	a, err := c.newApp(ctx, scan.DispatchQueue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	ready := make(chan net.Addr, 1)
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, a, "127.0.0.1:0", nil, io.Discard, ready) }()
	addr := <-ready
	resp, err := http.Get("http://" + addr.String() + "/api/v1/scan/00000000-0000-0000-0000-000000000001/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serveHTTP did not return with an SSE stream open")
	}
}

func TestServer_BodyLimits(t *testing.T) {
	c := commonFlags{DataDir: t.TempDir()}
	a, err := c.newApp(context.Background(), scan.DispatchQueue)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	h := newServeMux(a)
	big := strings.Repeat("a", 2<<20)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/scan", strings.NewReader(big)))
	if rr.Code != 413 {
		t.Errorf("2MiB scan body: %d", rr.Code)
	}
	// chunked (unknown length) overflow also yields 413
	req := httptest.NewRequest("POST", "/api/v1/scan", io.MultiReader(strings.NewReader(big)))
	req.ContentLength = -1
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 413 {
		t.Errorf("chunked 2MiB scan body: %d", rr.Code)
	}
	// CBOM upload route allows more than 1 MiB (bad JSON is a 4xx other than 413)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/api/v1/sourcecode-cbom/proj", strings.NewReader(big)))
	if rr.Code == 413 {
		t.Errorf("cbom upload limited to 1MiB")
	}
}

func TestGitPolicyFor(t *testing.T) {
	cases := []struct {
		addr      string
		allow     bool
		wantLimit bool
	}{
		{"127.0.0.1:8020", false, false},
		{"localhost:8020", false, false},
		{"[::1]:8020", false, false},
		{"0.0.0.0:8020", false, true},
		{":8020", false, true},
		{"10.0.0.5:8020", false, true},
		{"0.0.0.0:8020", true, false},
	}
	for _, c := range cases {
		if got := gitPolicyFor(c.addr, c.allow).Restrict; got != c.wantLimit {
			t.Errorf("gitPolicyFor(%q, %v).Restrict = %v, want %v", c.addr, c.allow, got, c.wantLimit)
		}
	}
}
