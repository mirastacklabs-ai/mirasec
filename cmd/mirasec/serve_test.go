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
	go func() { done <- serveHTTP(ctx, a, "0.0.0.0:0", &errb, nil) }()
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
	go func() { done <- serveHTTP(ctx, a, "127.0.0.1:0", &errb, ready) }()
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
