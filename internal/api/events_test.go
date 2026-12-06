package api

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func newEventsStore(t *testing.T) store.Store {
	t.Helper()
	st, err := store.NewStore(config.StorageConfig{Driver: "sqlite", SQLite: config.SQLiteConfig{Path: t.TempDir() + "/e.db", WALMode: true, MaxOpenConns: 1}})
	if err != nil {
		t.Fatal(err)
	}
	// Registered after t.TempDir, so it runs first (LIFO): Windows cannot
	// delete an open db file.
	t.Cleanup(func() { _ = st.(io.Closer).Close() })
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

func mkEvent(scanID uuid.UUID, typ string, payload map[string]any) models.ProgressEvent {
	return models.ProgressEvent{ID: uuid.Must(uuid.NewV4()), ScanID: scanID, Timestamp: time.Now().UTC(), Type: typ, Payload: payload}
}

func TestServer_EventsSSE_HistoryThenLive(t *testing.T) {
	st := newEventsStore(t)
	b := bus.New(st.AppendEvent, 0)
	id := uuid.Must(uuid.NewV4())
	ctx := context.Background()
	b.Publish(ctx, mkEvent(id, "scan.status", map[string]any{"status": "RUNNING"}))
	b.Publish(ctx, mkEvent(id, "scan.progress", map[string]any{"message": "half"}))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scan/{scanId}/events", MakeScanEventsHandler(st, b))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/scan/" + id.String() + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type %q", ct)
	}
	sc := bufio.NewScanner(resp.Body)
	var types []string
	published := false
	go func() {
		time.Sleep(200 * time.Millisecond)
		b.Publish(ctx, mkEvent(id, "scan.status", map[string]any{"status": "COMPLETED"}))
	}()
	_ = published
	for sc.Scan() {
		if line := sc.Text(); strings.HasPrefix(line, "event: ") {
			types = append(types, strings.TrimPrefix(line, "event: "))
		}
	}
	if got := strings.Join(types, ","); got != "scan.status,scan.progress,scan.status" {
		t.Fatalf("events=%s", got)
	}
}

func TestServer_EventsSSE_BadID(t *testing.T) {
	st := newEventsStore(t)
	rr := httptest.NewRecorder()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scan/{scanId}/events", MakeScanEventsHandler(st, bus.New(nil, 0)))
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/v1/scan/nope/events", nil))
	if rr.Code != 400 {
		t.Fatalf("code=%d", rr.Code)
	}
}

func sseOpts() sseOptions {
	return sseOptions{maxClients: 64, maxHistory: 10000, keepAlive: time.Hour, writeTimeout: 10 * time.Second}
}

func eventsServer(st store.Store, b *bus.Bus, o sseOptions) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/scan/{scanId}/events", newScanEventsHandler(st, b, o))
	return httptest.NewServer(mux)
}

func mkJob(t *testing.T, st store.Store, status string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV4())
	if err := st.CreateScanJob(context.Background(), models.ScanJob{ID: id, GitURL: "https://x/y.git", ProjectIdentifier: "p", Status: status, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestEventsSSE_AlreadyTerminalJobClosesImmediately(t *testing.T) {
	st := newEventsStore(t)
	id := mkJob(t, st, models.ScanStatusCompleted)
	srv := eventsServer(st, bus.New(nil, 0), sseOpts())
	defer srv.Close()
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(srv.URL + "/api/v1/scan/" + id.String() + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("stream did not close: %v", err)
	}
}

func TestEventsSSE_KeepaliveRechecksTerminalJob(t *testing.T) {
	st := newEventsStore(t)
	id := mkJob(t, st, models.ScanStatusRunning)
	o := sseOpts()
	o.keepAlive = 50 * time.Millisecond
	srv := eventsServer(st, bus.New(nil, 0), o)
	defer srv.Close()
	go func() {
		time.Sleep(200 * time.Millisecond)
		_ = st.UpdateScanStatus(context.Background(), id, models.ScanStatusCompleted, nil, nil)
	}()
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(srv.URL + "/api/v1/scan/" + id.String() + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("stream did not close after job finished without an event: %v", err)
	}
}

func TestEventsSSE_ClientCapAndDisconnectReleases(t *testing.T) {
	st := newEventsStore(t)
	id := mkJob(t, st, models.ScanStatusRunning)
	o := sseOpts()
	o.maxClients = 1
	srv := eventsServer(st, bus.New(nil, 0), o)
	defer srv.Close()
	url := srv.URL + "/api/v1/scan/" + id.String() + "/events"
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	r1, err := http.DefaultClient.Do(req)
	if err != nil || r1.StatusCode != 200 {
		t.Fatalf("first: %v", err)
	}
	r2, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	if r2.StatusCode != 503 {
		t.Fatalf("second got %d, want 503", r2.StatusCode)
	}
	cancel()
	_ = r1.Body.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		r3, err := http.Get(url + "?x=1")
		if err == nil && r3.StatusCode == 200 {
			_ = r3.Body.Close()
			return
		}
		if err == nil {
			_ = r3.Body.Close()
		}
		if time.Now().After(deadline) {
			t.Fatal("slot not released after disconnect")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestEventsSSE_HistoryTruncatedComment(t *testing.T) {
	st := newEventsStore(t)
	b := bus.New(st.AppendEvent, 0)
	id := mkJob(t, st, models.ScanStatusCompleted)
	for i := 0; i < 3; i++ {
		b.Publish(context.Background(), mkEvent(id, "scan.progress", map[string]any{"i": i}))
	}
	o := sseOpts()
	o.maxHistory = 2
	srv := eventsServer(st, b, o)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/v1/scan/" + id.String() + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), ": history truncated") || strings.Count(string(body), "event: scan.progress") != 2 {
		t.Fatalf("body=%q", body)
	}
}
