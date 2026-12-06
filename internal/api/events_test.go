package api

import (
	"bufio"
	"context"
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
