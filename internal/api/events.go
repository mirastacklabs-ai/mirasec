package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// sseOptions tunes the SSE handler; tests override the fields.
type sseOptions struct {
	maxClients   int           // concurrent streams; more get 503
	maxHistory   int           // stored events replayed on connect
	keepAlive    time.Duration // idle comment interval; also re-checks the job status
	writeTimeout time.Duration // per-write deadline (slow clients are dropped)
}

func defaultSSEOptions() sseOptions {
	return sseOptions{maxClients: 64, maxHistory: 10000, keepAlive: 15 * time.Second, writeTimeout: 10 * time.Second}
}

// MakeScanEventsHandler serves GET /api/v1/scan/{scanId}/events as Server-Sent
// Events: the stored events first (oldest first), then live bus events. The
// stream ends after a terminal scan.status event.
func MakeScanEventsHandler(st store.Store, b *bus.Bus) http.HandlerFunc {
	return newScanEventsHandler(st, b, defaultSSEOptions())
}

func newScanEventsHandler(st store.Store, b *bus.Bus, o sseOptions) http.HandlerFunc {
	var active atomic.Int64
	return func(w http.ResponseWriter, r *http.Request) {
		scanID, err := uuid.FromString(r.PathValue("scanId"))
		if err != nil {
			http.Error(w, "invalid scanId", http.StatusBadRequest)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		if active.Add(1) > int64(o.maxClients) {
			active.Add(-1)
			http.Error(w, "too many event streams", http.StatusServiceUnavailable)
			return
		}
		defer active.Add(-1)
		rc := http.NewResponseController(w)
		// Subscribe before reading history so no event falls in the gap;
		// seen de-duplicates the overlap.
		events := b.Subscribe(r.Context(), scanID)
		history, err := st.ListEvents(r.Context(), scanID, o.maxHistory+1)
		if err != nil {
			http.Error(w, "unable to read events", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-cache")
		h.Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		// write sends one frame under a deadline; false means the client is gone or too slow.
		write := func(format string, args ...any) bool {
			_ = rc.SetWriteDeadline(time.Now().Add(o.writeTimeout))
			if _, err := fmt.Fprintf(w, format, args...); err != nil {
				return false
			}
			flusher.Flush()
			return true
		}
		jobDone := func() bool {
			job, err := st.GetScanJob(r.Context(), scanID)
			return err == nil && job != nil && (job.Status == models.ScanStatusCompleted || job.Status == models.ScanStatusFailed)
		}
		seen := map[uuid.UUID]struct{}{}
		send := func(ev models.ProgressEvent) (stop bool) {
			seen[ev.ID] = struct{}{}
			data, _ := json.Marshal(ev)
			if !write("event: %s\ndata: %s\n\n", ev.Type, data) {
				return true
			}
			return isTerminalStatusEvent(ev)
		}
		if len(history) > o.maxHistory {
			history = history[:o.maxHistory]
			if !write(": history truncated\n\n") {
				return
			}
		}
		for _, ev := range history {
			if send(ev) {
				return
			}
		}
		if jobDone() {
			return // already finished and its terminal event was never stored
		}
		tick := time.NewTicker(o.keepAlive)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
				if !write(": keepalive\n\n") || jobDone() {
					return
				}
			case ev, open := <-events:
				if !open {
					return
				}
				if _, dup := seen[ev.ID]; dup {
					continue
				}
				if send(ev) {
					return
				}
			}
		}
	}
}

func isTerminalStatusEvent(ev models.ProgressEvent) bool {
	if ev.Type != "scan.status" {
		return false
	}
	s, _ := ev.Payload["status"].(string)
	return s == models.ScanStatusCompleted || s == models.ScanStatusFailed
}
