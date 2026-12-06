package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// maxHistoryEvents bounds the stored events replayed when a client connects.
const maxHistoryEvents = 10000

// sseKeepAlive is how often an SSE comment is sent to keep idle connections open.
const sseKeepAlive = 15 * time.Second

// MakeScanEventsHandler serves GET /api/v1/scan/{scanId}/events as Server-Sent
// Events: the stored events first (oldest first), then live bus events. The
// stream ends after a terminal scan.status event.
func MakeScanEventsHandler(st store.Store, b *bus.Bus) http.HandlerFunc {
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
		// Subscribe before reading history so no event falls in the gap;
		// seen de-duplicates the overlap.
		events := b.Subscribe(r.Context(), scanID)
		history, err := st.ListEvents(r.Context(), scanID, maxHistoryEvents)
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

		seen := map[uuid.UUID]struct{}{}
		send := func(ev models.ProgressEvent) (terminal bool) {
			seen[ev.ID] = struct{}{}
			data, _ := json.Marshal(ev)
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
			flusher.Flush()
			return isTerminalStatusEvent(ev)
		}
		for _, ev := range history {
			if send(ev) {
				return
			}
		}
		if job, err := st.GetScanJob(r.Context(), scanID); err == nil && job != nil &&
			(job.Status == models.ScanStatusCompleted || job.Status == models.ScanStatusFailed) {
			return // already finished and its terminal event was never stored
		}
		tick := time.NewTicker(sseKeepAlive)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-tick.C:
				_, _ = fmt.Fprint(w, ": keepalive\n\n")
				flusher.Flush()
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
