package api

import (
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// MakeCBOMSearchByGitURLHandler returns a handler that searches CBOMs by gitUrl.
func MakeCBOMSearchByGitURLHandler(store store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "failed to read body", http.StatusBadRequest)
			return
		}
		if len(body) == 0 {
			http.Error(w, "empty payload", http.StatusBadRequest)
			return
		}
		var payload map[string]string
		if err := json.Unmarshal(body, &payload); err != nil {
			http.Error(w, "invalid json payload", http.StatusBadRequest)
			return
		}
		gitUrl := payload["gitUrl"]
		if gitUrl == "" {
			http.Error(w, "gitUrl is required", http.StatusBadRequest)
			return
		}
		if store == nil {
			http.Error(w, "persistence backend unavailable", http.StatusServiceUnavailable)
			return
		}
		results, err := store.SearchCBOMsByGitURL(r.Context(), gitUrl)
		if err != nil {
			http.Error(w, "failed to search cboms", http.StatusInternalServerError)
			return
		}
		// Map envelopes to lightweight response shape (id, scanId, projectIdentifier, gitUrl)
		type cbomSummary struct {
			ID                string `json:"id"`
			ScanID            string `json:"scanId"`
			ProjectIdentifier string `json:"projectIdentifier"`
			GitURL            string `json:"gitUrl"`
			GeneratedAt       string `json:"generatedAt"`
		}
		var out []cbomSummary
		for _, e := range results {
			out = append(out, cbomSummary{
				ID:                e.ID.String(),
				ScanID:            e.ScanID.String(),
				ProjectIdentifier: e.ProjectIdentifier,
				GitURL:            e.GitURL,
				GeneratedAt: func() string {
					if e.GeneratedAt.IsZero() {
						return ""
					}
					return e.GeneratedAt.Format(time.RFC3339)
				}(),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(out)
	}
}
