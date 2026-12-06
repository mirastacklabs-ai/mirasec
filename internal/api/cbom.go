package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"

	"github.com/gofrs/uuid/v5"

	"github.com/mirastacklabs-ai/mirasec/internal/cache/valkeycache"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/cyclonedx"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// MakeCBOMHandler returns a handler that stages the posted CBOM in Valkey before
// writing the canonical record to the store.
func MakeCBOMHandler(store store.Store, cache valkeycache.CacheClient) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		project := strings.TrimPrefix(r.URL.Path, "/api/v1/sourcecode-cbom/")
		project = strings.Trim(project, "/")
		if project == "" {
			http.Error(w, "projectIdentifier is required", http.StatusBadRequest)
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
		if _, err := cyclonedx.ComputeBomHash(body); err != nil {
			http.Error(w, "invalid CycloneDX payload", http.StatusBadRequest)
			return
		}
		scanID := uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("scan:%s:%d", project, time.Now().UnixNano()))
		envelope, err := models.NewCBOMEnvelope(scanID, project, body, time.Now().UTC(), "")
		if err != nil {
			http.Error(w, "failed to build CBOM envelope", http.StatusInternalServerError)
			return
		}
		if cache != nil {
			staged := valkeycache.StagedCBOM{
				CBOMID:            envelope.ID.String(),
				ScanID:            envelope.ScanID.String(),
				ProjectIdentifier: project,
				GeneratedAt:       envelope.GeneratedAt,
				BomHash:           envelope.BomHash,
				CycloneDX:         envelope.CycloneDX,
			}
			if err := cache.Stage(r.Context(), project, staged); err != nil {
				logging.Logger.Errorw("stage cbom failed", "project", project, "error", err)
			}
		}
		if store == nil {
			http.Error(w, "persistence backend unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := store.StoreCBOM(r.Context(), envelope); err != nil {
			http.Error(w, "failed to persist cbom", http.StatusInternalServerError)
			return
		}
		// Persist final CBOM object id into the scan job metadata so clients can locate it.
		// Only update scan metadata if the referenced ScanJob exists to avoid creating
		// orphan scan records when CBOMs are uploaded independently.
		if envelope.ScanID != uuid.Nil {
			if sj, err := store.GetScanJob(r.Context(), envelope.ScanID); err == nil && sj != nil {
				// Store both keys for backwards compatibility: older callers may
				// expect `cbomId` while the newer explicit name is `cbomObjectId`.
				_ = store.UpdateScanMetadata(r.Context(), envelope.ScanID, map[string]any{
					"cbomObjectId": envelope.ID.String(),
					"cbomId":       envelope.ID.String(),
				})
			}
		}
		if cache != nil {
			if err := cache.Release(context.Background(), project); err != nil {
				logging.Logger.Errorw("failed to release staged cbom", "project", project, "error", err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		resp := map[string]string{
			"cbomId":            envelope.ID.String(),
			"bomHash":           envelope.BomHash,
			"projectIdentifier": envelope.ProjectIdentifier,
		}
		_ = json.NewEncoder(w).Encode(resp)
	}
}
