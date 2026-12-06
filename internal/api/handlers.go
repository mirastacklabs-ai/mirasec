package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// HealthHandler is a simple liveness endpoint.
func HealthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"status":"ok"}`)
}

// MakeScanHandler returns an HTTP handler for POST /api/v1/scan that enqueues a job
// into the provided ProcessManager.
func MakeScanHandler(pm *scan.ProcessManager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req scan.ScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.GitURL) == "" {
			http.Error(w, "gitUrl is required", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.ProjectIdentifier) == "" {
			http.Error(w, "projectIdentifier is required", http.StatusBadRequest)
			return
		}
		logging.Logger.Infow("submitting scan request", "gitUrl", req.GitURL, "branch", req.Branch, "revision", req.Revision, "requestedBy", req.RequestedBy, "projectIdentifier", req.ProjectIdentifier)
		scanID, _, err := pm.RequestScan(r.Context(), req)
		if err != nil {
			logging.Logger.Errorw("failed to request scan", "error", err)
			http.Error(w, "unable to queue scan", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"scanId":            scanID.String(),
			"status":            "queued",
			"projectIdentifier": req.ProjectIdentifier,
		})
		logging.Logger.Infow("received scan request", "scanId", scanID.String())
	}
}

// MakeScanStatusHandler returns a handler for GET /api/v1/scan/{scanId}
func MakeScanStatusHandler(st store.Store, q valkey.QueueClient) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		scanIdStr := strings.TrimPrefix(r.URL.Path, "/api/v1/scan/")
		scanIdStr = strings.TrimSuffix(scanIdStr, "/")
		if scanIdStr == "" || scanIdStr == "list" {
			http.Error(w, "scanId is required", http.StatusBadRequest)
			return
		}
		scanID, err := uuid.FromString(scanIdStr)
		if err != nil {
			http.Error(w, "invalid scanId format", http.StatusBadRequest)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		job, err := st.GetScanJob(r.Context(), scanID)
		if err != nil {
			logging.Logger.Errorw("failed to get scan job", "scanId", scanID.String(), "error", err)
			http.Error(w, "failed to retrieve scan", http.StatusInternalServerError)
			return
		}
		// If the store didn't return a ScanJob, attempt to reconstruct a
		// minimal job from persisted ScanEvent entries. This handles cases
		// where the ScanJob record is missing but durable events exist
		// (for example: cleanup, migration, or earlier persistence failures).
		if job == nil {
			if evs, err := st.ListEvents(r.Context(), scanID, 200); err == nil && len(evs) > 0 {
				// events are returned sorted ascending by timestamp; use first
				// event time as a best-effort CreatedAt and the last event for
				// the most recent status payload.
				createdAt := evs[0].Timestamp
				latest := evs[len(evs)-1]
				status := latest.Payload["status"]
				statusStr := ""
				if s, ok := status.(string); ok {
					statusStr = s
				}
				var startedAt, finishedAt *time.Time
				if ststr, ok := latest.Payload["startedAt"].(string); ok && ststr != "" {
					if t, err := time.Parse(time.RFC3339, ststr); err == nil {
						startedAt = &t
					}
				}
				if ftstr, ok := latest.Payload["finishedAt"].(string); ok && ftstr != "" {
					if t, err := time.Parse(time.RFC3339, ftstr); err == nil {
						finishedAt = &t
					}
				}
				job = &models.ScanJob{
					ID:         scanID,
					Status:     statusStr,
					CreatedAt:  createdAt,
					StartedAt:  startedAt,
					FinishedAt: finishedAt,
					Metadata:   map[string]any{},
				}
				// Attempt to recover projectIdentifier from the latest event payload or metadata
				if pi, ok := latest.Payload["projectIdentifier"].(string); ok && pi != "" {
					job.ProjectIdentifier = pi
				} else if md, ok := latest.Payload["metadata"].(map[string]any); ok {
					if v, ok := md["projectIdentifier"].(string); ok {
						job.ProjectIdentifier = v
					}
				}
				logging.Logger.Warnw("reconstructed scan job from events", "scanId", scanID.String(), "fromEvents", len(evs))
			} else {
				http.Error(w, "scan not found", http.StatusNotFound)
				return
			}
		}

		// Defensive logging: if store returned empty/zeroed fields, log for diagnostics
		if job.ID == uuid.Nil || strings.TrimSpace(job.GitURL) == "" {
			logging.Logger.Debugw("store returned incomplete job", "requestedId", scanID.String(), "id", job.ID.String(), "gitUrl", job.GitURL, "status", job.Status, "createdAt", job.CreatedAt)
		}

		// If the store returned a zero UUID for the job ID, use the requested scanID
		// to avoid returning the zero UUID in API responses (this is defensive;
		// the underlying cause should be investigated via logs).
		if job.ID == uuid.Nil {
			job.ID = scanID
		}
		// If Valkey is available, try to fetch most recent status event and merge
		if q != nil {
			if ev, err := q.LastEvent(r.Context(), scanID.String()); err == nil && ev.ID != uuid.Nil {
				if s, ok := ev.Payload["status"].(string); ok && s != "" {
					job.Status = s
				}
				if ststr, ok := ev.Payload["startedAt"].(string); ok && ststr != "" {
					if t, err := time.Parse(time.RFC3339, ststr); err == nil {
						job.StartedAt = &t
					}
				}
				if ftstr, ok := ev.Payload["finishedAt"].(string); ok && ftstr != "" {
					if t, err := time.Parse(time.RFC3339, ftstr); err == nil {
						job.FinishedAt = &t
					}
				}
			} else if err != nil {
				logging.Logger.Errorw("failed to query valkey for latest status", "scanId", scanID.String(), "error", err)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Do not leak CBOM object ids in the scan status response; remove if present.
		if job.Metadata != nil {
			delete(job.Metadata, "cbomObjectId")
		}
		_ = json.NewEncoder(w).Encode(job)
	}
}

// MakeListScanJobsHandler returns a handler for GET /api/v1/scan/list
// It returns a paginated list of scan jobs, optionally filtered by project identifier.
// Filtering happens after pagination (the store paginates), which mirrors the existing
// includeOngoing behaviour in MakeListEndpointScansHandler.
func MakeListScanJobsHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		limit := 50
		offset := 0
		if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
			if n, err := strconv.Atoi(limitStr); err == nil {
				limit = n
			} else {
				logging.Logger.Debugw("invalid limit parameter, using default", "value", limitStr, "err", err)
			}
		}
		if offsetStr := r.URL.Query().Get("offset"); offsetStr != "" {
			if n, err := strconv.Atoi(offsetStr); err == nil {
				offset = n
			} else {
				logging.Logger.Debugw("invalid offset parameter, using default", "value", offsetStr, "err", err)
			}
		}
		projectIdentifier := strings.TrimSpace(r.URL.Query().Get("projectIdentifier"))

		jobs, err := st.ListScanJobs(r.Context(), limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list scan jobs", "error", err)
			http.Error(w, "failed to list scans", http.StatusInternalServerError)
			return
		}
		if jobs == nil {
			jobs = []models.ScanJob{}
		}
		var filtered []models.ScanJob
		for _, j := range jobs {
			if projectIdentifier != "" && j.ProjectIdentifier != projectIdentifier {
				continue
			}
			filtered = append(filtered, j)
		}
		summaries := make([]map[string]any, 0, len(filtered))
		for _, j := range filtered {
			item := map[string]any{
				"scanId":            j.ID.String(),
				"projectIdentifier": j.ProjectIdentifier,
				"status":            j.Status,
				"scanType": func() string {
					if j.GitURL != "" {
						return "sourceCode"
					}
					if j.Metadata != nil {
						if st, ok := j.Metadata["scanType"].(string); ok && st != "" {
							return st
						}
					}
					return "endpoint"
				}(),
			}
			if j.GitURL != "" {
				item["gitUrl"] = j.GitURL
			}
			if j.StartedAt != nil {
				item["startedAt"] = j.StartedAt.Format(time.RFC3339)
			}
			if j.FinishedAt != nil {
				item["finishedAt"] = j.FinishedAt.Format(time.RFC3339)
			}
			summaries = append(summaries, item)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"scans":  summaries,
			"limit":  limit,
			"offset": offset,
			"count":  len(summaries),
		})
	}
}

// MakeListCBOMsHandler returns a handler for GET /api/v1/sourcecode-cbom/list
func MakeListCBOMsHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		limit := 50
		offset := 0
		if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
			if n, err := strconv.Atoi(limitStr); err == nil {
				limit = n
			} else {
				logging.Logger.Debugw("invalid limit parameter, using default", "value", limitStr, "err", err)
			}
		}
		if offsetStr := r.URL.Query().Get("offset"); offsetStr != "" {
			if n, err := strconv.Atoi(offsetStr); err == nil {
				offset = n
			} else {
				logging.Logger.Debugw("invalid offset parameter, using default", "value", offsetStr, "err", err)
			}
		}
		cboms, err := st.ListCBOMs(r.Context(), limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list cboms", "error", err)
			http.Error(w, "failed to list CBOMs", http.StatusInternalServerError)
			return
		}
		if cboms == nil {
			cboms = []models.CBOMEnvelope{}
		}
		// Map envelopes to lightweight response shape (id, scanId, projectIdentifier, gitUrl)
		// Use a flexible map for each item so we can append ongoing scan entries when
		// requested without changing the JSON envelope shape.
		summaries := make([]map[string]any, 0, len(cboms))
		for _, e := range cboms {
			scanType := "endpoint"
			if e.GitURL != "" {
				scanType = "sourceCode"
			}
			item := map[string]any{
				"id":                e.ID.String(),
				"scanId":            e.ScanID.String(),
				"projectIdentifier": e.ProjectIdentifier,
				"gitUrl":            e.GitURL,
				"scanType":          scanType,
			}
			if !e.GeneratedAt.IsZero() {
				item["generatedAt"] = e.GeneratedAt.Format(time.RFC3339)
			} else {
				item["generatedAt"] = ""
			}
			summaries = append(summaries, item)
		}

		// Optionally include ongoing scans alongside CBOMs when requested via
		// the `includeOngoing=true` query parameter. This fetches recent scan
		// jobs from the store and appends those that do not already have a
		// produced CBOM and that are not completed.
		includeOngoing := false
		if inc := r.URL.Query().Get("includeOngoing"); inc != "" {
			if b, err := strconv.ParseBool(inc); err == nil {
				includeOngoing = b
			} else {
				logging.Logger.Debugw("invalid includeOngoing parameter, treating as false", "value", inc, "err", err)
			}
		}
		if includeOngoing {
			// build a set of scanIDs that already have CBOMs so we don't duplicate
			existing := map[string]struct{}{}
			for _, s := range summaries {
				if v, ok := s["scanId"].(string); ok && v != "" {
					existing[v] = struct{}{}
				}
			}
			if jobs, err := st.ListScanJobs(r.Context(), limit, offset); err == nil {
				for _, j := range jobs {
					if j.ID == uuid.Nil {
						continue
					}
					sid := j.ID.String()
					if _, ok := existing[sid]; ok {
						continue
					}
					// include only non-completed jobs; also skip jobs that have a finishedAt timestamp
					if strings.ToLower(j.Status) == "completed" || j.FinishedAt != nil {
						continue
					}
					// determine scan type for ongoing job
					scanType := "endpoint"
					if j.GitURL != "" {
						scanType = "sourceCode"
					}
					item := map[string]any{
						"id":                "",
						"scanId":            sid,
						"projectIdentifier": j.ProjectIdentifier,
						"gitUrl":            j.GitURL,
						"status":            j.Status,
						"scanType":          scanType,
					}
					if j.StartedAt != nil {
						item["startedAt"] = j.StartedAt.Format(time.RFC3339)
					}
					if j.FinishedAt != nil {
						item["finishedAt"] = j.FinishedAt.Format(time.RFC3339)
					}
					summaries = append(summaries, item)
				}
			}
		}

		// Optionally include endpoint scan jobs (completed or not) when requested via
		// the `includeEndpoints=true` query parameter. This is useful because endpoint
		// scans do not always produce CBOM envelopes and users may still want them in
		// the CBOM lists for discovery.
		includeEndpoints := false
		if inc := r.URL.Query().Get("includeEndpoints"); inc != "" {
			if b, err := strconv.ParseBool(inc); err == nil {
				includeEndpoints = b
			} else {
				logging.Logger.Debugw("invalid includeEndpoints parameter, treating as false", "value", inc, "err", err)
			}
		}
		if includeEndpoints {
			// build a set of scanIDs that already have CBOMs so we don't duplicate
			existing := map[string]struct{}{}
			for _, s := range summaries {
				if v, ok := s["scanId"].(string); ok && v != "" {
					existing[v] = struct{}{}
				}
			}
			if jobs, err := st.ListScanJobs(r.Context(), limit, offset); err == nil {
				for _, j := range jobs {
					if j.ID == uuid.Nil {
						continue
					}
					sid := j.ID.String()
					if _, ok := existing[sid]; ok {
						continue
					}
					// include only endpoint-scoped jobs
					scanType := "endpoint"
					if j.GitURL != "" {
						// not an endpoint job
						continue
					}
					// also check metadata for explicit scanType marker
					if j.Metadata != nil {
						if stype, ok := j.Metadata["scanType"].(string); ok && strings.ToLower(stype) != "endpoint" {
							continue
						}
					}
					item := map[string]any{
						"id":                "",
						"scanId":            sid,
						"projectIdentifier": j.ProjectIdentifier,
						"gitUrl":            j.GitURL,
						"status":            j.Status,
						"scanType":          scanType,
					}
					if j.StartedAt != nil {
						item["startedAt"] = j.StartedAt.Format(time.RFC3339)
					}
					if j.FinishedAt != nil {
						item["finishedAt"] = j.FinishedAt.Format(time.RFC3339)
					}
					summaries = append(summaries, item)
				}
			}
		}

		// Always return the current summaries regardless of includeOngoing flag
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cboms":  summaries,
			"limit":  limit,
			"offset": offset,
			"count":  len(summaries),
		})
	}
}

// MakeCBOMDetailHandler returns a handler for GET /api/v1/sourcecode-cbom/{cbomId}
//
// Note: This endpoint accepts a UUID that may be either the `scanId` (the
// UUID of the scan job) or the CBOM object id stored for the CBOM. The
// handler will first attempt to resolve the UUID as a `scanId` (returning
// the latest CBOM produced for that scan). If no CBOM is found, it will
// then attempt to resolve the UUID as the stored CBOM object id.
func MakeCBOMDetailHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Mark this permissive endpoint as deprecated in favor of explicit
		// endpoints `/api/v1/sourcecode-cbom/scan/{scanId}` and `/api/v1/sourcecode-cbom/id/{cbomId}`.
		// Add a warning header so clients see the deprecation notice.
		w.Header().Set("Warning", `299 - "Deprecated API: use /api/v1/sourcecode-cbom/scan/{scanId} or /api/v1/sourcecode-cbom/id/{cbomId}"`)
		w.Header().Set("Deprecation", "true")
		logging.Logger.Warn("DEPRECATION: /api/v1/sourcecode-cbom/{cbomId} used; advise explicit endpoints")
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Parse cbomId from path: /api/v1/sourcecode-cbom/{cbomId}
		cbomIdStr := strings.TrimPrefix(r.URL.Path, "/api/v1/sourcecode-cbom/")
		cbomIdStr = strings.TrimSuffix(cbomIdStr, "/")
		if cbomIdStr == "" || cbomIdStr == "list" {
			http.Error(w, "cbomId is required", http.StatusBadRequest)
			return
		}
		// Interpret the provided path UUID. First try to treat it as a scanId
		// (return the latest CBOM generated for that scan). If none is found
		// by scanId, the code falls back to attempting a lookup by the CBOM
		// object id.
		scanID, err := uuid.FromString(cbomIdStr)
		if err != nil {
			http.Error(w, "invalid cbomId format", http.StatusBadRequest)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		cbom, err := st.GetCBOM(r.Context(), scanID)
		if err != nil {
			logging.Logger.Errorw("failed to get cbom for scan", "scanId", scanID.String(), "error", err)
			http.Error(w, "failed to retrieve CBOM", http.StatusInternalServerError)
			return
		}
		// If no CBOM found by scanID, try lookup by object id via the store
		if cbom == nil {
			if objID, err := uuid.FromString(cbomIdStr); err == nil {
				if rcbom, err := st.GetCBOMByObjectID(r.Context(), objID); err == nil && rcbom != nil {
					cbom = rcbom
				}
			}
			if cbom == nil {
				http.Error(w, "CBOM not found", http.StatusNotFound)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(cbom)
	}
}

// MakeCBOMByScanHandler returns a handler for GET /api/v1/sourcecode-cbom/scan/{scanId}
// This is an explicit endpoint that returns the latest CBOM produced for
// the given scanId.
func MakeCBOMByScanHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		scanIdStr := strings.TrimPrefix(r.URL.Path, "/api/v1/sourcecode-cbom/scan/")
		scanIdStr = strings.TrimSuffix(scanIdStr, "/")
		if scanIdStr == "" {
			http.Error(w, "scanId is required", http.StatusBadRequest)
			return
		}
		scanID, err := uuid.FromString(scanIdStr)
		if err != nil {
			http.Error(w, "invalid scanId format", http.StatusBadRequest)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		cbom, err := st.GetCBOM(r.Context(), scanID)
		if err != nil {
			logging.Logger.Errorw("failed to get cbom for scan", "scanId", scanID.String(), "error", err)
			http.Error(w, "failed to retrieve CBOM", http.StatusInternalServerError)
			return
		}
		if cbom == nil {
			http.Error(w, "CBOM not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(cbom)
	}
}

// MakeCBOMByObjectIDHandler returns a handler for GET /api/v1/sourcecode-cbom/id/{cbomId}
// This endpoint looks up a CBOM by the stored CBOM object UUID (the envelope ID).
func MakeCBOMByObjectIDHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/sourcecode-cbom/id/")
		idStr = strings.TrimSuffix(idStr, "/")
		if idStr == "" {
			http.Error(w, "cbomId is required", http.StatusBadRequest)
			return
		}
		objID, err := uuid.FromString(idStr)
		if err != nil {
			http.Error(w, "invalid cbomId format", http.StatusBadRequest)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		cbom, err := st.GetCBOMByObjectID(r.Context(), objID)
		if err != nil {
			logging.Logger.Errorw("failed to get cbom by object id", "objectId", objID.String(), "error", err)
			http.Error(w, "failed to retrieve CBOM", http.StatusInternalServerError)
			return
		}
		if cbom == nil {
			http.Error(w, "CBOM not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(cbom)
	}
}

// MakeListEndpointScansHandler returns a handler for GET /api/v1/endpoint/scan/list
// It returns a paginated list of endpoint scans (jobs with metadata.scanType == "endpoint").
func MakeListEndpointScansHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		limit := 50
		offset := 0
		if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
			if n, err := strconv.Atoi(limitStr); err == nil {
				limit = n
			} else {
				logging.Logger.Debugw("invalid limit parameter, using default", "value", limitStr, "err", err)
			}
		}
		if offsetStr := r.URL.Query().Get("offset"); offsetStr != "" {
			if n, err := strconv.Atoi(offsetStr); err == nil {
				offset = n
			} else {
				logging.Logger.Debugw("invalid offset parameter, using default", "value", offsetStr, "err", err)
			}
		}

		// Prefer EndpointScanReport records when available.
		summaries := make([]map[string]any, 0)
		reports, err := st.ListEndpointScanReports(r.Context(), limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list endpoint scan reports", "error", err)
			http.Error(w, "failed to list endpoint scans", http.StatusInternalServerError)
			return
		}
		for _, rep := range reports {
			item := map[string]any{
				"reportId": rep.ID.String(),
				"scanId":   rep.ScanID.String(),
				"endpoint": rep.Endpoint,
				"generatedAt": func() any {
					if rep.Generated.IsZero() {
						return nil
					}
					return rep.Generated.Format(time.RFC3339)
				}(),
			}
			summaries = append(summaries, item)
		}
		if len(summaries) > 0 {
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"scans":  summaries,
				"limit":  limit,
				"offset": offset,
				"count":  len(summaries),
			})
			return
		}

		// Fallback: enumerate ScanJob records and infer endpoint scans as before.
		jobs, err := st.ListScanJobs(r.Context(), limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list scan jobs", "error", err)
			http.Error(w, "failed to list endpoint scans", http.StatusInternalServerError)
			return
		}
		if jobs == nil {
			jobs = []models.ScanJob{}
		}
		// filter for endpoint scans and map to lightweight summary
		for _, j := range jobs {
			isEndpoint := false
			endpoint := ""
			if j.Metadata != nil {
				if stype, ok := j.Metadata["scanType"].(string); ok && strings.ToLower(stype) == "endpoint" {
					isEndpoint = true
				}
				if ep, ok := j.Metadata["endpoint"].(string); ok {
					endpoint = ep
				}
			}
			// Fallback: if job metadata doesn't mark it as an endpoint, try to
			// infer from TLSVulnerability objects stored for the scan (useful for
			// historical records that pre-date metadata persistence).
			if !isEndpoint {
				if vulns, err := st.ListTLSVulnerabilities(r.Context(), j.ID, 1, 0); err == nil && len(vulns) > 0 {
					isEndpoint = true
					if endpoint == "" {
						endpoint = vulns[0].Endpoint
					}
				}
			}
			if !isEndpoint {
				continue
			}
			item := map[string]any{
				"scanId":            j.ID.String(),
				"projectIdentifier": j.ProjectIdentifier,
				"endpoint":          endpoint,
				"status":            j.Status,
				"scanType":          "endpoint",
			}
			if j.StartedAt != nil {
				item["startedAt"] = j.StartedAt.Format(time.RFC3339)
			}
			if j.FinishedAt != nil {
				item["finishedAt"] = j.FinishedAt.Format(time.RFC3339)
			}
			summaries = append(summaries, item)
		}

		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"scans":  summaries,
			"limit":  limit,
			"offset": offset,
			"count":  len(summaries),
		})
	}
}
