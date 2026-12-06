package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/networkdiscovery"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// NetworkDiscoveryReportResponse is the response for fetching a report.
type NetworkDiscoveryReportResponse struct {
	ScanID   string                                `json:"scanId"`
	ReportID string                                `json:"reportId"`
	Status   string                                `json:"status"`
	Results  []networkdiscovery.DiscoveredEndpoint `json:"results"`
}

// MakeNetworkDiscoveryListHandler handles GET /api/v1/network_discovery/list
func MakeNetworkDiscoveryListHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}
		// Parse limit and offset from query parameters
		limit := 50
		offset := 0
		if l := r.URL.Query().Get("limit"); l != "" {
			if n, err := parseIntParam(l, 50); err == nil && n > 0 {
				limit = n
			}
		}
		if o := r.URL.Query().Get("offset"); o != "" {
			if n, err := parseIntParam(o, 0); err == nil && n >= 0 {
				offset = n
			}
		}

		reports, err := st.ListNetworkDiscoveryScanReports(r.Context(), limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list reports", "error", err)
			http.Error(w, "failed to list reports: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if reports == nil {
			reports = []string{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"reports": reports})
	}
}

// MakeNetworkDiscoveryReportHandler handles POST /api/v1/network_discovery/report
func MakeNetworkDiscoveryReportHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ReportID string `json:"reportId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			logging.Logger.Debugw("failed to decode report request", "error", err)
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		reportIDStr := strings.TrimSpace(req.ReportID)
		if reportIDStr == "" {
			http.Error(w, "reportId is required", http.StatusBadRequest)
			return
		}
		reportUUID, err := uuid.FromString(reportIDStr)
		if err != nil {
			logging.Logger.Debugw("invalid reportId format", "reportId", reportIDStr, "error", err)
			http.Error(w, "invalid reportId format", http.StatusBadRequest)
			return
		}
		if st == nil {
			http.Error(w, "store not available", http.StatusServiceUnavailable)
			return
		}

		reportStr, err := st.GetNetworkDiscoveryScanReportByReportID(r.Context(), reportUUID)
		if err != nil {
			logging.Logger.Errorw("failed to get report", "reportId", reportIDStr, "error", err)
			http.Error(w, "failed to get report: "+err.Error(), http.StatusInternalServerError)
			return
		}
		if reportStr == "" {
			// Check if this is a race condition - scan might still be processing
			// Try to get the scan job to check its status
			if scanJobs, scanErr := st.ListScanJobs(r.Context(), 100, 0); scanErr == nil {
				for _, job := range scanJobs {
					// Look for a network discovery scan with matching subnet that might generate this report
					if job.Metadata != nil {
						if scanType, ok := job.Metadata["scanType"].(string); ok && scanType == "network-discovery" {
							if job.Status == "running" || job.Status == "queued" {
								logging.Logger.Infow("report not ready yet, scan still processing", "reportId", reportIDStr, "scanId", job.ID.String(), "status", job.Status)
								http.Error(w, fmt.Sprintf("report not ready yet, scan status: %s", job.Status), http.StatusAccepted)
								return
							}
						}
					}
				}
			}
			logging.Logger.Debugw("report not found", "reportId", reportIDStr)
			http.Error(w, "report not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(reportStr))
	}
}

// parseIntParam parses a string parameter as an integer with a default fallback
func parseIntParam(s string, def int) (int, error) {
	if s == "" {
		return def, nil
	}
	var n int
	_, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &n)
	if err != nil {
		return def, err
	}
	return n, nil
}
