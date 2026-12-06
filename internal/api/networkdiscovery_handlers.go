package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/engine/networkdiscovery"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/queue/valkey"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// NetworkDiscoveryScanRequest is the payload for submitting a network discovery scan.
type NetworkDiscoveryScanRequest struct {
	Subnet      string                       `json:"subnet"`
	ScanOptions networkdiscovery.ScanOptions `json:"scanOptions"`
	RequestedBy string                       `json:"requestedBy,omitempty"`
}

// NetworkDiscoveryScanResponse is the response for a scan submission.
type NetworkDiscoveryScanResponse struct {
	ScanID   string `json:"scanId"`
	ReportID string `json:"reportId"`
	Status   string `json:"status"`
}

// NetworkDiscoveryReportResponse is the response for fetching a report.
type NetworkDiscoveryReportResponse struct {
	ScanID   string                                `json:"scanId"`
	ReportID string                                `json:"reportId"`
	Status   string                                `json:"status"`
	Results  []networkdiscovery.DiscoveredEndpoint `json:"results"`
}

// MakeNetworkDiscoveryScanHandler handles POST /api/v1/network_discovery/scan
// It validates the subnet CIDR, enqueues a network discovery job into Valkey,
// and persists an initial ScanJob record. The heavy scan work is performed by a
// background worker which claims jobs from Valkey.
func MakeNetworkDiscoveryScanHandler(st store.Store, q valkey.QueueClient) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "method not allowed"})
			return
		}
		var req NetworkDiscoveryScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			logging.Logger.Debugw("failed to decode request", "error", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid request"})
			return
		}
		subnet := strings.TrimSpace(req.Subnet)
		if subnet == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "subnet is required"})
			return
		}

		// Validate subnet is a valid CIDR
		if _, _, err := net.ParseCIDR(subnet); err != nil {
			logging.Logger.Debugw("invalid CIDR", "subnet", subnet, "error", err)
			http.Error(w, fmt.Sprintf("invalid subnet CIDR: %v", err), http.StatusBadRequest)
			return
		}

		// Set default timeout if not specified (server enforces a 2 minute max)
		if req.ScanOptions.TimeoutSeconds <= 0 {
			req.ScanOptions.TimeoutSeconds = 120 // 2 minutes default
		}
		// Default per-port idle timeout (host-timeout) to 3 seconds when unset
		if req.ScanOptions.PortIdleTimeoutSeconds <= 0 {
			req.ScanOptions.PortIdleTimeoutSeconds = 3
		}
		// Enforce a hard maximum total scan duration to keep runs short.
		if req.ScanOptions.TimeoutSeconds > 120 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "timeoutSeconds cannot exceed 120 seconds; submit smaller subnets or reduce the port range to fit within the time limit"})
			return
		}

		// Derive deterministic UUIDv5 values for scan and report based on
		// submission parameters. Exclude volatile timestamps so repeated
		// submissions with the same parameters produce identical IDs.
		scanSeed := fmt.Sprintf("network-discovery:scan:%s:%s:%s", subnet, req.ScanOptions.Ports, req.RequestedBy)
		scanID := uuid.Must(uuid.NewV5(models.NamespaceUUID, scanSeed), nil)
		reportSeed := fmt.Sprintf("network-discovery:report:%s:%s:%s:%s", subnet, req.ScanOptions.Ports, req.RequestedBy, scanID.String())
		reportID := uuid.Must(uuid.NewV5(models.NamespaceUUID, reportSeed), nil)

		// create initial ScanJob record (queued)
		submittedAt := time.Now().UTC().Format(time.RFC3339Nano)

		job := models.ScanJob{
			ID:                scanID,
			GitURL:            "",
			ProjectIdentifier: "network-discovery",
			Branch:            "",
			Revision:          "",
			Status:            "queued",
			RequestedBy:       req.RequestedBy,
			CreatedAt:         time.Now().UTC(),
			Metadata: map[string]any{
				"subnet":      subnet,
				"scanOptions": req.ScanOptions,
				"scanType":    "network-discovery",
				"reportId":    reportID.String(),
				"submittedAt": submittedAt,
			},
		}
		if st == nil {
			logging.Logger.Warn("store not available for network discovery scan")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "store not available"})
			return
		}
		if err := st.CreateScanJob(r.Context(), job); err != nil {
			logging.Logger.Errorw("failed to persist scan job", "scanId", scanID.String(), "error", err)
			w.Header().Set("Content-Type", "application/json")
			// propagate store error details but keep a simple JSON shape
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "failed to persist scan job", "details": err.Error()})
			return
		}
		// enqueue job(s) into Valkey
		if q == nil {
			logging.Logger.Warn("queue not available for network discovery scan")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "queue not available"})
			return
		}
		// If the provided subnet is a CIDR, partition into chunks to avoid
		// scheduling huge numbers of individual IP targets. Use a sensible
		// default chunk prefix (/24) for large networks.
		chunkPrefix := 24
		chunks := []string{subnet}
		if _, ipNet, err := net.ParseCIDR(subnet); err == nil && ipNet != nil {
			// Only partition when the base prefix is smaller than our chunk
			// prefix (e.g., /16 -> many /24 chunks). Protect against insane
			// expansion by capping the number of chunks.
			if ones, _ := ipNet.Mask.Size(); ones < chunkPrefix {
				if subnets, serr := networkdiscovery.SplitCIDR(ipNet, chunkPrefix); serr == nil {
					maxChunks := 1024
					if len(subnets) > maxChunks {
						logging.Logger.Warnw("CIDR would expand to too many chunks; enqueueing single job", "subnet", subnet, "chunks", len(subnets))
					} else {
						chunks = make([]string, 0, len(subnets))
						for _, sn := range subnets {
							chunks = append(chunks, sn.String())
						}
					}
				} else {
					logging.Logger.Warnw("failed to split CIDR; falling back to single chunk", "subnet", subnet, "err", serr)
				}
			}
		}

		var enqueueErr error
		for _, chunk := range chunks {
			jm := valkey.JobMessage{
				ScanID:            scanID.String(),
				RequestedBy:       req.RequestedBy,
				ProjectIdentifier: "network-discovery",
				Metadata: map[string]any{
					"chunkCIDR":   chunk,
					"subnet":      subnet,
					"scanOptions": req.ScanOptions,
					"scanType":    "network-discovery",
					"reportId":    reportID.String(),
					"submittedAt": submittedAt,
				},
			}
			if err := q.Enqueue(r.Context(), jm); err != nil {
				logging.Logger.Errorw("failed to enqueue chunk job", "scanId", scanID.String(), "chunk", chunk, "error", err)
				enqueueErr = err
				break
			}
		}
		if enqueueErr != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "failed to enqueue job", "details": enqueueErr.Error()})
			return
		}
		// respond with queued status and deterministic reportId derived from submission
		resp := NetworkDiscoveryScanResponse{
			ScanID:   scanID.String(),
			ReportID: reportID.String(),
			Status:   "queued",
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(resp)
	}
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
