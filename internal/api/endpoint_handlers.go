package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// EndpointRequester is an interface representing the ability to request an endpoint scan.
// Implemented by *scan.ProcessManager (via RequestEndpointScan).
type EndpointRequester interface {
	RequestEndpointScan(ctx context.Context, endpoint string, sni string, offensive bool, projectIdentifier string) (uuid.UUID, uuid.UUID, error)
}

// MakeEndpointScanHandler returns an HTTP handler that accepts endpoint scan requests.
// It validates the request and queues a scan job with the ProcessManager.
func MakeEndpointScanHandler(pm EndpointRequester, st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req models.EndpointScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			logging.Logger.Warnw("endpoint scan: invalid request body", "error", err)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid request body"})
			return
		}
		if err := validateEndpointRequest(&req); err != nil {
			logging.Logger.Infow("endpoint scan: validation failed", "error", err)
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}

		// request an endpoint scan via ProcessManager
		// Use endpoint as projectIdentifier if not provided
		projectID := req.ProjectIdentifier
		if strings.TrimSpace(projectID) == "" {
			projectID = req.Endpoint
		}
		scanID, reportID, err := pm.RequestEndpointScan(ctxWithRequest(r.Context()), req.Endpoint, req.SNI, req.OffensiveTests, projectID)
		if err != nil {
			logging.Logger.Errorw("failed to request endpoint scan", "error", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to queue scan"})
			return
		}

		resp := models.EndpointScanResponse{ScanID: scanID, ReportID: reportID, Status: "queued", Endpoint: req.Endpoint}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	}
}

// validateEndpointRequest performs basic validation for endpoint scan requests
func validateEndpointRequest(req *models.EndpointScanRequest) error {
	if req == nil || strings.TrimSpace(req.Endpoint) == "" {
		return fmt.Errorf("endpoint is required")
	}
	// allow full URLs or host:port formats
	u := req.Endpoint
	if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
		if _, err := url.ParseRequestURI(u); err != nil {
			return fmt.Errorf("invalid URL: %w", err)
		}
		return nil
	}
	// host:port
	if strings.Contains(u, ":") {
		parts := strings.Split(u, ":")
		if len(parts) < 2 {
			return fmt.Errorf("invalid endpoint format")
		}
		if _, err := strconv.Atoi(parts[len(parts)-1]); err != nil {
			return fmt.Errorf("invalid port: %w", err)
		}
		return nil
	}
	// hostname without port is acceptable (assume default port may be used by detector)
	return nil
}

func ctxWithRequest(ctx context.Context) context.Context {
	// attach context values in future (placeholder)
	return ctx
}
