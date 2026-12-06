package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// MakeListCryptoAssetsHandler handles GET /api/v1/scans/{scanId}/crypto-assets
func MakeListCryptoAssetsHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/scans/")
		idStr = strings.TrimSuffix(idStr, "/")
		// Expect path like /api/v1/scans/{scanId}/crypto-assets
		parts := strings.SplitN(idStr, "/", 3)
		if len(parts) < 2 || parts[1] != "crypto-assets" {
			WriteJSONError(w, http.StatusBadRequest, "invalid path")
			return
		}
		scanId := parts[0]
		if scanId == "" {
			WriteJSONError(w, http.StatusBadRequest, "scanId is required")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		limit := 100
		offset := 0
		if l := r.URL.Query().Get("limit"); l != "" {
			if n, err := strconv.Atoi(l); err == nil {
				limit = n
			} else {
				logging.Logger.Debugw("invalid limit parameter, using default", "value", l, "err", err)
			}
		}
		if o := r.URL.Query().Get("offset"); o != "" {
			if n, err := strconv.Atoi(o); err == nil {
				offset = n
			} else {
				logging.Logger.Debugw("invalid offset parameter, using default", "value", o, "err", err)
			}
		}

		// Parse UUID for scanId
		uid := parseUUIDOrZero(scanId)
		assets, err := st.ListCryptoAssets(r.Context(), uid, limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list crypto assets", "scanId", scanId, "error", err)
			WriteJSONError(w, http.StatusInternalServerError, "failed to list crypto assets")
			return
		}
		if assets == nil {
			assets = []models.CryptoAsset{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"cryptoAssets": assets, "limit": limit, "offset": offset, "count": len(assets)})
	}
}

// MakeListQuantumFindingsHandler handles GET /api/v1/scans/{scanId}/quantum-findings
func MakeListQuantumFindingsHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/scans/")
		idStr = strings.TrimSuffix(idStr, "/")
		// Expect path like /api/v1/scans/{scanId}/quantum-findings
		parts := strings.SplitN(idStr, "/", 3)
		if len(parts) < 2 || parts[1] != "quantum-findings" {
			WriteJSONError(w, http.StatusBadRequest, "invalid path")
			return
		}
		scanId := parts[0]
		if scanId == "" {
			WriteJSONError(w, http.StatusBadRequest, "scanId is required")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		limit := 100
		offset := 0
		if l := r.URL.Query().Get("limit"); l != "" {
			if n, err := strconv.Atoi(l); err == nil {
				limit = n
			} else {
				logging.Logger.Debugw("invalid limit parameter, using default", "value", l, "err", err)
			}
		}
		if o := r.URL.Query().Get("offset"); o != "" {
			if n, err := strconv.Atoi(o); err == nil {
				offset = n
			} else {
				logging.Logger.Debugw("invalid offset parameter, using default", "value", o, "err", err)
			}
		}

		findings, err := st.ListQuantumFindings(r.Context(), parseUUIDOrZero(scanId), limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list quantum findings", "scanId", scanId, "error", err)
			WriteJSONError(w, http.StatusInternalServerError, "failed to list quantum findings")
			return
		}
		if findings == nil {
			findings = []models.QuantumFinding{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"quantumFindings": findings, "limit": limit, "offset": offset, "count": len(findings)})
	}
}

// parseUUIDOrZero is a small helper that returns a uuid string. The store implementations
// typically accept uuid.UUID; tests and implementations already accept parsing at the store
// layer. Here we simply return the string unchanged and rely on the store to validate.
func parseUUIDOrZero(s string) uuid.UUID {
	if s == "" {
		return uuid.Nil
	}
	if u, err := uuid.FromString(s); err == nil {
		return u
	}
	return uuid.Nil
}
