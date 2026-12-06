package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// parseTimeFromMetadata safely parses time from metadata which may be stored as string or time.Time
func parseTimeFromMetadata(v any) time.Time {
	if v == nil {
		return time.Time{}
	}
	// If already time.Time, return it
	if t, ok := v.(time.Time); ok {
		return t
	}
	// If string, parse it
	if s, ok := v.(string); ok {
		if s == "" {
			return time.Time{}
		}
		// Try RFC3339 format (standard JSON time format)
		if ts, err := time.Parse(time.RFC3339, s); err == nil {
			return ts
		}
		// Try RFC3339Nano as fallback
		if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return ts
		}
	}
	return time.Time{}
}

// MakeEndpointCertificatesHandler returns certificate summaries for a scanId
func MakeEndpointCertificatesHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// parse scanId from path (assume router provided path variable `scanId` in r.URL.Path)
		// simple extraction: last path segment
		parts := splitPath(r.URL.Path)
		if len(parts) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing scanId"})
			return
		}
		scanIDStr := parts[len(parts)-2]
		if scanIDStr == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing scanId"})
			return
		}
		scanID, err := uuid.FromString(scanIDStr)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid scanId"})
			return
		}

		assets, err := st.ListCryptoAssets(r.Context(), scanID, 100, 0)
		if err != nil {
			logging.Logger.Errorw("failed to list crypto assets", "scanId", scanIDStr, "error", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "store unavailable"})
			return
		}
		out := []models.CertificateSummary{}
		for _, a := range assets {
			if a.AssetType != "certificate-signature" {
				continue
			}
			// Parse time fields from metadata - support both old and new field names
			notBefore := parseTimeFromMetadata(a.Metadata["validFrom"])
			if notBefore.IsZero() {
				notBefore = parseTimeFromMetadata(a.Metadata["notBefore"]) // backwards compatibility
			}
			notAfter := parseTimeFromMetadata(a.Metadata["validUntil"])
			if notAfter.IsZero() {
				notAfter = parseTimeFromMetadata(a.Metadata["notAfter"]) // backwards compatibility
			}

			// Extract issuer and subject - can be structured DN map or legacy string
			var issuer, subject any
			if issuerMap, ok := a.Metadata["issuer"].(map[string]any); ok {
				issuer = issuerMap
			} else {
				issuer = toString(a.Metadata["issuer"])
			}
			if subjectMap, ok := a.Metadata["subject"].(map[string]any); ok {
				subject = subjectMap
			} else {
				subject = toString(a.Metadata["subject"])
			}

			cs := models.CertificateSummary{
				Issuer:             issuer,
				Subject:            subject,
				NotBefore:          notBefore,
				NotAfter:           notAfter,
				IsSelfSigned:       toBool(a.Metadata["isSelfSigned"]),
				ValidChain:         toBool(a.Metadata["validChain"]),
				Fingerprint:        toString(a.Metadata["fingerprint"]),
				PublicKeyAlgorithm: toString(a.Metadata["publicKeyAlgorithm"]),
				SignatureAlgorithm: toString(a.Metadata["signatureAlgorithm"]),
			}
			out = append(out, cs)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"certificates": out})
	}
}

func splitPath(p string) []string {
	// naive split preserving non-empty parts
	parts := []string{}
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return parts
}

func toString(v any) string {
	if v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}

func toBool(v any) bool {
	if v == nil {
		return false
	}
	b, _ := v.(bool)
	return b
}

// MakeEndpointScanReportHandler returns the aggregated endpoint scan report
// for a given reportId (GET /api/v1/scan/endpoint/{reportId}/report).
// Returns structured fields (certificates, quantumFindings, cryptoAssets, vulnerabilities)
// instead of the raw reportJson blob when available.
func MakeEndpointScanReportHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		parts := splitPath(r.URL.Path)
		if len(parts) == 0 {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing reportId"})
			return
		}
		reportIDStr := parts[len(parts)-2]
		if reportIDStr == "" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "missing reportId"})
			return
		}
		reportID, err := uuid.FromString(reportIDStr)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid reportId"})
			return
		}
		if st == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "store not available"})
			return
		}

		var rep *models.EndpointScanReport
		rep, err = st.GetEndpointScanReport(r.Context(), reportID)
		if err != nil {
			logging.Logger.Errorw("failed to get endpoint scan report", "reportId", reportIDStr, "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to retrieve report"})
			return
		}
		if rep == nil {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "report not found"})
			return
		}

		// Build structured response
		out := map[string]any{
			"reportId":    rep.ID.String(),
			"scanId":      rep.ScanID.String(),
			"endpoint":    rep.Endpoint,
			"generatedAt": rep.Generated.Format(time.RFC3339),
		}

		// Helper to unmarshal raw JSON into an interface{} (nil on error/empty)
		unmarshalRaw := func(data json.RawMessage) any {
			if len(data) == 0 {
				return nil
			}
			var v any
			if err := json.Unmarshal(data, &v); err != nil {
				// fallback: try to unmarshal from string if stored as quoted JSON
				var s string
				if err2 := json.Unmarshal(data, &s); err2 == nil {
					if s == "" {
						return nil
					}
					var v2 any
					if err3 := json.Unmarshal([]byte(s), &v2); err3 == nil {
						return v2
					}
				}
				return nil
			}
			return v
		}

		out["certificates"] = unmarshalRaw(rep.CertificatesJson)
		out["quantumFindings"] = unmarshalRaw(rep.QuantumJson)
		out["cryptoAssets"] = unmarshalRaw(rep.CryptoJson)
		out["vulnerabilities"] = unmarshalRaw(rep.VulnerJson)

		// include per-target breakdown when available
		out["targets"] = unmarshalRaw(rep.TargetsJson)

		// optional query param to filter report to one target (e.g., ?target=1.2.3.4:443)
		if target := r.URL.Query().Get("target"); target != "" {
			// filter targets
			if tarr, ok := out["targets"].([]any); ok {
				filtered := []any{}
				for _, ti := range tarr {
					if tm, ok := ti.(map[string]any); ok {
						if tm["target"] == target {
							filtered = append(filtered, tm)
						}
					}
				}
				out["targets"] = filtered
			}
			// filter top-level crypto assets and vulnerabilities to only that target as well
			if cas, ok := out["cryptoAssets"].([]any); ok {
				f := []any{}
				for _, ci := range cas {
					if cm, ok := ci.(map[string]any); ok {
						if ev, ok := cm["evidence"].([]any); ok && len(ev) > 0 {
							if e0, ok := ev[0].(map[string]any); ok {
								if fstr, ok := e0["file"].(string); ok && fstr == target {
									f = append(f, cm)
								}
							}
						}
					}
				}
				out["cryptoAssets"] = f
			}
			if vs, ok := out["vulnerabilities"].([]any); ok {
				f := []any{}
				for _, vi := range vs {
					if vm, ok := vi.(map[string]any); ok {
						ep := ""
						if e, ok := vm["endpoint"].(string); ok {
							if p, ok := vm["port"].(float64); ok {
								ep = fmt.Sprintf("%s:%d", e, int(p))
							}
						}
						if ep == target {
							f = append(f, vm)
						}
					}
				}
				out["vulnerabilities"] = f
			}
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(out)
	}
}
