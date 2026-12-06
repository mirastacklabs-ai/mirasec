package api

import (
	"encoding/json"
	"net/http"
	"strings"
)

// JSONError is the canonical error response shape used by API endpoints.
type JSONError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// WriteJSONError writes a standard JSON error response with given status code and message.
func WriteJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]JSONError{"error": {Code: status, Message: message}})
}

// MapStoreError maps common store-layer error messages to HTTP status codes.
// This is deliberately conservative: it uses substring matching to determine
// a reasonable HTTP status code when the store returns generic errors. If
// none match, a 500 Internal Server Error is returned.
func MapStoreError(err error) (int, string) {
	if err == nil {
		return http.StatusInternalServerError, "unknown error"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "not found") || strings.Contains(msg, "notexist"):
		return http.StatusNotFound, msg
	case strings.Contains(msg, "required") || strings.Contains(msg, "invalid"):
		return http.StatusBadRequest, msg
	case strings.Contains(msg, "already exists") || strings.Contains(msg, "object already"):
		return http.StatusConflict, msg
	case strings.Contains(msg, "unauthorized") || strings.Contains(msg, "permission"):
		return http.StatusForbidden, msg
	default:
		return http.StatusInternalServerError, msg
	}
}
