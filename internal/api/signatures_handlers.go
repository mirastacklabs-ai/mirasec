package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
)

// MakeCreateSignatureHandler handles POST /api/v1/signatures/codescan
func MakeCreateSignatureHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		var s store.Signature
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			WriteJSONError(w, http.StatusBadRequest, "invalid request")
			return
		}
		if strings.TrimSpace(s.ID) == "" {
			WriteJSONError(w, http.StatusBadRequest, "signature id is required")
			return
		}
		if err := st.CreateSignature(r.Context(), s); err != nil {
			logging.Logger.Errorw("failed to create signature", "id", s.ID, "error", err)
			status, msg := MapStoreError(err)
			WriteJSONError(w, status, msg)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"id": s.ID})
	}
}

// MakeGetSignatureHandler handles GET /api/v1/signatures/codescan/{id}
func MakeGetSignatureHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/signatures/codescan/")
		id = strings.TrimSuffix(id, "/")
		if id == "" {
			WriteJSONError(w, http.StatusBadRequest, "id is required")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		sig, err := st.GetSignature(r.Context(), id)
		if err != nil {
			logging.Logger.Errorw("failed to get signature", "id", id, "error", err)
			status, msg := MapStoreError(err)
			WriteJSONError(w, status, msg)
			return
		}
		if sig == nil {
			WriteJSONError(w, http.StatusNotFound, "signature not found")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(sig)
	}
}

// MakeUpdateSignatureHandler handles PUT /api/v1/signatures/codescan/{id}
func MakeUpdateSignatureHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/signatures/codescan/")
		id = strings.TrimSuffix(id, "/")
		if id == "" {
			WriteJSONError(w, http.StatusBadRequest, "id is required")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		var s store.Signature
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			WriteJSONError(w, http.StatusBadRequest, "invalid request")
			return
		}
		s.ID = id
		if err := st.UpdateSignature(r.Context(), s); err != nil {
			logging.Logger.Errorw("failed to update signature", "id", id, "error", err)
			status, msg := MapStoreError(err)
			WriteJSONError(w, status, msg)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// MakeDeleteSignatureHandler handles DELETE /api/v1/signatures/codescan/{id}
func MakeDeleteSignatureHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/signatures/codescan/")
		id = strings.TrimSuffix(id, "/")
		if id == "" {
			WriteJSONError(w, http.StatusBadRequest, "id is required")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		if err := st.DeleteSignature(r.Context(), id); err != nil {
			logging.Logger.Errorw("failed to delete signature", "id", id, "error", err)
			status, msg := MapStoreError(err)
			WriteJSONError(w, status, msg)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// MakeListSignaturesHandler handles GET /api/v1/signatures/codescan/list
func MakeListSignaturesHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		language := r.URL.Query().Get("language")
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
		sigs, err := st.ListSignatures(r.Context(), language, limit, offset)
		if err != nil {
			logging.Logger.Errorw("failed to list signatures", "error", err)
			http.Error(w, "failed to list signatures", http.StatusInternalServerError)
			return
		}
		if sigs == nil {
			sigs = []store.Signature{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"signatures": sigs, "limit": limit, "offset": offset, "count": len(sigs)})
	}
}

// MakeSearchSignaturesHandler handles GET /api/v1/signatures/codescan/search
func MakeSearchSignaturesHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Support both GET (query params) and POST (JSON body) for search.
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			WriteJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if st == nil {
			WriteJSONError(w, http.StatusServiceUnavailable, "store not available")
			return
		}
		var language, tag string
		limit := 100
		var vector []float32

		if r.Method == http.MethodGet {
			language = r.URL.Query().Get("language")
			tag = r.URL.Query().Get("tag")
			if l := r.URL.Query().Get("limit"); l != "" {
				if n, err := strconv.Atoi(l); err == nil {
					limit = n
				} else {
					logging.Logger.Debugw("invalid limit parameter, using default", "value", l, "err", err)
				}
			}
			// Accept JSON-array in `vector` query parameter, e.g. ?vector=[0.1,0.2]
			if vstr := r.URL.Query().Get("vector"); vstr != "" {
				var tmp []float32
				if err := json.Unmarshal([]byte(vstr), &tmp); err != nil {
					WriteJSONError(w, http.StatusBadRequest, "invalid vector parameter")
					return
				}
				vector = tmp
			}
		} else { // POST
			// Allow POST body with {"language":"..","tag":"..","limit":N, "vector":[..]}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				WriteJSONError(w, http.StatusBadRequest, "unable to read request body")
				return
			}
			var payload struct {
				Language string    `json:"language"`
				Tag      string    `json:"tag"`
				Limit    int       `json:"limit"`
				Vector   []float32 `json:"vector"`
			}
			if err := json.Unmarshal(body, &payload); err != nil {
				WriteJSONError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			language = payload.Language
			tag = payload.Tag
			if payload.Limit > 0 {
				limit = payload.Limit
			}
			vector = payload.Vector
		}

		sigs, err := st.SearchSignatures(r.Context(), language, tag, vector, limit)
		if err != nil {
			logging.Logger.Errorw("failed to search signatures", "error", err)
			WriteJSONError(w, http.StatusInternalServerError, "failed to search signatures")
			return
		}
		if sigs == nil {
			sigs = []store.Signature{}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"signatures": sigs, "limit": limit, "count": len(sigs)})
	}
}
