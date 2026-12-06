package main

import (
	"net/http"
	"strings"

	apidocs "github.com/mirastacklabs-ai/mirasec/api"
)

// makeSwaggerFileHandler returns an HTTP handler that serves Swagger JSON files
func makeSwaggerFileHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Determine file name from either /swagger/<file> or /api/<file>
		// Accept both for backward compatibility and tests that call the
		// handler directly with /api/openapi.json
		file := strings.TrimPrefix(r.URL.Path, "/swagger/")
		if file == r.URL.Path {
			file = strings.TrimPrefix(r.URL.Path, "/api/")
		}

		switch file {
		case "doc.json":
			// Redirect older swaggo doc.json path to new openapi.json
			http.Redirect(w, r, "/api/openapi.json", http.StatusFound)
			return
		case "openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(apidocs.OpenAPIDocJSON)
		case "openapi.yaml", "openapi.yml":
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write(apidocs.OpenAPIDocYAML)
		default:
			http.NotFound(w, r)
		}
	}
}
