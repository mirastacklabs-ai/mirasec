package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	apidocs "github.com/mirastacklabs-ai/mirasec/api"
	httpSwagger "github.com/swaggo/http-swagger"
)

func TestSwaggerUIHandler(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/swagger/", httpSwagger.Handler(httpSwagger.URL("/api/openapi.json")))
	mux.HandleFunc("GET /swagger/*", makeSwaggerFileHandler())

	req := httptest.NewRequest("GET", "/swagger/index.html", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	resp := rr.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "/api/openapi.json") && !strings.Contains(body, "\\/swagger\\/openapi.json") && !strings.Contains(body, "openapi.json") {
		t.Fatalf("Swagger UI not configured to load /api/openapi.json; body=%s", body)
	}
	if strings.Contains(body, "https://cdnjs.cloudflare.com") || strings.Contains(body, "//cdnjs.cloudflare") {
		t.Fatalf("Swagger UI still references external CDN; body=%s", body)
	}
}

func TestSwaggerFileHandlerOpenAPIJSON(t *testing.T) {
	req := httptest.NewRequest("GET", "/api/openapi.json", nil)
	rr := httptest.NewRecorder()
	handler := makeSwaggerFileHandler()
	handler(rr, req)
	resp := rr.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}
	// compare minimal prefix to avoid large equality checks
	got := rr.Body.String()
	wantPrefix := string(apidocs.OpenAPIDocJSON[:50])
	if len(got) < len(wantPrefix) || got[:len(wantPrefix)] != wantPrefix {
		t.Fatalf("openapi.json content mismatch (prefix check)")
	}
}

func TestSwaggerFileHandlerOpenAPIYAML(t *testing.T) {
	req := httptest.NewRequest("GET", "/swagger/openapi.yaml", nil)
	rr := httptest.NewRecorder()
	handler := makeSwaggerFileHandler()
	handler(rr, req)
	resp := rr.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}
	// ensure it returns something that includes "openapi:"
	got := rr.Body.String()
	if !strings.Contains(got, "openapi:") {
		t.Fatalf("openapi.yaml seemed incorrect; does not include 'openapi:'")
	}
}

func TestRootRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/swagger/index.html", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})

	req := httptest.NewRequest("GET", "/", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	resp := rr.Result()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected redirect for /, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Location") != "/swagger/index.html" {
		t.Fatalf("unexpected redirect Location: %v", resp.Header.Get("Location"))
	}
}

func TestAPIOpenAPIRoutes(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("/swagger/", httpSwagger.Handler(httpSwagger.URL("/api/openapi.json")))
	mux.HandleFunc("GET /swagger/*", makeSwaggerFileHandler())
	mux.HandleFunc("/api/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(apidocs.OpenAPIDocJSON)
	})
	mux.HandleFunc("/api/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(apidocs.OpenAPIDocYAML)
	})

	// check JSON
	req := httptest.NewRequest("GET", "/api/openapi.json", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	resp := rr.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}
	got := rr.Body.String()
	wantPrefix := string(apidocs.OpenAPIDocJSON[:50])
	if len(got) < len(wantPrefix) || got[:len(wantPrefix)] != wantPrefix {
		t.Fatalf("openapi.json content mismatch (prefix check)")
	}

	// check YAML
	req2 := httptest.NewRequest("GET", "/api/openapi.yaml", nil)
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	resp2 := rr2.Result()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status: %d", resp2.StatusCode)
	}
	if !strings.Contains(rr2.Body.String(), "openapi:") {
		t.Fatalf("openapi.yaml seemed incorrect; does not include 'openapi:'")
	}
}

// End of file
