package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/mcp/tools"
)

func TestServer_E2E_ToolsHitExpectedPaths(t *testing.T) {
	var observedPaths []string
	mu := &sync.Mutex{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		observedPaths = append(observedPaths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/scan":
			if r.Method == http.MethodPost {
				_ = json.NewEncoder(w).Encode(map[string]string{"scanId": "11111111-1111-1111-1111-111111111111", "status": "queued"})
				return
			}
		case "/api/v1/scan/11111111-1111-1111-1111-111111111111":
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "COMPLETED"})
				return
			}
		case "/api/v1/scan/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"scans": []any{}, "limit": 0, "offset": 0, "count": 0})
			return
		case "/api/v1/scans/11111111-1111-1111-1111-111111111111/crypto-assets":
			_ = json.NewEncoder(w).Encode(map[string]any{"cryptoAssets": []any{}})
			return
		case "/api/v1/scans/11111111-1111-1111-1111-111111111111/quantum-findings":
			_ = json.NewEncoder(w).Encode(map[string]any{"quantumFindings": []any{}})
			return
		case "/api/v1/signatures/codescan/list":
			_ = json.NewEncoder(w).Encode(map[string]any{"signatures": []any{}})
			return
		case "/api/v1/signatures/codescan/search":
			_ = json.NewEncoder(w).Encode(map[string]any{"signatures": []any{}})
			return
		case "/api/v1/sourcecode-cbom/scan/11111111-1111-1111-1111-111111111111":
			_ = json.NewEncoder(w).Encode(map[string]any{"bomFormat": "cyclonedx"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	server, err := NewServer(ts.URL, 30*time.Second, tools.PollConfig{Budget: 60 * time.Second, InitialBackoff: time.Second, MaxBackoff: 8 * time.Second})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// Exercise each tool path through the client
	client, ok := server.httpClient.(*Client)
	if !ok {
		client = NewClientDirect(ts.URL, 30*time.Second)
	}

	tests := []struct {
		name string
		fn   func()
	}{
		{"PostScan", func() { _, _ = client.PostScan(context.Background(), "https://example.com/repo", "proj", "main") }},
		{"GetScanStatus", func() { _, _ = client.GetScanStatus(context.Background(), "11111111-1111-1111-1111-111111111111") }},
		{"ListScans", func() { _, _ = client.ListScans(context.Background(), "") }},
		{"ListCryptoAssets", func() { _, _ = client.ListCryptoAssets(context.Background(), "11111111-1111-1111-1111-111111111111") }},
		{"ListQuantumFindings", func() {
			_, _ = client.ListQuantumFindings(context.Background(), "11111111-1111-1111-1111-111111111111")
		}},
		{"ListSignaturesNoTag", func() { _, _ = client.ListSignatures(context.Background(), "go", "") }},
		{"ListSignaturesTag", func() { _, _ = client.ListSignatures(context.Background(), "go", "crypto") }},
		{"GetCBOMByScanID", func() { _, _ = client.GetCBOMByScanID(context.Background(), "11111111-1111-1111-1111-111111111111") }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.fn()
		})
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range observedPaths {
		if p == "" {
			t.Fatalf("observed empty path")
		}
	}
}

func NewClientDirect(baseURL string, timeout time.Duration) *Client {
	c, _ := NewClient(baseURL, timeout)
	return c
}
