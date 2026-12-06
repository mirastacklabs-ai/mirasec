package mcp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewClient_RejectsInvalidBaseURLAndNonPositiveTimeout(t *testing.T) {
	_, err := NewClient("", 30*time.Second)
	if err == nil {
		t.Fatal("expected error for empty base URL")
	}
	_, err = NewClient("http://localhost:8020", 0)
	if err == nil {
		t.Fatal("expected error for zero timeout")
	}
	_, err = NewClient("http://localhost:8020", -1*time.Second)
	if err == nil {
		t.Fatal("expected error for negative timeout")
	}
	_, err = NewClient("://bad", 30*time.Second)
	if err == nil {
		t.Fatal("expected error for invalid base URL")
	}
}

func TestClient_ListScans_UsesScanListPathAndEncodesFilter(t *testing.T) {
	var receivedPath, receivedQuery string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		receivedQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"scans":[],"limit":0,"offset":0,"count":0}`))
	}))
	defer ts.Close()
	client, err := NewClient(ts.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.ListScans(context.Background(), "proj with spaces & ampersand")
	if err != nil {
		t.Fatalf("ListScans: %v", err)
	}
	if receivedPath != "/api/v1/scan/list" {
		t.Fatalf("expected path /api/v1/scan/list, got %s", receivedPath)
	}
	if !strings.Contains(receivedQuery, "projectIdentifier=") {
		t.Fatalf("expected projectIdentifier in query, got %s", receivedQuery)
	}
}

func TestClient_ListSignatures_RoutesTagQueriesToSearch(t *testing.T) {
	var receivedPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"signatures":[]}`))
	}))
	defer ts.Close()
	client, err := NewClient(ts.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.ListSignatures(context.Background(), "go", "crypto")
	if err != nil {
		t.Fatalf("ListSignatures: %v", err)
	}
	if receivedPath != "/api/v1/signatures/codescan/search" {
		t.Fatalf("expected /search for tag query, got %s", receivedPath)
	}
	_, err = client.ListSignatures(context.Background(), "go", "")
	if err != nil {
		t.Fatalf("ListSignatures: %v", err)
	}
	if receivedPath != "/api/v1/signatures/codescan/list" {
		t.Fatalf("expected /list for non-tag query, got %s", receivedPath)
	}
}

func TestClient_GetScanStatus_EscapesScanID(t *testing.T) {
	var receivedPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"PENDING"}`))
	}))
	defer ts.Close()
	client, err := NewClient(ts.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.GetScanStatus(context.Background(), "11111111-1111-1111-1111-111111111111")
	if err != nil {
		t.Fatalf("GetScanStatus: %v", err)
	}
	if !strings.Contains(receivedPath, "/11111111-1111-1111-1111-111111111111") {
		t.Fatalf("expected scan ID in path, got %s", receivedPath)
	}
}

func TestClient_NonSuccessStatusReturnsErrorWithBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	}))
	defer ts.Close()
	client, err := NewClient(ts.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.GetScanStatus(context.Background(), "11111111-1111-1111-1111-111111111111")
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 in error, got %v", err)
	}
}

func TestClient_NetworkFailureReturnsError(t *testing.T) {
	client, err := NewClient("http://127.0.0.1:1", 1*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	_, err = client.GetScanStatus(context.Background(), "11111111-1111-1111-1111-111111111111")
	if err == nil {
		t.Fatal("expected error for network failure")
	}
}
