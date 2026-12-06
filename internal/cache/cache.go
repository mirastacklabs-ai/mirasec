// Package cache provides the in-memory TTL cache used for endpoint scan results and staged CBOMs.
package cache

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

// StagedCBOM is a CBOM held in the cache until it is persisted.
type StagedCBOM struct {
	CycloneDX         map[string]any `json:"cycloneDx"`
	BomHash           string         `json:"bomHash"`
	GeneratedAt       time.Time      `json:"generatedAt"`
	ProjectIdentifier string         `json:"projectIdentifier"`
	ScanID            string         `json:"scanId"`
	CBOMID            string         `json:"cbomId"`
}

// CacheClient is the cache surface used by the CBOM engine and the endpoint detector.
type CacheClient interface {
	Stage(context.Context, string, StagedCBOM) error
	Release(context.Context, string) error
	StageFileLanguages(context.Context, string, map[string]string) error
	// Endpoint caching helpers
	SetEndpointScan(context.Context, string, EndpointScan) error
	GetEndpointScan(context.Context, string) (EndpointScan, bool, error)
}

// EndpointScan represents cached results for an endpoint scan.
type EndpointScan struct {
	Endpoint     string           `json:"endpoint"`
	Protocols    []string         `json:"protocols,omitempty"`
	CipherSuites []string         `json:"cipherSuites,omitempty"`
	Certificates []map[string]any `json:"certificates,omitempty"`
	GeneratedAt  time.Time        `json:"generatedAt"`
}

// Memory is an in-process LRU cache with a per-entry TTL. It is safe for concurrent use.
type Memory struct {
	lru *expirable.LRU[string, []byte]
}

var _ CacheClient = (*Memory)(nil)

// NewMemory returns a cache holding at most maxEntries entries, each living for ttl.
func NewMemory(ttl time.Duration, maxEntries int) *Memory {
	return &Memory{lru: expirable.NewLRU[string, []byte](maxEntries, nil, ttl)}
}

func keyEndpoint(endpoint string) string { return "endpoint:scan:" + endpoint }
func keyStage(project string) string     { return "cbom:stage:" + project }
func keyFileLang(project string) string  { return "cbom:filelangs:" + project }

func (m *Memory) set(key string, v any) error {
	if m == nil {
		return fmt.Errorf("cache not configured")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal cache value: %w", err)
	}
	m.lru.Add(key, b)
	return nil
}

// SetEndpointScan stores an endpoint scan summary.
func (m *Memory) SetEndpointScan(_ context.Context, endpoint string, payload EndpointScan) error {
	return m.set(keyEndpoint(endpoint), payload)
}

// GetEndpointScan returns a cached endpoint scan; ok is false on a miss or expiry.
func (m *Memory) GetEndpointScan(_ context.Context, endpoint string) (EndpointScan, bool, error) {
	var out EndpointScan
	if m == nil {
		return out, false, fmt.Errorf("cache not configured")
	}
	b, ok := m.lru.Get(keyEndpoint(endpoint))
	if !ok {
		return out, false, nil
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return EndpointScan{}, false, nil
	}
	return out, true, nil
}

// Stage stores a CBOM for a project.
func (m *Memory) Stage(_ context.Context, project string, payload StagedCBOM) error {
	return m.set(keyStage(project), payload)
}

// Release drops a staged CBOM.
func (m *Memory) Release(_ context.Context, project string) error {
	if m == nil {
		return fmt.Errorf("cache not configured")
	}
	m.lru.Remove(keyStage(project))
	return nil
}

// StageFileLanguages stores the per-file language mapping (path to language) for a project.
func (m *Memory) StageFileLanguages(_ context.Context, project string, mapping map[string]string) error {
	if mapping == nil {
		mapping = map[string]string{}
	}
	return m.set(keyFileLang(project), mapping)
}

// getStaged returns the staged CBOM for a project, if present.
func (m *Memory) getStaged(project string) (StagedCBOM, bool) {
	var out StagedCBOM
	b, ok := m.lru.Get(keyStage(project))
	if !ok || json.Unmarshal(b, &out) != nil {
		return StagedCBOM{}, false
	}
	return out, true
}

// getFileLanguages returns the staged file-language mapping for a project, if present.
func (m *Memory) getFileLanguages(project string) (map[string]string, bool) {
	var out map[string]string
	b, ok := m.lru.Get(keyFileLang(project))
	if !ok || json.Unmarshal(b, &out) != nil {
		return nil, false
	}
	return out, true
}
