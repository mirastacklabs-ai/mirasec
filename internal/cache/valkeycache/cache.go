package valkeycache

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/valkey-io/valkey-go"
	"github.com/valkey-io/valkey-go/valkeycompat"
)

type StagedCBOM struct {
	CycloneDX         map[string]any `json:"cycloneDx"`
	BomHash           string         `json:"bomHash"`
	GeneratedAt       time.Time      `json:"generatedAt"`
	ProjectIdentifier string         `json:"projectIdentifier"`
	ScanID            string         `json:"scanId"`
	CBOMID            string         `json:"cbomId"`
}

type CacheClient interface {
	Stage(context.Context, string, StagedCBOM) error
	Release(context.Context, string) error
	StageFileLanguages(context.Context, string, map[string]string) error
	// Endpoint caching helpers
	SetEndpointScan(context.Context, string, EndpointScan) error
	GetEndpointScan(context.Context, string) (EndpointScan, bool, error)
}

// Small command result interfaces used by cache operations
type setCmd interface{ Err() error }
type getCmd interface {
	Err() error
	Bytes() ([]byte, error)
}

// cacheClient is a minimal surface we require from an underlying valkey client.
// This keeps unit tests small and avoids depending on the entire valkeycompat.Cmdable
// interface in tests.
type cacheClient interface {
	Set(ctx context.Context, key string, value []byte, expiration time.Duration) setCmd
	Get(ctx context.Context, key string) getCmd
	Del(ctx context.Context, key string) setCmd
}

// compatWrapper adapts a full valkeycompat.Cmdable to our minimal cacheClient
// surface used by this package.
type compatWrapper struct{ c valkeycompat.Cmdable }

func (w *compatWrapper) Set(ctx context.Context, key string, value []byte, expiration time.Duration) setCmd {
	return w.c.Set(ctx, key, value, expiration)
}
func (w *compatWrapper) Get(ctx context.Context, key string) getCmd { return w.c.Get(ctx, key) }
func (w *compatWrapper) Del(ctx context.Context, key string) setCmd { return w.c.Del(ctx, key) }

type Cache struct {
	client cacheClient
	native valkey.Client
	ttl    time.Duration
}

func New(client valkeycompat.Cmdable, ttl time.Duration) *Cache {
	if client == nil {
		return nil
	}
	return &Cache{client: &compatWrapper{c: client}, ttl: ttl}
}

// NewWithNative constructs a Cache backed by native valkey.Client which enables
// use of the native DoCache API for reads. This is preferred for performance.
func NewWithNative(native valkey.Client, ttl time.Duration) *Cache {
	if native == nil {
		return nil
	}
	return &Cache{native: native, ttl: ttl}
}

// EndpointScan represents cached results for an endpoint scan.
type EndpointScan struct {
	Endpoint     string           `json:"endpoint"`
	Protocols    []string         `json:"protocols,omitempty"`
	CipherSuites []string         `json:"cipherSuites,omitempty"`
	Certificates []map[string]any `json:"certificates,omitempty"`
	GeneratedAt  time.Time        `json:"generatedAt"`
}

func (c *Cache) keyEndpoint(endpoint string) string {
	return fmt.Sprintf("endpoint:scan:%s", endpoint)
}

// SetEndpointScan stores endpoint scan summary in cache with TTL.
func (c *Cache) SetEndpointScan(ctx context.Context, endpoint string, payload EndpointScan) error {
	if c == nil {
		return fmt.Errorf("cache not configured")
	}
	key := c.keyEndpoint(endpoint)
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal endpoint scan: %w", err)
	}
	expiration := c.ttl
	if expiration < 0 {
		expiration = 0
	}
	return c.client.Set(ctx, key, data, expiration).Err()
}

// GetEndpointScan retrieves an EndpointScan from cache. If not found returns found=false.
func (c *Cache) GetEndpointScan(ctx context.Context, endpoint string) (EndpointScan, bool, error) {
	var out EndpointScan
	if c == nil {
		return out, false, fmt.Errorf("cache not configured")
	}
	key := c.keyEndpoint(endpoint)
	// If native valkey client provided, use DoCache for client-side caching
	if c.native != nil {
		res := c.native.DoCache(ctx, valkey.Cacheable(c.native.B().Get().Key(key).Build()), c.ttl)
		if err := res.Error(); err != nil {
			// treat as cache miss (do not surface transient errors)
			return out, false, nil
		}
		// Try to extract string and unmarshal
		if s, err := res.ToString(); err == nil {
			if err := json.Unmarshal([]byte(s), &out); err == nil {
				return out, true, nil
			}
		}
		return out, false, nil
	}

	// Fallback to compat client
	res := c.client.Get(ctx, key)
	if res.Err() != nil {
		return out, false, nil // treat as cache miss; do not surface transient connection error here
	}
	b, err := res.Bytes()
	if err != nil {
		return out, false, nil
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, false, nil
	}
	return out, true, nil
}

func (c *Cache) Stage(ctx context.Context, project string, payload StagedCBOM) error {
	if c == nil {
		return fmt.Errorf("cache not configured")
	}
	key := c.key(project)
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal staged cbom: %w", err)
	}
	expiration := c.ttl
	if expiration < 0 {
		expiration = 0
	}
	return c.client.Set(ctx, key, data, expiration).Err()
}

func (c *Cache) Release(ctx context.Context, project string) error {
	if c == nil {
		return fmt.Errorf("cache not configured")
	}
	return c.client.Del(ctx, c.key(project)).Err()
}

func (c *Cache) key(project string) string {
	return fmt.Sprintf("cbom:stage:%s", project)
}

// keyFileLang returns a key used to store per-file language mappings for a scan/project.
func (c *Cache) keyFileLang(project string) string {
	return fmt.Sprintf("cbom:filelangs:%s", project)
}

// StageFileLanguages stores the per-file language mapping (path->language) in the cache.
func (c *Cache) StageFileLanguages(ctx context.Context, project string, mapping map[string]string) error {
	if c == nil {
		return fmt.Errorf("cache not configured")
	}
	if mapping == nil {
		mapping = map[string]string{}
	}
	data, err := json.Marshal(mapping)
	if err != nil {
		return fmt.Errorf("marshal file languages: %w", err)
	}
	expiration := c.ttl
	if expiration < 0 {
		expiration = 0
	}
	return c.client.Set(ctx, c.keyFileLang(project), data, expiration).Err()
}
