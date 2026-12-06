package valkeycache

import (
	"context"
	"testing"
	"time"
)

// fake client that captures Set args and returns simple results
type fakeCmdable struct {
	sets map[string]struct {
		value      []byte
		expiration time.Duration
		setAt      time.Time
	}
}

func newFakeCmdable() *fakeCmdable {
	return &fakeCmdable{sets: map[string]struct {
		value      []byte
		expiration time.Duration
		setAt      time.Time
	}{}}
}

// Minimal result types used by cache.go
type fakeResult struct {
	err error
	val []byte
}

func (r *fakeResult) Err() error             { return r.err }
func (r *fakeResult) Bytes() ([]byte, error) { return r.val, nil }

// Methods to satisfy the minimal Cmdable used in cache.go
func (f *fakeCmdable) Set(ctx context.Context, key string, value []byte, expiration time.Duration) setCmd {
	f.sets[key] = struct {
		value      []byte
		expiration time.Duration
		setAt      time.Time
	}{value, expiration, time.Now()}
	return &fakeResult{err: nil}
}
func (f *fakeCmdable) Get(ctx context.Context, key string) getCmd {
	if v, ok := f.sets[key]; ok {
		// Check expiry
		if v.expiration > 0 && time.Now().After(v.setAt.Add(v.expiration)) {
			delete(f.sets, key)
			return &fakeResult{err: ErrNotFound}
		}
		return &fakeResult{err: nil, val: v.value}
	}
	return &fakeResult{err: ErrNotFound}
}
func (f *fakeCmdable) Del(ctx context.Context, key string) setCmd {
	delete(f.sets, key)
	return &fakeResult{err: nil}
}

// ErrNotFound simulates client Get not found
var ErrNotFound = &fakeError{"not found"}

type fakeError struct{ s string }

func (e *fakeError) Error() string { return e.s }

func TestSetEndpointScan_UsesTTL(t *testing.T) {
	fc := newFakeCmdable()
	c := &Cache{client: fc, ttl: 123 * time.Second}
	payload := EndpointScan{Endpoint: "example.com:443"}
	if err := c.SetEndpointScan(context.Background(), "example.com:443", payload); err != nil {
		t.Fatalf("SetEndpointScan error: %v", err)
	}
	key := c.keyEndpoint("example.com:443")
	entry, ok := fc.sets[key]
	if !ok {
		t.Fatalf("key not set in fake client")
	}
	if entry.expiration != 123*time.Second {
		t.Fatalf("expected expiration %v, got %v", 123*time.Second, entry.expiration)
	}
	if time.Since(entry.setAt) < 0 {
		t.Fatalf("expected setAt to be set, got %v", entry.setAt)
	}
}

func TestGetEndpointScan_StoresAndRetrieves(t *testing.T) {
	fc := newFakeCmdable()
	c := &Cache{client: fc, ttl: 10 * time.Second}
	payload := EndpointScan{Endpoint: "example.com:443", Protocols: []string{"TLS1.2"}}
	if err := c.SetEndpointScan(context.Background(), "example.com:443", payload); err != nil {
		t.Fatalf("SetEndpointScan error: %v", err)
	}
	out, ok, err := c.GetEndpointScan(context.Background(), "example.com:443")
	if err != nil {
		t.Fatalf("GetEndpointScan error: %v", err)
	}
	if !ok {
		t.Fatalf("expected found=true")
	}
	if len(out.Protocols) != 1 || out.Protocols[0] != "TLS1.2" {
		t.Fatalf("unexpected payload: %+v", out)
	}
}
