package endpoint

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/cache/valkeycache"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// fakeCache implements valkeycache.CacheClient for tests.
type fakeCache struct {
	mu    sync.RWMutex
	store map[string]valkeycache.EndpointScan
}

func newFakeCache() *fakeCache { return &fakeCache{store: map[string]valkeycache.EndpointScan{}} }

func (f *fakeCache) Stage(ctx context.Context, s string, v valkeycache.StagedCBOM) error { return nil }
func (f *fakeCache) Release(ctx context.Context, s string) error                         { return nil }
func (f *fakeCache) StageFileLanguages(ctx context.Context, s string, m map[string]string) error {
	return nil
}
func (f *fakeCache) SetEndpointScan(ctx context.Context, endpoint string, payload valkeycache.EndpointScan) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.store[endpoint] = payload
	return nil
}
func (f *fakeCache) GetEndpointScan(ctx context.Context, endpoint string) (valkeycache.EndpointScan, bool, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	v, ok := f.store[endpoint]
	return v, ok, nil
}

func TestRunEndpointScan_UsesCache(t *testing.T) {
	fake := &fakeStoreCapture{}
	d := NewEndpointDetector(fake)
	fc := newFakeCache()
	// preload cache for endpoint
	fc.SetEndpointScan(context.Background(), "example.com:443", valkeycache.EndpointScan{
		Endpoint:     "example.com:443",
		Protocols:    []string{"TLS1.2"},
		CipherSuites: []string{"TLS_RSA_WITH_AES_128_CBC_SHA"},
		Certificates: []map[string]any{{"algorithm": "rsa", "keySize": 2048, "subject": "CN=example.com"}},
		GeneratedAt:  time.Now().UTC(),
	})
	d.SetCache(fc)
	scanID := uuid.NewV5(models.NamespaceUUID, "cache-scan-test")
	if err := d.RunEndpointScan(context.Background(), scanID, "example.com:443"); err != nil {
		t.Fatalf("RunEndpointScan error: %v", err)
	}
	// check fake store got protocol and cipher and certificate assets
	foundProtocol := false
	foundCipher := false
	foundCert := false
	for _, a := range fake.created {
		if a.AssetType == "tls-protocol" {
			foundProtocol = true
		}
		if a.AssetType == "cipher-suite" {
			foundCipher = true
		}
		if a.AssetType == "certificate-signature" {
			foundCert = true
		}
	}
	if !foundProtocol || !foundCipher || !foundCert {
		t.Fatalf("expected protocol, cipher and certificate assets to be persisted for cached scan; got protocol=%v cipher=%v cert=%v", foundProtocol, foundCipher, foundCert)
	}
}

func startTestTLSServer(t *testing.T) net.Listener {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Certificates: []tls.Certificate{generateSelfSignedCert(t)},
	})
	if err != nil {
		t.Fatalf("failed to start tls server: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if tc, ok := c.(*tls.Conn); ok {
				_ = tc.Handshake()
			}
			_ = c.Close()
		}
	}()
	return ln
}

func TestRunEndpointScan_ConcurrentPopulate(t *testing.T) {
	fake := &fakeStoreCapture{}
	d := NewEndpointDetector(fake)
	fc := newFakeCache()
	d.SetCache(fc)
	// start a TLS server supporting both ciphers to exercise detection
	ln := startTestTLSServer(t)
	defer ln.Close()
	addr := ln.Addr().String()
	scanID := uuid.NewV5(models.NamespaceUUID, "cache-populate-concurrent-test")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = d.RunEndpointScan(context.Background(), scanID, addr)
	}()
	go func() {
		defer wg.Done()
		_ = d.RunEndpointScan(context.Background(), scanID, addr)
	}()
	wg.Wait()
	// ensure cache now has an entry for normalized addr
	norm, _ := NormalizeEndpoint(addr)
	if _, ok, _ := fc.GetEndpointScan(context.Background(), norm); !ok {
		t.Fatalf("expected cache to be populated for %s (normalized %s)", addr, norm)
	}
}
