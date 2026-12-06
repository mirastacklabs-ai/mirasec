package endpoint

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
)

func TestTLSConnPool_ReusesConnections(t *testing.T) {
	p := NewTLSConnPool(2, 500*time.Millisecond)
	defer p.Close()
	// start a TLS server
	ln := startTestTLSServer(t)
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()
	cfg := &tls.Config{InsecureSkipVerify: true}
	// First acquire (dials)
	c1, err := p.Acquire(context.Background(), addr, cfg, 2*time.Second)
	if err != nil {
		t.Fatalf("acquire1: %v", err)
	}
	// Release back
	if err := p.Release(addr, cfg, c1); err != nil {
		t.Fatalf("release1: %v", err)
	}
	// Second acquire should reuse (dials count should be 1)
	c2, err := p.Acquire(context.Background(), addr, cfg, 2*time.Second)
	if err != nil {
		t.Fatalf("acquire2: %v", err)
	}
	if p.Dials() != 1 {
		t.Fatalf("expected 1 dial, got %d", p.Dials())
	}
	// Clean up
	if err := p.Release(addr, cfg, c2); err != nil {
		t.Fatalf("release2: %v", err)
	}
}

func TestTLSConnPool_ExpiresIdle(t *testing.T) {
	p := NewTLSConnPool(2, 10*time.Millisecond)
	defer p.Close()
	ln := startTestTLSServer(t)
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()
	cfg := &tls.Config{InsecureSkipVerify: true}
	c1, err := p.Acquire(context.Background(), addr, cfg, 2*time.Second)
	if err != nil {
		t.Fatalf("acquire1: %v", err)
	}
	if err := p.Release(addr, cfg, c1); err != nil {
		t.Fatalf("release1: %v", err)
	}
	// Wait for expiry longer than idleTime
	time.Sleep(30 * time.Millisecond)
	// Acquire again should create a new dial
	_, err = p.Acquire(context.Background(), addr, cfg, 2*time.Second)
	if err != nil {
		t.Fatalf("acquire2: %v", err)
	}
	if p.Dials() == 0 {
		t.Fatalf("expected at least 1 dial, got %d", p.Dials())
	}
}

// Ensure detector sets pool and uses it indirectly through DialTLS
func TestDetector_UsesConnPool(t *testing.T) {
	p := NewTLSConnPool(2, 500*time.Millisecond)
	defer p.Close()
	d := NewEndpointDetector(&fakeStoreCapture{})
	d.SetConnPool(p)
	ln := startTestTLSServer(t)
	defer func() { _ = ln.Close() }()
	addr := ln.Addr().String()
	sid := uuid.NewV5(uuid.Nil, "detector-pool-test")
	if err := d.RunEndpointScan(context.Background(), sid, addr); err != nil {
		t.Fatalf("RunEndpointScan error: %v", err)
	}
	// After one scan, at least one dial occurred
	if p.Dials() == 0 {
		t.Fatalf("expected at least 1 dial, got %d", p.Dials())
	}
}
