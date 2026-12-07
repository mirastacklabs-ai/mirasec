package endpoint

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// newLocalTLSServer starts a local TLS 1.3 capable HTTPS server (h2 and http/1.1)
// and returns it together with a cert pool trusting its certificate.
func newLocalTLSServer(t *testing.T) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{NextProtos: []string{"h2", "http/1.1"}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

// The httptest certificate is valid for example.com and 127.0.0.1.
const localServerName = "example.com"

// TestPerformTLSHandshake_Success tests a successful handshake and ALPN negotiation.
func TestPerformTLSHandshake_Success(t *testing.T) {
	srv, pool := newLocalTLSServer(t)
	cfg := ModernTLSConfig(localServerName, []string{"h2", "http/1.1"}, pool, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	result, err := PerformTLSHandshake(ctx, srv.Listener.Addr().String(), cfg, 5*time.Second)
	if err != nil {
		t.Fatalf("Handshake failed: %v", err)
	}
	if result.NegotiatedProtocol != "TLS1.3" {
		t.Errorf("Expected TLS 1.3, got %v", result.NegotiatedProtocol)
	}
	if result.ALPNProtocol != "h2" && result.ALPNProtocol != "http/1.1" {
		t.Errorf("Unexpected ALPN: %v", result.ALPNProtocol)
	}
	if len(result.PeerCertificates) == 0 {
		t.Error("No certificates returned")
	}
}

// TestPerformTLSHandshake_BadHost tests handshake failure when nothing is listening.
func TestPerformTLSHandshake_BadHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close() // nothing listens on addr any more
	cfg := ModernTLSConfig("bad.invalid", nil, nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	_, err = PerformTLSHandshake(ctx, addr, cfg, 3*time.Second)
	if err == nil {
		t.Error("Expected error for unreachable host, got nil")
	}
}

// TestPerformTLSHandshake_ALPNFallback tests ALPN fallback when preferred protocol is not supported.
func TestPerformTLSHandshake_ALPNFallback(t *testing.T) {
	srv, pool := newLocalTLSServer(t)
	cfg := ModernTLSConfig(localServerName, []string{"notarealproto", "http/1.1"}, pool, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	result, err := PerformTLSHandshake(ctx, srv.Listener.Addr().String(), cfg, 5*time.Second)
	if err != nil {
		t.Fatalf("Handshake failed: %v", err)
	}
	if result.ALPNProtocol != "http/1.1" {
		t.Errorf("Expected ALPN fallback to http/1.1, got %v", result.ALPNProtocol)
	}
}

// TestPerformTLSHandshake_Timeout tests handshake timeout handling.
// The peer accepts TCP but never answers the ClientHello, so the handshake can only end by
// timing out. (A 1ns timeout against a live server was flaky on Windows, whose coarse clock
// let a loopback dial and handshake finish within the same tick as the deadline.)
func TestPerformTLSHandshake_Timeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	cfg := ModernTLSConfig(localServerName, nil, x509.NewCertPool(), nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	_, err = PerformTLSHandshake(ctx, ln.Addr().String(), cfg, 100*time.Millisecond)
	if err == nil {
		t.Fatal("Expected timeout error, got nil")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Errorf("Expected a timeout error, got %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("handshake took %v, the 100ms timeout was not applied", d)
	}
}

// TestPerformTLSHandshake_CustomVerify tests custom verification hook (if implemented).
// Note: CustomVerify is not directly supported in ModernTLSConfig signature; this test is a placeholder for future extension.
func TestPerformTLSHandshake_CustomVerify(t *testing.T) {
	t.Skip("CustomVerify hook not implemented in ModernTLSConfig signature; test is a placeholder.")
}
