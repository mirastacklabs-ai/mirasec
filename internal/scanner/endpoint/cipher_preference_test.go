package endpoint

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestDeterminePFSPreference(t *testing.T) {
	// Server with both a non-PFS and a PFS cipher available
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:               tls.VersionTLS12,
		MaxVersion:               tls.VersionTLS12,
		CipherSuites:             []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		PreferServerCipherSuites: true,
		Certificates:             []tls.Certificate{generateSelfSignedCert(t)},
	})
	if err != nil {
		t.Fatalf("failed to start TLS server: %v", err)
	}
	defer ln.Close()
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

	addr := ln.Addr().String()
	candidates := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA}
	neg, pfs, err := DeterminePFSPreference(addr, tls.VersionTLS12, candidates, 2*time.Second, "")
	if err != nil {
		t.Fatalf("DeterminePFSPreference error: %v", err)
	}
	// Ensure returned pfs matches metadata for the negotiated cipher
	meta, ok := GetCipherSuiteMeta(neg)
	if !ok {
		t.Fatalf("unknown negotiated cipher: 0x%x", neg)
	}
	if pfs != meta.PFS {
		t.Fatalf("pfs mismatch: DeterminePFSPreference returned %v but meta.PFS=%v", pfs, meta.PFS)
	}
}

func TestDeterminePFSPreference_PFSPreferred(t *testing.T) {
	// Server preferring PFS cipher (ECDHE)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		Certificates: []tls.Certificate{generateSelfSignedCert(t)},
	})
	if err != nil {
		t.Fatalf("failed to start TLS server: %v", err)
	}
	defer ln.Close()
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

	addr := ln.Addr().String()
	candidates := []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	neg, pfs, err := DeterminePFSPreference(addr, tls.VersionTLS12, candidates, 2*time.Second, "")
	if err != nil {
		t.Fatalf("DeterminePFSPreference error: %v", err)
	}
	if !pfs {
		t.Fatalf("expected server to prefer PFS cipher, but did not (neg: 0x%x)", neg)
	}
}
