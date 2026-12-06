package endpoint

import (
	"crypto/tls"
	"testing"
	"time"
)

func TestCipherRegistry(t *testing.T) {
	list := ListCipherSuites()
	if len(list) == 0 {
		t.Fatalf("expected cipher registry to have entries")
	}
	if _, ok := GetCipherSuiteMeta(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256); !ok {
		t.Fatalf("expected known cipher in registry")
	}
}

func TestTestCipher_SuccessAndFailure(t *testing.T) {
	// Start a TLS server that only allows one TLS1.2 cipher
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		Certificates: []tls.Certificate{generateSelfSignedCert(t)},
	})
	if err != nil {
		t.Fatalf("failed to start TLS server: %v", err)
	}
	defer func() { _ = ln.Close() }()
	// run accept loop in background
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
	// Success case: request same cipher
	supported, detail := TestCipher(addr, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 2*time.Second, "")
	if !supported {
		t.Fatalf("expected cipher to be supported, detail: %s", detail)
	}
	// Failure case: request different cipher
	supported, _ = TestCipher(addr, tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_CBC_SHA, 2*time.Second, "")
	if supported {
		t.Fatalf("expected cipher to be unsupported (or not negotiated), but succeeded")
	}
}
