package endpoint

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestEnumerateAndStoreCiphers(t *testing.T) {
	fake := &fakeStoreCapture{}
	det := &EndpointDetector{store: fake}
	// Start TLS server that supports both a PFS and non-PFS cipher and prefers non-PFS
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
	scanID := uuid.NewV5(models.NamespaceUUID, "cipher-scan-test")
	supported, err := det.EnumerateAndStoreCiphers(context.Background(), scanID, addr, tls.VersionTLS12, 2*time.Second, "")
	if err != nil {
		t.Fatalf("EnumerateAndStoreCiphers failed: %v", err)
	}
	if len(supported) == 0 {
		t.Fatalf("expected supported ciphers, got none")
	}
	if len(fake.created) == 0 {
		t.Fatalf("expected created cipher assets, got none")
	}
	// Find if any asset had quantum_vulnerable true (non-PFS supported should be flagged)
	foundQ := false
	for _, a := range fake.created {
		if v, ok := a.Metadata["quantum_vulnerable"].(bool); ok && v {
			foundQ = true
		}
	}
	if !foundQ {
		t.Fatalf("expected at least one quantum_vulnerable cipher asset when non-PFS supported")
	}
}
