package endpoint

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestExtractAndStoreCertificateSelfSigned(t *testing.T) {
	fake := &fakeStoreCapture{}
	det := &EndpointDetector{store: fake, timeout: 2 * time.Second}
	// Start TLS server with self-signed cert
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{generateSelfSignedCert(t)},
	})
	if err != nil {
		t.Fatalf("failed to start TLS server: %v", err)
	}
	defer func() { _ = ln.Close() }()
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
	ca, err := det.ExtractCertificateChain(addr, "")
	if err != nil {
		t.Fatalf("ExtractCertificateChain failed: %v", err)
	}
	if !ca.IsSelfSigned {
		t.Fatalf("expected self-signed certificate, got: %+v", ca.Leaf.Subject)
	}

	scanID := uuid.NewV5(models.NamespaceUUID, "cert-scan-test")
	if err := det.StoreCertificateAsset(context.Background(), scanID, addr, ca); err != nil {
		t.Fatalf("StoreCertificateAsset failed: %v", err)
	}
	if len(fake.created) == 0 {
		t.Fatalf("expected certificate asset to be stored")
	}
	asset := fake.created[0]
	if asset.AssetType != "certificate-signature" {
		t.Fatalf("unexpected asset type: %s", asset.AssetType)
	}
	if v, ok := asset.Metadata["isSelfSigned"].(bool); !ok || !v {
		t.Fatalf("expected isSelfSigned=true in metadata, got %+v", asset.Metadata)
	}
}
