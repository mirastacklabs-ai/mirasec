package endpoint

import (
	"context"
	"crypto"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestParseOCSPResponse(t *testing.T) {
	// Create a cert and use it as issuer and leaf
	cert := generateSelfSignedCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	issuer := leaf
	// Create OCSP response marking good
	tmpl := ocsp.Response{Status: ocsp.Good, ThisUpdate: time.Now(), NextUpdate: time.Now().Add(24 * time.Hour), SerialNumber: leaf.SerialNumber}
	ocspResp, err := ocsp.CreateResponse(issuer, issuer, tmpl, cert.PrivateKey.(crypto.Signer))
	if err != nil {
		t.Fatalf("create ocsp response: %v", err)
	}
	status, err := ParseOCSPResponse(ocspResp, issuer)
	if err != nil {
		t.Fatalf("ParseOCSPResponse error: %v", err)
	}
	if status != "good" {
		t.Fatalf("expected good, got %s", status)
	}
}

func TestFetchOCSP(t *testing.T) {
	// Create certs
	cert := generateSelfSignedCert(t)
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	issuer := leaf
	// Create OCSP response
	tmpl := ocsp.Response{Status: ocsp.Good, ThisUpdate: time.Now(), NextUpdate: time.Now().Add(24 * time.Hour), SerialNumber: leaf.SerialNumber}
	ocspResp, err := ocsp.CreateResponse(issuer, issuer, tmpl, cert.PrivateKey.(crypto.Signer))
	if err != nil {
		t.Fatalf("create ocsp response: %v", err)
	}
	// Mock OCSP responder
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(ocspResp)
	}))
	defer srv.Close()
	leaf.OCSPServer = []string{srv.URL}
	// Call FetchOCSP
	det := &EndpointDetector{timeout: 2 * time.Second, revocationDial: allowLocalDial}
	res, err := det.FetchOCSP(context.Background(), leaf, issuer)
	if err != nil {
		t.Fatalf("FetchOCSP error: %v", err)
	}
	if !res.Fetched || res.FetchStatus != "good" {
		t.Fatalf("expected fetched good, got %+v", res)
	}
}

func TestCheckCRLDistributionPoints_NoCRL(t *testing.T) {
	cert := generateSelfSignedCert(t)
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	det := &EndpointDetector{timeout: 2 * time.Second}
	res, err := det.CheckCRLDistributionPoints(context.Background(), leaf, nil)
	if err != nil {
		t.Fatalf("CheckCRLDistributionPoints error: %v", err)
	}
	if len(res) != 0 {
		t.Fatalf("expected no CRL results for cert without CRLDistributionPoints, got %+v", res)
	}
}
