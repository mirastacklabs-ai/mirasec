package endpoint

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// allowLocalDial lets a test reach its own httptest server.
func allowLocalDial(ctx context.Context, network, addr string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, addr)
}

func TestBlockedRevocationIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "10.1.2.3", "172.16.0.1",
		"192.168.1.1", "fd00:ec2::254", "0.0.0.0", "::", "100.100.100.200", "::ffff:127.0.0.1", "224.0.0.1",
		"0.0.0.1", "0.255.255.255", "192.0.0.192", "198.18.0.1", "198.19.255.255", "240.0.0.1", "255.255.255.255", "100.64.0.1",
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b:1::1", "64:ff9b:1:ffff::1", "2002::1", "2002:a00:1::1",
		"2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::7f00:1", "::a00:5", "::ffff:10.0.0.1"} {
		if !blockedRevocationIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "93.184.216.34", "2606:4700::1111", "2001:4860:4860::8888", "64:ff9a::1", "198.17.255.255", "198.20.0.1", "1.1.1.1"} {
		if blockedRevocationIP(netip.MustParseAddr(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func leafWith(t *testing.T) *x509.Certificate {
	t.Helper()
	cert := generateSelfSignedCert(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestFetchOCSP_RefusesLoopbackByDefault(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	leaf := leafWith(t)
	leaf.OCSPServer = []string{srv.URL}
	det := &EndpointDetector{timeout: 2 * time.Second}
	res, err := det.FetchOCSP(context.Background(), leaf, leaf)
	if err == nil || res.Fetched {
		t.Fatalf("expected refusal, got %+v err=%v", res, err)
	}
	if !strings.Contains(res.FetchErr, "refused") {
		t.Fatalf("FetchErr should say refused: %q", res.FetchErr)
	}
	if hits.Load() != 0 {
		t.Fatal("server was contacted")
	}
}

func TestCheckCRL_RefusesLoopbackAndNonHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	leaf := leafWith(t)
	leaf.CRLDistributionPoints = []string{srv.URL, "ldap://example.com/crl", "file:///etc/passwd"}
	det := &EndpointDetector{timeout: 2 * time.Second}
	res, err := det.CheckCRLDistributionPoints(context.Background(), leaf, nil)
	if err != nil || len(res) != 3 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	for _, r := range res {
		if r.Fetched || r.FetchErr == "" {
			t.Errorf("%s must not be fetched: %+v", r.URL, r)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("loopback server was contacted")
	}
}

func TestCheckCRL_RedirectCapAndScheme(t *testing.T) {
	var n atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ftp" {
			http.Redirect(w, r, "ftp://example.com/x", http.StatusFound)
			return
		}
		n.Add(1)
		http.Redirect(w, r, srv.URL+"/loop", http.StatusFound)
	}))
	defer srv.Close()
	leaf := leafWith(t)
	leaf.CRLDistributionPoints = []string{srv.URL + "/loop", srv.URL + "/ftp"}
	det := &EndpointDetector{timeout: 2 * time.Second, revocationDial: allowLocalDial}
	res, _ := det.CheckCRLDistributionPoints(context.Background(), leaf, nil)
	if res[0].Fetched || !strings.Contains(res[0].FetchErr, "redirect") {
		t.Fatalf("redirect loop not capped: %+v", res[0])
	}
	if got := n.Load(); got != 3 { // initial + 2 redirects
		t.Fatalf("server hit %d times, want 3", got)
	}
	if res[1].Fetched || !strings.Contains(res[1].FetchErr, "scheme") {
		t.Fatalf("redirect to ftp not refused: %+v", res[1])
	}
}

func TestFetchOCSP_BodyCapped(t *testing.T) {
	cert := generateSelfSignedCert(t)
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	tmpl := ocsp.Response{Status: ocsp.Good, ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour), SerialNumber: leaf.SerialNumber}
	resp, err := ocsp.CreateResponse(leaf, leaf, tmpl, cert.PrivateKey.(crypto.Signer))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(resp) }))
	defer srv.Close()
	leaf.OCSPServer = []string{srv.URL}
	det := &EndpointDetector{timeout: 2 * time.Second, revocationDial: allowLocalDial}

	if res, err := det.FetchOCSP(context.Background(), leaf, leaf); err != nil || !res.Fetched {
		t.Fatalf("uncapped fetch should work: %+v %v", res, err)
	}
	old := maxOCSPBytes
	maxOCSPBytes = 16
	defer func() { maxOCSPBytes = old }()
	if res, _ := det.FetchOCSP(context.Background(), leaf, leaf); res.Fetched {
		t.Fatal("truncated OCSP body must not parse")
	}
}

func TestCheckCRL_BodyCapped(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour)}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(crl) }))
	defer srv.Close()
	leaf := leafWith(t)
	leaf.CRLDistributionPoints = []string{srv.URL}
	det := &EndpointDetector{timeout: 2 * time.Second, revocationDial: allowLocalDial}

	res, _ := det.CheckCRLDistributionPoints(context.Background(), leaf, ca)
	if res[0].FetchErr != "" {
		t.Fatalf("uncapped CRL should parse: %+v", res[0])
	}
	old := maxCRLBytes
	maxCRLBytes = 16
	defer func() { maxCRLBytes = old }()
	res, _ = det.CheckCRLDistributionPoints(context.Background(), leaf, ca)
	if !strings.Contains(res[0].FetchErr, "failed parse CRL") {
		t.Fatalf("truncated CRL must fail to parse: %+v", res[0])
	}
}
