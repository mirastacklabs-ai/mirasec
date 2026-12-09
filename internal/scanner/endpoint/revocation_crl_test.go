package endpoint

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: c, key: key}
}

// crl issues a DER CRL revoking the given serials.
func (ca testCA) crl(t *testing.T, thisUpdate, nextUpdate time.Time, revoked ...int64) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: thisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: thisUpdate, NextUpdate: nextUpdate, RevokedCertificateEntries: entries}, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestVerifyCRL(t *testing.T) {
	now := time.Now()
	ca := newTestCA(t, "ca")
	other := newTestCA(t, "other")
	valid := ca.crl(t, now.Add(-time.Hour), now.Add(time.Hour), 42)

	pemOf := func(typ string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}) }

	rows := []struct {
		name    string
		body    []byte
		issuer  *x509.Certificate
		wantErr string // substring; empty means valid
	}{
		{"valid DER", valid, ca.cert, ""},
		{"valid PEM", pemOf("X509 CRL", valid), ca.cert, ""},
		{"wrong issuer", valid, other.cert, "signature"},
		{"no issuer", valid, nil, "issuer"},
		{"PEM certificate block", pemOf("CERTIFICATE", ca.cert.Raw), ca.cert, "PEM block type"},
		{"PEM private key block", pemOf("PRIVATE KEY", []byte{1, 2, 3}), ca.cert, "PEM block type"},
		{"garbage", []byte("not a crl"), ca.cert, "parse"},
		{"future thisUpdate", ca.crl(t, now.Add(time.Hour), now.Add(2*time.Hour), 42), ca.cert, "future"},
		{"thisUpdate now+4m accepted", ca.crl(t, now.Add(4*time.Minute), now.Add(time.Hour), 42), ca.cert, ""},
		{"thisUpdate now+10m rejected", ca.crl(t, now.Add(10*time.Minute), now.Add(time.Hour), 42), ca.cert, "future"},
		{"nextUpdate now-4m accepted", ca.crl(t, now.Add(-time.Hour), now.Add(-4*time.Minute), 42), ca.cert, ""},
		{"nextUpdate now-10m rejected", ca.crl(t, now.Add(-time.Hour), now.Add(-10*time.Minute), 42), ca.cert, "expired"},
		{"expired nextUpdate", ca.crl(t, now.Add(-2*time.Hour), now.Add(-time.Hour), 42), ca.cert, "expired"},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			crl, err := verifyCRL(r.body, r.issuer, now)
			if r.wantErr == "" {
				if err != nil || crl == nil {
					t.Fatalf("want valid CRL, got %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), r.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, r.wantErr)
			}
		})
	}
}

func crlServer(t *testing.T, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestCheckCRL_VerifiesBeforeTrusting(t *testing.T) {
	now := time.Now()
	ca := newTestCA(t, "ca")
	forger := newTestCA(t, "ca") // same name, different key
	leaf := leafWith(t)
	leaf.SerialNumber = big.NewInt(42)
	det := &EndpointDetector{timeout: 2 * time.Second, revocationDial: allowLocalDial}

	check := func(body []byte, issuer *x509.Certificate) CRLResult {
		l := *leaf
		l.CRLDistributionPoints = []string{crlServer(t, body)}
		res, err := det.CheckCRLDistributionPoints(context.Background(), &l, issuer)
		if err != nil || len(res) != 1 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		return res[0]
	}

	if r := check(ca.crl(t, now.Add(-time.Hour), now.Add(time.Hour), 42), ca.cert); !r.Fetched || !r.Revoked || r.FetchErr != "" {
		t.Fatalf("valid CRL listing the serial: %+v", r)
	}
	if r := check(ca.crl(t, now.Add(-time.Hour), now.Add(time.Hour), 7), ca.cert); !r.Fetched || r.Revoked || r.FetchErr != "" {
		t.Fatalf("valid CRL not listing the serial: %+v", r)
	}
	// a CRL that lists the serial but fails verification is not evidence
	for name, body := range map[string][]byte{
		"forged": forger.crl(t, now.Add(-time.Hour), now.Add(time.Hour), 42),
		"stale":  ca.crl(t, now.Add(-3*time.Hour), now.Add(-2*time.Hour), 42),
		"future": ca.crl(t, now.Add(time.Hour), now.Add(2*time.Hour), 42),
	} {
		if r := check(body, ca.cert); r.Revoked || r.FetchErr == "" {
			t.Errorf("%s CRL must be rejected: %+v", name, r)
		}
	}
	if r := check(ca.crl(t, now.Add(-time.Hour), now.Add(time.Hour), 42), nil); r.Revoked || r.FetchErr == "" {
		t.Errorf("CRL without an issuer must be rejected: %+v", r)
	}
}

// RFC 5280 requires nextUpdate; x509.CreateRevocationList cannot emit a CRL
// without one, so the freshness check is exercised directly.
func TestCheckCRLTimes_ZeroNextUpdate(t *testing.T) {
	now := time.Now()
	err := checkCRLTimes(&x509.RevocationList{ThisUpdate: now.Add(-time.Hour)}, now)
	if err == nil || !strings.Contains(err.Error(), "nextUpdate") {
		t.Fatalf("zero nextUpdate must be rejected, got %v", err)
	}
	if err := checkCRLTimes(&x509.RevocationList{ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}, now); err != nil {
		t.Fatal(err)
	}
}
