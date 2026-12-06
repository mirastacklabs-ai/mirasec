package endpoint

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/crypto/ocsp"
)

const (
	revocationTimeout  = 10 * time.Second
	revocationRedirect = 2
)

// Body caps; variables so tests can lower them.
var (
	maxCRLBytes  int64 = 10 << 20 // 10 MiB
	maxOCSPBytes int64 = 1 << 20  // 1 MiB
)

// cgnatPrefix is the carrier-grade NAT range (some clouds expose metadata here).
var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// blockedRevocationIP reports whether ip is a destination revocation fetches
// must never reach: loopback, link-local (incl. cloud metadata 169.254.169.254),
// private (RFC1918, ULA), CGNAT, unspecified or multicast addresses.
func blockedRevocationIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() || cgnatPrefix.Contains(ip)
}

// guardDialControl runs after DNS resolution, on the concrete IP being dialled,
// so a hostname that resolves (or redirects) to an internal address is refused.
func guardDialControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || blockedRevocationIP(ip) {
		return fmt.Errorf("revocation fetch to %s refused: internal or non-routable address", host)
	}
	return nil
}

// revocationClient returns the HTTP client for CRL/OCSP fetches: http/https only,
// 10 s timeout, at most 2 redirects, dialling only public addresses. Tests may
// inject d.revocationDial to reach a local server.
func (d *EndpointDetector) revocationClient() *http.Client {
	dial := d.revocationDial
	if dial == nil {
		dial = (&net.Dialer{Timeout: revocationTimeout, Control: guardDialControl}).DialContext
	}
	return &http.Client{
		Timeout:   revocationTimeout,
		Transport: &http.Transport{Proxy: nil, DialContext: dial, DisableKeepAlives: true},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > revocationRedirect {
				return errors.New("too many redirects")
			}
			return checkRevocationScheme(req.URL.Scheme)
		},
	}
}

func checkRevocationScheme(scheme string) error {
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported revocation URL scheme %q", scheme)
	}
	return nil
}

// OCSPResult holds OCSP check results
type OCSPResult struct {
	Stapled       bool
	StapledStatus string
	StapledErr    string
	Fetched       bool
	FetchStatus   string
	FetchURL      string
	FetchErr      string
}

// CRLResult holds CRL check results
type CRLResult struct {
	URL      string
	Fetched  bool
	Revoked  bool
	Detail   string
	FetchErr string
}

// CheckOCSPStapling checks whether the TLS server provides a stapled OCSP response
// If present, it will attempt to parse and return the status (GOOD/REVOKED/UNKNOWN).
func (d *EndpointDetector) CheckOCSPStapling(endpoint string) (*OCSPResult, error) {
	cfg := ModernTLSConfig("", nil, nil, nil)
	cfg.InsecureSkipVerify = true
	handshakeRes, err := PerformTLSHandshake(context.Background(), endpoint, cfg, d.timeout)
	if err != nil {
		return nil, err
	}
	if handshakeRes.Conn != nil {
		defer func() { _ = handshakeRes.Conn.Close() }()
	}
	state := handshakeRes.Conn.ConnectionState()
	ocspRes := &OCSPResult{}
	if len(state.OCSPResponse) > 0 {
		ocspRes.Stapled = true
		// try parse with issuer if available
		var issuer *x509.Certificate
		if len(state.PeerCertificates) > 1 {
			issuer = state.PeerCertificates[1]
		}
		status, err := ParseOCSPResponse(state.OCSPResponse, issuer)
		if err != nil {
			ocspRes.StapledErr = err.Error()
			return ocspRes, nil
		}
		ocspRes.StapledStatus = status
	}
	return ocspRes, nil
}

// ParseOCSPResponse parses an OCSP response and returns a status string.
func ParseOCSPResponse(respBytes []byte, issuer *x509.Certificate) (string, error) {
	ocspResp, err := ocsp.ParseResponse(respBytes, issuer)
	if err != nil {
		return "", err
	}
	switch ocspResp.Status {
	case ocsp.Good:
		return "good", nil
	case ocsp.Revoked:
		return "revoked", nil
	default:
		return "unknown", nil
	}
}

// FetchOCSP dispatches an OCSP request to the leaf's OCSP servers and returns the parsed response and URL used.
func (d *EndpointDetector) FetchOCSP(ctx context.Context, leaf *x509.Certificate, issuer *x509.Certificate) (*OCSPResult, error) {
	res := &OCSPResult{}
	if len(leaf.OCSPServer) == 0 {
		return res, errors.New("no OCSP servers in certificate")
	}
	for _, url := range leaf.OCSPServer {
		res.FetchURL = url
		req, err := ocsp.CreateRequest(leaf, issuer, nil)
		if err != nil {
			res.FetchErr = err.Error()
			continue
		}
		if err := checkRevocationScheme(schemeOf(url)); err != nil {
			res.FetchErr = err.Error()
			continue
		}
		client := d.revocationClient()
		httpReq, err := http.NewRequestWithContext(ctx, "POST", url, io.NopCloser(bytesReader(req)))
		if err != nil {
			res.FetchErr = err.Error()
			continue
		}
		httpReq.Header.Set("Content-Type", "application/ocsp-request")
		httpReq.Header.Set("Accept", "application/ocsp-response")
		resp, err := client.Do(httpReq)
		if err != nil {
			res.FetchErr = err.Error()
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxOCSPBytes))
		_ = resp.Body.Close()
		if err != nil {
			res.FetchErr = err.Error()
			continue
		}
		ocspResp, err := ocsp.ParseResponse(body, issuer)
		if err != nil {
			res.FetchErr = err.Error()
			continue
		}
		res.Fetched = true
		switch ocspResp.Status {
		case ocsp.Good:
			res.FetchStatus = "good"
		case ocsp.Revoked:
			res.FetchStatus = "revoked"
		default:
			res.FetchStatus = "unknown"
		}
		return res, nil
	}
	return res, errors.New("none of OCSP servers returned a valid response")
}

func schemeOf(raw string) string {
	u, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return ""
	}
	return u.URL.Scheme
}

// bytesReader helper
func bytesReader(b []byte) *readerCloser { return &readerCloser{r: io.NopCloser(bytes.NewReader(b))} }

// readerCloser wraps an io.ReadCloser that is also an io.Reader
type readerCloser struct{ r io.ReadCloser }

func (rc *readerCloser) Read(p []byte) (int, error) { return rc.r.Read(p) }
func (rc *readerCloser) Close() error               { return rc.r.Close() }

// CheckCRLDistributionPoints fetches CRLs from distribution points and checks revocation list for the leaf serial
func (d *EndpointDetector) CheckCRLDistributionPoints(ctx context.Context, leaf *x509.Certificate) ([]CRLResult, error) {
	results := []CRLResult{}
	if len(leaf.CRLDistributionPoints) == 0 {
		return results, nil
	}
	client := d.revocationClient()
	for _, url := range leaf.CRLDistributionPoints {
		r := CRLResult{URL: url}
		var resp *http.Response
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err == nil {
			err = checkRevocationScheme(httpReq.URL.Scheme)
		}
		if err == nil {
			resp, err = client.Do(httpReq)
		}
		if err != nil {
			r.FetchErr = err.Error()
			results = append(results, r)
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLBytes))
		_ = resp.Body.Close()
		if err != nil {
			r.FetchErr = err.Error()
			results = append(results, r)
			continue
		}
		r.Fetched = true
		// Attempt parse as CRL
		crl, err := x509.ParseRevocationList(body)
		if err != nil {
			// if PEM, try to decode
			if pemBlock, _ := pem.Decode(body); pemBlock != nil {
				crl, err = x509.ParseRevocationList(pemBlock.Bytes)
			}
		}
		if err != nil {
			r.FetchErr = fmt.Sprintf("failed parse CRL: %v", err)
			results = append(results, r)
			continue
		}
		// check revoked list
		for _, rc := range crl.RevokedCertificateEntries {
			if leaf.SerialNumber.Cmp(rc.SerialNumber) == 0 {
				r.Revoked = true
				r.Detail = fmt.Sprintf("revoked on %v", rc.RevocationTime)
				break
			}
		}
		results = append(results, r)
	}
	return results, nil
}
