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

// specialPrefixes are special-purpose ranges that are never a public CRL/OCSP
// host. Tunnel and translation prefixes (NAT64, 6to4, Teredo) are blocked whole
// rather than decoded, because they can forward to an embedded internal IPv4.
var specialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT (some clouds expose metadata here)
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments (Oracle legacy metadata)
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, incl. 255.255.255.255
	netip.MustParsePrefix("::/96"),          // IPv4-compatible
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2002::/16"),      // 6to4
	netip.MustParsePrefix("2001::/32"),      // Teredo
}

// blockedRevocationIP reports whether ip is a destination revocation fetches
// must never reach: loopback, link-local (incl. cloud metadata 169.254.169.254),
// private (RFC1918, ULA), unspecified, multicast and special-purpose addresses
// (see specialPrefixes). IPv4-mapped forms are unmapped first.
func blockedRevocationIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() || inSpecialPrefix(ip)
}

func inSpecialPrefix(ip netip.Addr) bool {
	for _, p := range specialPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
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

// crlClockSkew is the tolerance applied to a CRL's ThisUpdate and NextUpdate.
const crlClockSkew = 5 * time.Minute

// verifyCRL parses a CRL (DER, or PEM with an "X509 CRL" block) and accepts it
// only when issuer signed it and it is current at now (within crlClockSkew).
func verifyCRL(body []byte, issuer *x509.Certificate, now time.Time) (*x509.RevocationList, error) {
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		block, _ := pem.Decode(body)
		if block == nil {
			return nil, fmt.Errorf("failed parse CRL: %w", err)
		}
		if block.Type != "X509 CRL" {
			return nil, fmt.Errorf("failed parse CRL: unexpected PEM block type %q", block.Type)
		}
		if crl, err = x509.ParseRevocationList(block.Bytes); err != nil {
			return nil, fmt.Errorf("failed parse CRL: %w", err)
		}
	}
	if issuer == nil {
		return nil, errors.New("CRL not verified: no issuer certificate")
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("CRL signature does not verify against the issuer: %w", err)
	}
	if err := checkCRLTimes(crl, now); err != nil {
		return nil, err
	}
	return crl, nil
}

// checkCRLTimes rejects a CRL that is not yet valid, has expired, or carries
// no nextUpdate (RFC 5280 requires it), with crlClockSkew of tolerance.
func checkCRLTimes(crl *x509.RevocationList, now time.Time) error {
	if crl.ThisUpdate.After(now.Add(crlClockSkew)) {
		return fmt.Errorf("CRL thisUpdate %s is in the future", crl.ThisUpdate.Format(time.RFC3339))
	}
	if crl.NextUpdate.IsZero() {
		return errors.New("CRL has no nextUpdate")
	}
	if crl.NextUpdate.Before(now.Add(-crlClockSkew)) {
		return fmt.Errorf("CRL expired: nextUpdate %s is in the past", crl.NextUpdate.Format(time.RFC3339))
	}
	return nil
}

// CheckCRLDistributionPoints fetches CRLs from the leaf's distribution points
// and checks the leaf serial against each CRL that issuer signed and that is
// current. Not checked: the issuer certificate's own validity or revocation,
// delta CRLs, and the issuing distribution point (IDP) extension. A CRL that
// fails verification is reported in FetchErr and never counts as evidence.
func (d *EndpointDetector) CheckCRLDistributionPoints(ctx context.Context, leaf, issuer *x509.Certificate) ([]CRLResult, error) {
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
		crl, err := verifyCRL(body, issuer, time.Now())
		if err != nil {
			r.FetchErr = err.Error()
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
