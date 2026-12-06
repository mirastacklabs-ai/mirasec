package endpoint

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"

	"golang.org/x/crypto/ocsp"
)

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
		client := &http.Client{Timeout: d.timeout}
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
		body, err := io.ReadAll(resp.Body)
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
	client := &http.Client{Timeout: d.timeout}
	for _, url := range leaf.CRLDistributionPoints {
		r := CRLResult{URL: url}
		resp, err := client.Get(url)
		if err != nil {
			r.FetchErr = err.Error()
			results = append(results, r)
			continue
		}
		body, err := io.ReadAll(resp.Body)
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
