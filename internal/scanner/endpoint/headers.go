package endpoint

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// CookieIssue describes potential cookie security issues.
type CookieIssue struct {
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"httpOnly"`
	SameSite string `json:"sameSite,omitempty"`
}

// HeaderFinding captures an individual header analysis finding.
type HeaderFinding struct {
	Header   string `json:"header"`
	Issue    string `json:"issue"`
	Severity string `json:"severity"`
}

// HeaderAnalysis is the result of analyzing response headers.
type HeaderAnalysis struct {
	Headers         map[string][]string `json:"headers"`
	MissingCritical []string            `json:"missingCritical,omitempty"`
	CookieIssues    []CookieIssue       `json:"cookieIssues,omitempty"`
	Findings        []HeaderFinding     `json:"findings,omitempty"`
	AnalyzedAt      time.Time           `json:"analyzedAt"`
}

// AnalyzeHeaders inspects HTTP headers and returns a structured analysis.
func AnalyzeHeaders(headers http.Header) HeaderAnalysis {
	ha := HeaderAnalysis{
		Headers:         map[string][]string{},
		Findings:        []HeaderFinding{},
		MissingCritical: []string{},
		AnalyzedAt:      time.Now().UTC(),
	}
	for k, v := range headers {
		ha.Headers[k] = v
	}

	// Check critical headers
	// HSTS (Strict-Transport-Security) - important for HTTPS endpoints
	if v := headers.Get("Strict-Transport-Security"); v == "" {
		ha.MissingCritical = append(ha.MissingCritical, "Strict-Transport-Security")
		ha.Findings = append(ha.Findings, HeaderFinding{"Strict-Transport-Security", "missing HSTS header", "high"})
	} else {
		// quick parse for max-age
		if !strings.Contains(strings.ToLower(v), "max-age") {
			ha.Findings = append(ha.Findings, HeaderFinding{"Strict-Transport-Security", "hsts present but missing max-age", "medium"})
		}
	}

	// X-Content-Type-Options
	if v := strings.ToLower(headers.Get("X-Content-Type-Options")); v == "" {
		ha.MissingCritical = append(ha.MissingCritical, "X-Content-Type-Options")
		ha.Findings = append(ha.Findings, HeaderFinding{"X-Content-Type-Options", "missing header (should be 'nosniff')", "high"})
	} else if v != "nosniff" {
		ha.Findings = append(ha.Findings, HeaderFinding{"X-Content-Type-Options", "unexpected value (should be 'nosniff')", "medium"})
	}

	// X-Frame-Options
	if v := headers.Get("X-Frame-Options"); v == "" {
		ha.MissingCritical = append(ha.MissingCritical, "X-Frame-Options")
		ha.Findings = append(ha.Findings, HeaderFinding{"X-Frame-Options", "missing header (frame-ancestors or X-Frame-Options recommended)", "high"})
	}

	// Content-Security-Policy (CSP)
	if v := headers.Get("Content-Security-Policy"); v == "" {
		ha.Findings = append(ha.Findings, HeaderFinding{"Content-Security-Policy", "missing CSP header", "medium"})
	} else {
		// provide a basic warning if CSP is too permissive (contains "*")
		if strings.Contains(v, "*") {
			ha.Findings = append(ha.Findings, HeaderFinding{"Content-Security-Policy", "CSP contains wildcard '*' (may be too permissive)", "low"})
		}
	}

	// X-XSS-Protection
	if v := headers.Get("X-XSS-Protection"); v == "" {
		ha.Findings = append(ha.Findings, HeaderFinding{"X-XSS-Protection", "missing header (legacy protection)", "low"})
	} else if strings.Contains(v, "0") {
		ha.Findings = append(ha.Findings, HeaderFinding{"X-XSS-Protection", "disabled X-XSS-Protection (value contains '0')", "low"})
	}

	// Referrer-Policy
	if v := headers.Get("Referrer-Policy"); v == "" {
		ha.Findings = append(ha.Findings, HeaderFinding{"Referrer-Policy", "missing header", "low"})
	}

	// Permissions-Policy
	if v := headers.Get("Permissions-Policy"); v == "" {
		ha.Findings = append(ha.Findings, HeaderFinding{"Permissions-Policy", "missing header", "low"})
	}

	// Expect-CT
	if v := headers.Get("Expect-CT"); v == "" {
		ha.Findings = append(ha.Findings, HeaderFinding{"Expect-CT", "missing header (Expect-CT optional but useful)", "low"})
	}

	// HPKP (deprecated) - still flag if present (negative)
	if v := headers.Get("Public-Key-Pins"); v != "" {
		ha.Findings = append(ha.Findings, HeaderFinding{"Public-Key-Pins", "HPKP is deprecated; avoid using it", "low"})
	}

	// Handle cookies by parsing Set-Cookie header strings (avoid runtime dependency on http.ReadSetCookies)
	for _, sc := range headers.Values("Set-Cookie") {
		parts := strings.Split(sc, ";")
		if len(parts) == 0 {
			continue
		}
		first := strings.TrimSpace(parts[0])
		nv := strings.SplitN(first, "=", 2)
		name := nv[0]
		ci := CookieIssue{Name: name}
		for _, a := range parts[1:] {
			a = strings.TrimSpace(a)
			al := strings.ToLower(a)
			if al == "secure" {
				ci.Secure = true
			} else if al == "httponly" {
				ci.HTTPOnly = true
			} else if strings.HasPrefix(al, "samesite=") {
				ci.SameSite = strings.TrimPrefix(a, "SameSite=")
			}
		}
		// check for missing secure/httpOnly
		if !ci.Secure {
			ha.Findings = append(ha.Findings, HeaderFinding{"Set-Cookie", fmt.Sprintf("cookie '%s' missing Secure flag", name), "high"})
		}
		if !ci.HTTPOnly {
			ha.Findings = append(ha.Findings, HeaderFinding{"Set-Cookie", fmt.Sprintf("cookie '%s' missing HttpOnly flag", name), "medium"})
		}
		if ci.SameSite == "" {
			ha.Findings = append(ha.Findings, HeaderFinding{"Set-Cookie", fmt.Sprintf("cookie '%s' missing SameSite attribute", name), "low"})
		}
		ha.CookieIssues = append(ha.CookieIssues, ci)
	}

	return ha
}

// CollectAndStoreHeaders performs an HTTPS GET to endpoint, analyzes headers, and persists a Detection
func (d *EndpointDetector) CollectAndStoreHeaders(ctx context.Context, scanID uuid.UUID, endpoint string, timeout time.Duration) (HeaderAnalysis, error) {
	url := "https://" + endpoint
	resp, err := d.httpGet(ctx, url, timeout, "")
	if err != nil {
		return HeaderAnalysis{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	analysis := AnalyzeHeaders(resp.Header)

	// persist a detection with metadata
	meta := map[string]any{"headersJson": analysis.Headers, "analysis": analysis}
	det := models.Detection{
		ID:            uuid.NewV5(models.NamespaceUUID, fmt.Sprintf("endpoint-headers:%s:%s", scanID.String(), endpoint)),
		ScanID:        scanID,
		Language:      "",
		DetectorName:  "endpoint-headers",
		ComponentName: "headers",
		Evidence:      []models.Evidence{{File: endpoint}},
		Confidence:    1.0,
		Metadata:      meta,
	}
	_ = d.store.StoreDetection(ctx, det) // best-effort
	return analysis, nil
}
