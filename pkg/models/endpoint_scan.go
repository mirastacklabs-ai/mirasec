package models

import (
	"time"

	"github.com/gofrs/uuid/v5"
)

// EndpointScanRequest captures a request to scan an HTTP/TLS endpoint
type EndpointScanRequest struct {
	Endpoint          string `json:"endpoint"`
	SNI               string `json:"sni,omitempty"`
	OffensiveTests    bool   `json:"offensiveTests,omitempty"`
	ProjectIdentifier string `json:"projectIdentifier,omitempty"`
	TimeoutSeconds    int    `json:"timeoutSeconds,omitempty"`
}

// EndpointScanResponse is returned after a scan request is accepted
type EndpointScanResponse struct {
	ScanID   uuid.UUID `json:"scanId"`
	ReportID uuid.UUID `json:"reportId,omitempty"`
	Status   string    `json:"status"`
	Endpoint string    `json:"endpoint,omitempty"`
}

// CertificateSummary is a compact representation of certificate details
type CertificateSummary struct {
	Issuer             any       `json:"issuer"`  // Structured DN map or string for backwards compatibility
	Subject            any       `json:"subject"` // Structured DN map or string for backwards compatibility
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	IsSelfSigned       bool      `json:"isSelfSigned"`
	ValidChain         bool      `json:"validChain"`
	Fingerprint        string    `json:"fingerprint"`
	PublicKeyAlgorithm string    `json:"publicKeyAlgorithm"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
}
