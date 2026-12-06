package models

import (
	"encoding/json"
	"time"

	"github.com/gofrs/uuid/v5"
)

// EndpointScanReport represents an aggregated endpoint scan report.
// It stores both a combined JSON blob and structured JSON fields for
// certificates, quantum findings, crypto assets and vulnerabilities so
// downstream GenAI flows can query structured data.
type EndpointScanReport struct {
	ID               uuid.UUID       `json:"id"`
	ScanID           uuid.UUID       `json:"scanId"`
	Endpoint         string          `json:"endpoint"`
	Generated        time.Time       `json:"generatedAt"`
	ReportJSON       string          `json:"reportJson"`
	CertificatesJson json.RawMessage `json:"certificatesJson,omitempty"`
	QuantumJson      json.RawMessage `json:"quantumFindingsJson,omitempty"`
	CryptoJson       json.RawMessage `json:"cryptoAssetsJson,omitempty"`
	VulnerJson       json.RawMessage `json:"vulnerabilitiesJson,omitempty"`
	TargetsJson      json.RawMessage `json:"targetsJson,omitempty"`
}
