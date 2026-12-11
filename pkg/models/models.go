package models

import (
	"encoding/json"
	"fmt"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/cyclonedx"
)

var NamespaceUUID = uuid.Must(uuid.FromString("3d9218e4-a238-490c-9cfc-e4d6ac6ce4f0"))

// NewScanID returns a deterministic UUID for a scan request.
func NewScanID(repoURL, branch, revision string) uuid.UUID {
	if branch == "" {
		branch = "main"
	}
	name := fmt.Sprintf("scan:%s:%s:%s", repoURL, branch, revision)
	return uuid.NewV5(NamespaceUUID, name)
}

// NewEventID returns a random, time-ordered UUIDv7 for an event occurrence.
// Event and submission IDs identify one occurrence, not content, so they must
// never be derived from a clock reading: two occurrences in the same clock
// tick would collide.
func NewEventID() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		// crypto/rand failure is effectively fatal; fall back to a v4 rather than panic
		return uuid.Must(uuid.NewV4())
	}
	return id
}

// NewScanIDFromSubmission returns a new, unique, time-ordered UUIDv7 for a scan
// submission. A submission is an occurrence, not content, so the ID is random:
// the same source and project submitted twice (even in the same clock tick)
// get distinct IDs. The arguments are kept for caller compatibility and no
// longer influence the result.
func NewScanIDFromSubmission(gitURL, projectIdentifier string, submittedAt time.Time) uuid.UUID {
	return NewEventID()
}

// NewCBOMID returns a deterministic UUID for a CBOM envelope.
func NewCBOMID(projectIdentifier, bomHash string) uuid.UUID {
	if projectIdentifier == "" {
		projectIdentifier = "default"
	}
	name := fmt.Sprintf("cbom:%s:%s", projectIdentifier, bomHash)
	return uuid.NewV5(NamespaceUUID, name)
}

// ScanJob represents metadata about a scan request.
type ScanJob struct {
	ID                uuid.UUID      `json:"id"`
	GitURL            string         `json:"gitUrl"`
	ProjectIdentifier string         `json:"projectIdentifier"`
	Branch            string         `json:"branch"`
	Revision          string         `json:"revision"`
	Status            string         `json:"status"`
	RequestedBy       string         `json:"requestedBy"`
	CreatedAt         time.Time      `json:"createdAt"`
	StartedAt         *time.Time     `json:"startedAt,omitempty"`
	FinishedAt        *time.Time     `json:"finishedAt,omitempty"`
	Metadata          map[string]any `json:"metadata,omitempty"`
	// ClaimToken proves ownership of a queue claim. It is set only on the job
	// returned by ClaimPendingScanJob and is never serialised.
	ClaimToken string `json:"-"`
}

// ProgressEvent describes a scan progression message.
type ProgressEvent struct {
	ID        uuid.UUID      `json:"id"`
	ScanID    uuid.UUID      `json:"scanId"`
	Timestamp time.Time      `json:"timestamp"`
	Type      string         `json:"type"`
	Payload   map[string]any `json:"payload"`
}

// PayloadJSON marshals the payload for storage or streaming.
func (e ProgressEvent) PayloadJSON() (string, error) {
	if len(e.Payload) == 0 {
		return "{}", nil
	}
	b, err := json.Marshal(e.Payload)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Evidence ties a component detection to source files.
type Evidence struct {
	File      string `json:"file"`
	LineStart int    `json:"lineStart"`
	LineEnd   int    `json:"lineEnd"`
	Offset    int    `json:"offset"`
	Snippet   string `json:"snippet"`
}

// Detection stores the result of running a detector.
type Detection struct {
	ID            uuid.UUID      `json:"id"`
	ScanID        uuid.UUID      `json:"scanId"`
	Language      string         `json:"language"`
	DetectorName  string         `json:"detectorName"`
	ComponentName string         `json:"componentName"`
	Evidence      []Evidence     `json:"evidence"`
	Confidence    float64        `json:"confidence"`
	Metadata      map[string]any `json:"metadata,omitempty"`
}

// CBOMEnvelope holds the CycloneDX document produced for a scan.
type CBOMEnvelope struct {
	ID                uuid.UUID      `json:"id"`
	ScanID            uuid.UUID      `json:"scanId"`
	ProjectIdentifier string         `json:"projectIdentifier"`
	GitURL            string         `json:"gitUrl,omitempty"`
	GeneratedAt       time.Time      `json:"generatedAt"`
	CycloneDX         map[string]any `json:"cycloneDx"`
	BomHash           string         `json:"bomHash"`
	Metadata          map[string]any `json:"metadata,omitempty"`
}

// NewCBOMEnvelope builds an envelope for persistence.
// The optional gitUrl parameter, if provided, will be included in the envelope's
// Metadata and the top-level gitUrl field.
func NewCBOMEnvelope(scanID uuid.UUID, projectIdentifier string, cyclonedxJSON []byte, generatedAt time.Time, gitUrlOptional ...string) (CBOMEnvelope, error) {
	if generatedAt.IsZero() {
		generatedAt = time.Now().UTC()
	}
	hash, err := cyclonedx.ComputeBomHash(cyclonedxJSON)
	if err != nil {
		return CBOMEnvelope{}, err
	}
	id := NewCBOMID(projectIdentifier, hash)
	// attempt to parse CycloneDX bytes into a JSON object
	var cyclonedxObj map[string]any
	if len(cyclonedxJSON) > 0 {
		_ = json.Unmarshal(cyclonedxJSON, &cyclonedxObj)
	}
	env := CBOMEnvelope{
		ID:                id,
		ScanID:            scanID,
		ProjectIdentifier: projectIdentifier,
		GitURL:            "",
		GeneratedAt:       generatedAt,
		CycloneDX:         cyclonedxObj,
		BomHash:           hash,
		Metadata:          nil,
	}
	if len(gitUrlOptional) > 0 && gitUrlOptional[0] != "" {
		if env.Metadata == nil {
			env.Metadata = map[string]any{}
		}
		env.Metadata["gitUrl"] = gitUrlOptional[0]
		env.GitURL = gitUrlOptional[0]
	}
	return env, nil
}

// CryptoAsset is a normalized inventory item produced by the scan pipeline.
type CryptoAsset struct {
	ID           uuid.UUID      `json:"id"`
	ScanID       uuid.UUID      `json:"scanId"`
	AssetType    string         `json:"assetType"` // algorithm|protocol|certificate|key|library|kms|config
	Name         string         `json:"name"`
	Usage        string         `json:"usage"` // signature|key_exchange|encryption|hash|mac|rng|kdf
	Language     string         `json:"language"`
	Module       string         `json:"module"`
	Evidence     []Evidence     `json:"evidence"`
	Agility      string         `json:"agility"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	Confidence   float64        `json:"confidence"`
	DiscoveredAt time.Time      `json:"discoveredAt"`
}

// QuantumFinding is a classification result for a CryptoAsset.
type QuantumFinding struct {
	ID                uuid.UUID      `json:"id"`
	ScanID            uuid.UUID      `json:"scanId"`
	AssetID           uuid.UUID      `json:"assetId"`
	Vulnerable        bool           `json:"vulnerable"`
	Reason            string         `json:"reason"`
	Priority          string         `json:"priority"`
	RecommendedTarget string         `json:"recommendedTarget"`
	TransitionMode    string         `json:"transitionMode"`
	Notes             string         `json:"notes"`
	PolicyRefs        []string       `json:"policyRefs"`
	DerivedMetadata   map[string]any `json:"derivedMetadata,omitempty"`
}

// TLSVulnerability represents a detected TLS vulnerability for an endpoint.
// This struct is persisted to the storage backend as a TLSVulnerability record.
type TLSVulnerability struct {
	ID           uuid.UUID      `json:"id"`
	ScanID       uuid.UUID      `json:"scanId"`
	Endpoint     string         `json:"endpoint"`
	Port         int            `json:"port"`
	CVE          string         `json:"cveId"`
	Name         string         `json:"name"`
	Severity     string         `json:"severity"`
	Detected     bool           `json:"detected"`
	Description  string         `json:"description"`
	Remediation  string         `json:"remediation"`
	Evidence     map[string]any `json:"evidence,omitempty"`
	DiscoveredAt time.Time      `json:"discoveredAt"`
}

// QuantumSummary is an aggregated summary produced per scan.
type QuantumSummary struct {
	ScanID      uuid.UUID        `json:"scanId"`
	GeneratedAt time.Time        `json:"generatedAt"`
	Coverage    map[string]any   `json:"coverage"`
	Exposure    map[string]any   `json:"exposure"`
	Score       map[string]any   `json:"score"`
	TopFindings []QuantumFinding `json:"topFindings"`
}
