package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// Signature represents a persisted detector signature/rule.
type Signature struct {
	ID           string         `json:"id"`
	Language     string         `json:"language,omitempty"`
	Version      string         `json:"version,omitempty"`
	Description  string         `json:"description,omitempty"`
	Tags         []string       `json:"tags,omitempty"`
	Priority     float64        `json:"priority,omitempty"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	RuleJSON     string         `json:"ruleJson,omitempty"`
	PatternsJSON string         `json:"patternsJson,omitempty"`
	CreatedAt    time.Time      `json:"createdAt,omitempty"`
	UpdatedAt    time.Time      `json:"updatedAt,omitempty"`
}

// Store abstracts persistence operations for scans, events, components, and CBOMs.
type Store interface {
	EnsureSchema(ctx context.Context) error
	CreateScanJob(ctx context.Context, job models.ScanJob) error
	UpdateScanStatus(ctx context.Context, scanID uuid.UUID, status string, startedAt, finishedAt *time.Time) error
	GetScanJob(ctx context.Context, scanID uuid.UUID) (*models.ScanJob, error)
	AppendEvent(ctx context.Context, event models.ProgressEvent) error
	ListEvents(ctx context.Context, scanID uuid.UUID, limit int) ([]models.ProgressEvent, error)
	StoreDetection(ctx context.Context, detection models.Detection) error
	StoreCBOM(ctx context.Context, envelope models.CBOMEnvelope) error
	GetCBOM(ctx context.Context, scanID uuid.UUID) (*models.CBOMEnvelope, error)
	ListCBOMs(ctx context.Context, limit int, offset int) ([]models.CBOMEnvelope, error)
	// ListScanJobs returns recent ScanJob records (most recent first). This may be
	// used to surface ongoing or recently-run scans alongside stored CBOMs.
	ListScanJobs(ctx context.Context, limit int, offset int) ([]models.ScanJob, error)
	// SearchCBOMsByGitURL returns CBOM envelopes that match the provided git URL.
	SearchCBOMsByGitURL(ctx context.Context, gitUrl string) ([]models.CBOMEnvelope, error)
	// GetCBOMByObjectID returns a CBOMEnvelope matching the object UUID.
	// Implementations may perform a direct object lookup where available, otherwise
	// they can page through stored CBOMs to find the matching object id.
	GetCBOMByObjectID(ctx context.Context, id uuid.UUID) (*models.CBOMEnvelope, error)
	// UpdateScanMetadata updates arbitrary metadata for a ScanJob (stored as JSON).
	UpdateScanMetadata(ctx context.Context, scanID uuid.UUID, metadata map[string]any) error

	// Endpoint scan reports
	GetEndpointScanReport(ctx context.Context, scanID uuid.UUID) (*models.EndpointScanReport, error)
	CreateEndpointScanReport(ctx context.Context, r models.EndpointScanReport) error
	ListEndpointScanReports(ctx context.Context, limit int, offset int) ([]models.EndpointScanReport, error)
	CreateNetworkDiscoveryScanReport(ctx context.Context, reportID, scanID uuid.UUID, report any) error
	ListNetworkDiscoveryScanReports(ctx context.Context, limit, offset int) ([]string, error)
	GetNetworkDiscoveryScanReportByReportID(ctx context.Context, reportID uuid.UUID) (string, error)

	// Network discovery ingestion helpers
	CreateHost(ctx context.Context, scanID uuid.UUID, hostIP string, metadata map[string]any) error
	CreatePort(ctx context.Context, scanID uuid.UUID, hostIP string, portNum int, protocol, service string, serviceConfidence float64, isTls bool, metadata map[string]any) error
	CreateTlsFinding(ctx context.Context, scanID uuid.UUID, endpoint string, portNum int, tlsVersion, cipher, serverName string, evidence map[string]any) error
	CreateOsGuess(ctx context.Context, scanID uuid.UUID, hostIP, name string, confidence int) error

	// Crypto / Quantum objects
	CreateCryptoAsset(ctx context.Context, a models.CryptoAsset) error
	ListCryptoAssets(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.CryptoAsset, error)
	CreateQuantumFinding(ctx context.Context, f models.QuantumFinding) error
	ListQuantumFindings(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.QuantumFinding, error)

	// TLS vulnerabilities
	CreateTLSVulnerability(ctx context.Context, v models.TLSVulnerability) error
	ListTLSVulnerabilities(ctx context.Context, scanID uuid.UUID, limit int, offset int) ([]models.TLSVulnerability, error)

	// Signature management (rules/signatures)
	CreateSignature(ctx context.Context, s Signature) error
	UpdateSignature(ctx context.Context, s Signature) error
	DeleteSignature(ctx context.Context, id string) error
	GetSignature(ctx context.Context, id string) (*Signature, error)
	// ListSignatures returns signatures optionally filtered by language with pagination.
	// `limit` controls page size and `offset` is the page offset.
	ListSignatures(ctx context.Context, language string, limit int, offset int) ([]Signature, error)
	// SearchSignatures supports tag substring search and (optionally) vector similarity.
	// If `vector` is nil or empty, a text/tag search is performed. If `vector` is provided,
	// vector-based search will be used when supported by the backend.
	SearchSignatures(ctx context.Context, language string, tag string, vector []float32, limit int) ([]Signature, error)
}

var _ Store = (*sqliteStore)(nil)
var _ Store = (*mariadbStore)(nil)

// ScanJobQueue is implemented by SQL-backed stores that can serve as a
// durable scan job queue. It is intentionally separate from Store so that
// existing Store implementations remain valid.
type ScanJobQueue interface {
	// ClaimPendingScanJob atomically transitions one job from
	// models.ScanStatusPending to models.ScanStatusRunning and returns it.
	// It returns (nil, false, nil) when no pending job is available.
	// Jobs whose metadata executor is "inline" are never claimed.
	ClaimPendingScanJob(ctx context.Context, startedAt time.Time, limit int) (*models.ScanJob, bool, error)
	// RequeueStaleRunningScanJobs returns queue jobs to pending when they have
	// had no heartbeat since the supplied cutoff, and reports how many rows
	// were affected. Inline jobs are never requeued.
	RequeueStaleRunningScanJobs(ctx context.Context, cutoff time.Time) (int64, error)
	// FailStaleInlineJobs marks inline jobs with no heartbeat since
	// cutoff as failed (metadata.error = reason) and reports how many were affected.
	FailStaleInlineJobs(ctx context.Context, cutoff time.Time, reason string) (int64, error)
	// HeartbeatScanJob refreshes the liveness timestamp of a running job. Stale
	// detection compares against it (falling back to started_at).
	// token is the claim token from ClaimPendingScanJob (empty for inline
	// jobs); it reports whether the write applied, false when the job is no
	// longer running under that token (requeued or reclaimed).
	HeartbeatScanJob(ctx context.Context, scanID uuid.UUID, token string, at time.Time) (bool, error)
	// FinishScanJob writes a terminal status and finished_at only while the job
	// is still running under token, clears the token and, when errReason is not
	// empty, records it as metadata "error" in the same statement. It reports
	// whether the write applied.
	FinishScanJob(ctx context.Context, scanID uuid.UUID, token, status, errReason string, finishedAt time.Time) (bool, error)
}

var _ ScanJobQueue = (*sqliteStore)(nil)
var _ ScanJobQueue = (*mariadbStore)(nil)

// NewStore creates a Store implementation based on the provided config.
func NewStore(cfg config.StorageConfig) (Store, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if driver == "" {
		driver = "sqlite"
	}
	switch driver {
	case "sqlite":
		return NewSQLiteStore(cfg.SQLite)
	case "mariadb":
		return NewMariaDBStore(cfg.MariaDB)
	default:
		return nil, fmt.Errorf("unsupported storage driver: %s", driver)
	}
}
