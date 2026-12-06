package tools

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// PollConfig tunes the scan_repo poll loop.
type PollConfig struct {
	Budget         time.Duration
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

// Validate checks that PollConfig values are sane.
func (p PollConfig) Validate() error {
	if p.Budget <= 0 {
		return fmt.Errorf("poll budget must be positive")
	}
	if p.InitialBackoff <= 0 {
		return fmt.Errorf("initial backoff must be positive")
	}
	if p.MaxBackoff <= 0 {
		return fmt.Errorf("max backoff must be positive")
	}
	if p.InitialBackoff > p.MaxBackoff {
		return fmt.Errorf("initial backoff must not exceed max backoff")
	}
	if p.MaxBackoff > p.Budget {
		return fmt.Errorf("max backoff must not exceed budget")
	}
	return nil
}

// ScanJobQueue is the subset of store.ScanJobQueue used by tools.
type ScanJobQueue interface {
	ClaimPendingScanJob(ctx context.Context, startedAt time.Time, excludeScanType string, limit int) (*models.ScanJob, bool, error)
	RequeueStaleRunningScanJobs(ctx context.Context, cutoff time.Time) (int64, error)
}

// Client is the subset of mcp.Client used by tools.
type Client interface {
	SetAPIKey(key string)
	PostScan(ctx context.Context, gitURL, projectIdentifier, branch string) (map[string]any, error)
	GetScanStatus(ctx context.Context, scanID string) (map[string]any, error)
	ListCryptoAssets(ctx context.Context, scanID string) (map[string]any, error)
	ListQuantumFindings(ctx context.Context, scanID string) (map[string]any, error)
	ListSignatures(ctx context.Context, language, tag string) (map[string]any, error)
	ListScans(ctx context.Context, projectIdentifier string) (map[string]any, error)
	GetCBOMByScanID(ctx context.Context, scanID string) (map[string]any, error)
}

func requireNonEmpty(value, name string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}

func validateUUID(value, name string) (uuid.UUID, error) {
	if strings.TrimSpace(value) == "" {
		return uuid.Nil, fmt.Errorf("%s is required", name)
	}
	id, err := uuid.FromString(value)
	if err != nil {
		return uuid.Nil, fmt.Errorf("invalid %s: %w", name, err)
	}
	return id, nil
}
