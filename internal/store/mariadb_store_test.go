package store

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestMariaDBNewStore_RejectsDSNWithoutParseTime(t *testing.T) {
	_, err := NewMariaDBStore(config.MariaDBConfig{DSN: "user:pass@tcp(127.0.0.1:3306)/mirasec"})
	if err == nil {
		t.Fatal("expected error for DSN without parseTime=true")
	}
	if !strings.Contains(err.Error(), "parseTime=true") {
		t.Fatalf("expected parseTime=true in error, got %v", err)
	}
}

func TestMariaDBEnsureSchema_IdempotentAcrossRestarts(t *testing.T) {
	dsn := os.Getenv("MIRASEC_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("MIRASEC_TEST_MARIADB_DSN not set")
	}
	store, err := NewMariaDBStore(config.MariaDBConfig{DSN: dsn})
	if err != nil {
		t.Fatalf("NewMariaDBStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema first: %v", err)
	}
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema second: %v", err)
	}
}

func TestMariaDBScanJobRoundTrip_NullTimestamps(t *testing.T) {
	dsn := os.Getenv("MIRASEC_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("MIRASEC_TEST_MARIADB_DSN not set")
	}
	store, err := NewMariaDBStore(config.MariaDBConfig{DSN: dsn})
	if err != nil {
		t.Fatalf("NewMariaDBStore: %v", err)
	}
	defer func() { _ = store.Close() }()
	ctx := context.Background()
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}

	jobID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	now := time.Now().UTC()
	job := models.ScanJob{
		ID:                jobID,
		GitURL:            "https://github.com/example/repo",
		ProjectIdentifier: "proj",
		Branch:            "main",
		Revision:          "abc123",
		Status:            models.ScanStatusPending,
		RequestedBy:       "tester",
		CreatedAt:         now,
		StartedAt:         nil,
		FinishedAt:        nil,
		Metadata:          map[string]any{},
	}
	if err := store.CreateScanJob(ctx, job); err != nil {
		t.Fatalf("CreateScanJob: %v", err)
	}

	got, err := store.GetScanJob(ctx, jobID)
	if err != nil {
		t.Fatalf("GetScanJob: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil ScanJob")
	}
	if got.StartedAt != nil {
		t.Errorf("StartedAt should be nil, got %v", got.StartedAt)
	}
	if got.FinishedAt != nil {
		t.Errorf("FinishedAt should be nil, got %v", got.FinishedAt)
	}
}

func TestMariaDBGetScanJob_NotFoundReturnsNilNil(t *testing.T) {
	dsn := os.Getenv("MIRASEC_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("MIRASEC_TEST_MARIADB_DSN not set")
	}
	store, err := NewMariaDBStore(config.MariaDBConfig{DSN: dsn})
	if err != nil {
		t.Fatalf("NewMariaDBStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	got, err := store.GetScanJob(context.Background(), uuid.Must(uuid.FromString("22222222-2222-2222-2222-222222222222")))
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil result, got %+v", got)
	}
}

func TestMariaDBSchemaStatements_QuoteReservedWordsAndAreIdempotent(t *testing.T) {
	stmts := mariadbSchemaStatements()
	indexes := mariadbIndexStatements()
	all := append(stmts, indexes...)

	for _, s := range all {
		if strings.Contains(s, " usage ") && !strings.Contains(s, "`usage`") {
			t.Errorf("statement contains bare `usage` token: %s", s)
		}
	}

	for _, s := range indexes {
		if !strings.Contains(s, "IF NOT EXISTS") {
			t.Errorf("index missing IF NOT EXISTS: %s", s)
		}
	}

	for _, s := range stmts {
		if strings.Contains(s, "project_identifier TEXT") {
			t.Errorf("project_identifier should be VARCHAR(255): %s", s)
		}
		if strings.Contains(s, "git_url TEXT") {
			t.Errorf("git_url should be VARCHAR(255): %s", s)
		}
		if strings.Contains(s, "language TEXT") && strings.Contains(s, "signatures") {
			t.Errorf("signatures.language should be VARCHAR(255): %s", s)
		}
	}
}
