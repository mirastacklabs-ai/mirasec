package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func TestSQLiteGetScanJob_PendingRowWithNullTimestamps(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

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
	if err := store.CreateScanJob(context.Background(), job); err != nil {
		t.Fatalf("CreateScanJob: %v", err)
	}

	got, err := store.GetScanJob(context.Background(), jobID)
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

func TestSQLiteGetScanJob_NotFoundReturnsNilNil(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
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

func TestSQLiteGetCBOM_ReturnsLatestByGeneratedAt(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("33333333-3333-3333-3333-333333333333"))
	older := time.Now().UTC().Add(-2 * time.Hour)
	newer := time.Now().UTC().Add(-1 * time.Hour)

	env1 := models.CBOMEnvelope{
		ID:                uuid.Must(uuid.FromString("44444444-4444-4444-4444-444444444444")),
		ScanID:            scanID,
		ProjectIdentifier: "proj",
		GitURL:            "https://github.com/example/repo",
		GeneratedAt:       older,
		CycloneDX:         map[string]any{"bomFormat": "CycloneDX"},
		BomHash:           "hash1",
		Metadata:          map[string]any{},
	}
	env2 := models.CBOMEnvelope{
		ID:                uuid.Must(uuid.FromString("55555555-5555-5555-5555-555555555555")),
		ScanID:            scanID,
		ProjectIdentifier: "proj",
		GitURL:            "https://github.com/example/repo",
		GeneratedAt:       newer,
		CycloneDX:         map[string]any{"bomFormat": "CycloneDX"},
		BomHash:           "hash2",
		Metadata:          map[string]any{},
	}
	if err := store.StoreCBOM(context.Background(), env1); err != nil {
		t.Fatalf("StoreCBOM env1: %v", err)
	}
	if err := store.StoreCBOM(context.Background(), env2); err != nil {
		t.Fatalf("StoreCBOM env2: %v", err)
	}

	got, err := store.GetCBOM(context.Background(), scanID)
	if err != nil {
		t.Fatalf("GetCBOM: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil CBOMEnvelope")
	}
	if !got.GeneratedAt.Truncate(time.Second).Equal(newer.Truncate(time.Second)) {
		t.Errorf("expected newest GeneratedAt %v, got %v", newer, got.GeneratedAt)
	}
}

func TestSQLiteSearchSignatures_TagFilterHonoursLimit(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	for i := 0; i < 5; i++ {
		sig := Signature{
			ID:       uuid.Must(uuid.FromString(fmt.Sprintf("66666666-6666-6666-6666-%012d", i))).String(),
			Language: "go",
			Tags:     []string{"security", "crypto"},
			RuleJSON: `{"id":"test"}`,
		}
		if err := store.CreateSignature(context.Background(), sig); err != nil {
			t.Fatalf("CreateSignature %d: %v", i, err)
		}
	}

	got, err := store.SearchSignatures(context.Background(), "go", "crypto", nil, 2)
	if err != nil {
		t.Fatalf("SearchSignatures: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("expected 2 signatures with limit 2, got %d", len(got))
	}
}

func TestSQLiteEnsureSchema_Idempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() }) // Windows cannot delete an open db file
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema first: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema second: %v", err)
	}
}

func TestNewSQLiteStore_EmptyPathIsAnError(t *testing.T) {
	_, err := NewSQLiteStore(config.SQLiteConfig{})
	if err == nil {
		t.Fatal("expected error for empty path")
	}
	if !strings.Contains(err.Error(), "sqlite path is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewSQLiteStore_CreatesParentDirectory(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nested", "dir", "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()
}

func TestSQLiteMarshalJSONPropagatesError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	jobID := uuid.Must(uuid.FromString("99999999-9999-9999-9999-999999999999"))
	job := models.ScanJob{
		ID:                jobID,
		GitURL:            "https://github.com/example/repo",
		ProjectIdentifier: "proj",
		Branch:            "main",
		Revision:          "abc123",
		Status:            models.ScanStatusPending,
		RequestedBy:       "tester",
		CreatedAt:         time.Now().UTC(),
		Metadata: map[string]any{
			"bad": func() {},
		},
	}
	err = store.CreateScanJob(context.Background(), job)
	if err == nil {
		t.Fatal("expected error for unmarshalable metadata")
	}
	if !strings.Contains(err.Error(), "marshal") {
		t.Fatalf("expected marshal error, got %v", err)
	}
}

func TestSQLiteClaimPendingScanJob_ExactlyOneWinnerUnderConcurrency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	jobID := uuid.Must(uuid.FromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"))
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
		Metadata:          map[string]any{},
	}
	if err := store.CreateScanJob(context.Background(), job); err != nil {
		t.Fatalf("CreateScanJob: %v", err)
	}

	winners := make(chan bool, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := store.ClaimPendingScanJob(context.Background(), time.Now().UTC(), 10)
			if err != nil {
				t.Errorf("ClaimPendingScanJob: %v", err)
			}
			winners <- ok
		}()
	}
	wg.Wait()
	close(winners)

	count := 0
	for ok := range winners {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly 1 winner, got %d", count)
	}
}

func TestSQLiteClaimPendingScanJob_NoPendingReturnsNotOK(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	_, ok, err := store.ClaimPendingScanJob(context.Background(), time.Now().UTC(), 10)
	if err != nil {
		t.Fatalf("ClaimPendingScanJob: %v", err)
	}
	if ok {
		t.Error("expected ok=false when no pending jobs")
	}
}

func TestClaim_SkipsInlineJobs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	jobID := uuid.Must(uuid.FromString("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"))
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
		Metadata: map[string]any{
			"executor": "inline",
		},
	}
	if err := store.CreateScanJob(context.Background(), job); err != nil {
		t.Fatalf("CreateScanJob: %v", err)
	}

	_, ok, err := store.ClaimPendingScanJob(context.Background(), time.Now().UTC(), 10)
	if err != nil {
		t.Fatalf("ClaimPendingScanJob: %v", err)
	}
	if ok {
		t.Error("expected ok=false for inline job")
	}

	got, err := store.GetScanJob(context.Background(), jobID)
	if err != nil {
		t.Fatalf("GetScanJob: %v", err)
	}
	if got == nil || got.Status != models.ScanStatusPending {
		t.Errorf("job should remain PENDING, got status=%q", got.Status)
	}
}

func TestSQLiteClaimPendingScanJob_SetsStartedAtAndRunningStatus(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	jobID := uuid.Must(uuid.FromString("cccccccc-cccc-cccc-cccc-cccccccccccc"))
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
		Metadata:          map[string]any{},
	}
	if err := store.CreateScanJob(context.Background(), job); err != nil {
		t.Fatalf("CreateScanJob: %v", err)
	}

	startedAt := now.Add(-time.Minute)
	got, ok, err := store.ClaimPendingScanJob(context.Background(), startedAt, 10)
	if err != nil {
		t.Fatalf("ClaimPendingScanJob: %v", err)
	}
	if !ok {
		t.Fatal("expected ok=true")
	}
	if got == nil {
		t.Fatal("expected non-nil job")
	}
	if got.Status != models.ScanStatusRunning {
		t.Errorf("status = %q, want RUNNING", got.Status)
	}
	if got.StartedAt == nil {
		t.Fatal("StartedAt should not be nil")
	}
	if !got.StartedAt.Truncate(time.Second).Equal(startedAt.Truncate(time.Second)) {
		t.Errorf("StartedAt = %v, want %v", got.StartedAt, startedAt)
	}
}

func TestSQLiteRequeueStaleRunningScanJobs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	oldStart := time.Now().UTC().Add(-2 * time.Hour)
	recentStart := time.Now().UTC().Add(-30 * time.Minute)

	oldJob := models.ScanJob{
		ID:                uuid.Must(uuid.FromString("dddddddd-dddd-dddd-dddd-dddddddddddd")),
		GitURL:            "https://github.com/example/repo",
		ProjectIdentifier: "proj",
		Branch:            "main",
		Revision:          "abc123",
		Status:            models.ScanStatusRunning,
		RequestedBy:       "tester",
		CreatedAt:         oldStart,
		StartedAt:         &oldStart,
		Metadata:          map[string]any{},
	}
	recentJob := models.ScanJob{
		ID:                uuid.Must(uuid.FromString("eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee")),
		GitURL:            "https://github.com/example/repo2",
		ProjectIdentifier: "proj2",
		Branch:            "main",
		Revision:          "def456",
		Status:            models.ScanStatusRunning,
		RequestedBy:       "tester",
		CreatedAt:         recentStart,
		StartedAt:         &recentStart,
		Metadata:          map[string]any{},
	}
	if err := store.CreateScanJob(context.Background(), oldJob); err != nil {
		t.Fatalf("CreateScanJob old: %v", err)
	}
	if err := store.CreateScanJob(context.Background(), recentJob); err != nil {
		t.Fatalf("CreateScanJob recent: %v", err)
	}

	affected, err := store.RequeueStaleRunningScanJobs(context.Background(), time.Now().UTC().Add(-time.Hour))
	if err != nil {
		t.Fatalf("RequeueStaleRunningScanJobs: %v", err)
	}
	if affected != 1 {
		t.Errorf("affected = %d, want 1", affected)
	}

	oldGot, err := store.GetScanJob(context.Background(), oldJob.ID)
	if err != nil {
		t.Fatalf("GetScanJob old: %v", err)
	}
	if oldGot == nil || oldGot.Status != models.ScanStatusPending {
		t.Errorf("old job status = %q, want PENDING", oldGot.Status)
	}
	if oldGot != nil && oldGot.StartedAt != nil {
		t.Error("old job StartedAt should be nil after requeue")
	}

	recentGot, err := store.GetScanJob(context.Background(), recentJob.ID)
	if err != nil {
		t.Fatalf("GetScanJob recent: %v", err)
	}
	if recentGot == nil || recentGot.Status != models.ScanStatusRunning {
		t.Errorf("recent job status = %q, want RUNNING", recentGot.Status)
	}
}

func TestSQLiteUpdateScanStatus_PreservesStartedAtOnCompletion(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	jobID := uuid.Must(uuid.FromString("77777777-7777-7777-7777-777777777777"))
	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(-time.Minute)
	finish := now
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
	if err := store.CreateScanJob(context.Background(), job); err != nil {
		t.Fatalf("CreateScanJob: %v", err)
	}

	if err := store.UpdateScanStatus(context.Background(), jobID, models.ScanStatusRunning, &start, nil); err != nil {
		t.Fatalf("UpdateScanStatus running: %v", err)
	}
	if err := store.UpdateScanStatus(context.Background(), jobID, models.ScanStatusCompleted, nil, &finish); err != nil {
		t.Fatalf("UpdateScanStatus completed: %v", err)
	}

	got, err := store.GetScanJob(context.Background(), jobID)
	if err != nil {
		t.Fatalf("GetScanJob: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil ScanJob")
	}
	if got.StartedAt == nil {
		t.Error("StartedAt should not be nil after completion")
	} else if !got.StartedAt.Truncate(time.Second).Equal(start) {
		t.Errorf("StartedAt = %v, want %v", got.StartedAt, start)
	}
	if got.FinishedAt == nil {
		t.Error("FinishedAt should not be nil after completion")
	} else if !got.FinishedAt.Truncate(time.Second).Equal(finish) {
		t.Errorf("FinishedAt = %v, want %v", got.FinishedAt, finish)
	}
}

func TestSQLiteUpdateScanStatus_UnknownScanIDIsNotAnError(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	err = store.UpdateScanStatus(context.Background(), uuid.Must(uuid.FromString("88888888-8888-8888-8888-888888888888")), models.ScanStatusCompleted, nil, nil)
	if err != nil {
		t.Fatalf("expected nil error for unknown scan ID, got %v", err)
	}
}

func TestSQLiteAppendEventAndListEvents(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	event := models.ProgressEvent{
		ID:        uuid.Must(uuid.FromString("22222222-2222-2222-2222-222222222222")),
		ScanID:    scanID,
		Timestamp: time.Now().UTC(),
		Type:      "STATUS",
		Payload:   map[string]any{"status": "running"},
	}
	if err := store.AppendEvent(context.Background(), event); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	events, err := store.ListEvents(context.Background(), scanID, 100)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].Type != "STATUS" {
		t.Errorf("event type = %q, want STATUS", events[0].Type)
	}
}

func TestSQLiteStoreDetection(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	det := models.Detection{
		ID:            uuid.Must(uuid.FromString("33333333-3333-3333-3333-333333333333")),
		ScanID:        uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111")),
		Language:      "go",
		DetectorName:  "test",
		ComponentName: "main.go",
		Confidence:    0.9,
		Metadata:      map[string]any{"source": "test"},
		Evidence:      []models.Evidence{{File: "main.go", LineStart: 42}},
	}
	if err := store.StoreDetection(context.Background(), det); err != nil {
		t.Fatalf("StoreDetection: %v", err)
	}
}

func TestSQLiteStoreCBOMAndListCBOMs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	envelope := models.CBOMEnvelope{
		ID:        uuid.Must(uuid.FromString("44444444-4444-4444-4444-444444444444")),
		ScanID:    scanID,
		GitURL:    "https://example.com/repo",
		BomHash:   "hash1",
		CycloneDX: map[string]any{"components": []any{}},
		Metadata:  map[string]any{"quantumReadiness": map[string]any{"score": 0.5}},
	}
	if err := store.StoreCBOM(context.Background(), envelope); err != nil {
		t.Fatalf("StoreCBOM: %v", err)
	}
	got, err := store.GetCBOM(context.Background(), scanID)
	if err != nil {
		t.Fatalf("GetCBOM: %v", err)
	}
	if got == nil || got.ID != envelope.ID {
		t.Fatalf("GetCBOM returned wrong envelope")
	}
	cboms, err := store.ListCBOMs(context.Background(), 10, 0)
	if err != nil {
		t.Fatalf("ListCBOMs: %v", err)
	}
	if len(cboms) != 1 {
		t.Fatalf("expected 1 CBOM, got %d", len(cboms))
	}
}

func TestSQLiteGetCBOMByObjectID(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	objID := uuid.Must(uuid.FromString("55555555-5555-5555-5555-555555555555"))
	envelope := models.CBOMEnvelope{
		ID:        objID,
		ScanID:    uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111")),
		GitURL:    "https://example.com/repo",
		BomHash:   "hash2",
		CycloneDX: map[string]any{},
	}
	if err := store.StoreCBOM(context.Background(), envelope); err != nil {
		t.Fatalf("StoreCBOM: %v", err)
	}
	got, err := store.GetCBOMByObjectID(context.Background(), objID)
	if err != nil {
		t.Fatalf("GetCBOMByObjectID: %v", err)
	}
	if got == nil || got.ID != objID {
		t.Fatalf("GetCBOMByObjectID returned wrong envelope")
	}
}

func TestSQLiteSearchCBOMsByGitURL(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	envelope := models.CBOMEnvelope{
		ID:        uuid.Must(uuid.FromString("66666666-6666-6666-6666-666666666666")),
		ScanID:    uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111")),
		GitURL:    "https://example.com/repo",
		BomHash:   "hash3",
		CycloneDX: map[string]any{},
	}
	if err := store.StoreCBOM(context.Background(), envelope); err != nil {
		t.Fatalf("StoreCBOM: %v", err)
	}
	results, err := store.SearchCBOMsByGitURL(context.Background(), "https://example.com/repo")
	if err != nil {
		t.Fatalf("SearchCBOMsByGitURL: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
}

func TestSQLiteUpdateScanMetadata(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	job := models.ScanJob{ID: scanID, Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{}}
	if err := store.CreateScanJob(context.Background(), job); err != nil {
		t.Fatalf("CreateScanJob: %v", err)
	}
	if err := store.UpdateScanMetadata(context.Background(), scanID, map[string]any{"key": "value"}); err != nil {
		t.Fatalf("UpdateScanMetadata: %v", err)
	}
	got, err := store.GetScanJob(context.Background(), scanID)
	if err != nil {
		t.Fatalf("GetScanJob: %v", err)
	}
	if got.Metadata["key"] != "value" {
		t.Errorf("metadata key = %v, want value", got.Metadata["key"])
	}
}

func TestSQLiteEndpointScanReportRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	report := models.EndpointScanReport{
		ID:               uuid.Must(uuid.FromString("77777777-7777-7777-7777-777777777777")),
		ScanID:           scanID,
		Endpoint:         "example.com:443",
		Generated:        time.Now().UTC(),
		ReportJSON:       `{"findings":[]}`,
		CertificatesJson: []byte(`[]`),
		QuantumJson:      []byte(`[]`),
		CryptoJson:       []byte(`[]`),
		VulnerJson:       []byte(`[]`),
	}
	if err := store.CreateEndpointScanReport(context.Background(), report); err != nil {
		t.Fatalf("CreateEndpointScanReport: %v", err)
	}
	got, err := store.GetEndpointScanReport(context.Background(), scanID)
	if err != nil {
		t.Fatalf("GetEndpointScanReport: %v", err)
	}
	if got == nil || got.Endpoint != "example.com:443" {
		t.Fatalf("GetEndpointScanReport returned wrong report")
	}
	reports, err := store.ListEndpointScanReports(context.Background(), 10, 0)
	if err != nil {
		t.Fatalf("ListEndpointScanReports: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("expected 1 report, got %d", len(reports))
	}
}

func TestSQLiteNetworkDiscoveryScanReportRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	reportID := uuid.Must(uuid.FromString("88888888-8888-8888-8888-888888888888"))
	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	if err := store.CreateNetworkDiscoveryScanReport(context.Background(), reportID, scanID, map[string]any{"hosts": []any{}}); err != nil {
		t.Fatalf("CreateNetworkDiscoveryScanReport: %v", err)
	}
	got, err := store.GetNetworkDiscoveryScanReportByReportID(context.Background(), reportID)
	if err != nil {
		t.Fatalf("GetNetworkDiscoveryScanReportByReportID: %v", err)
	}
	if got == "" {
		t.Fatalf("expected non-empty report")
	}
	reports, err := store.ListNetworkDiscoveryScanReports(context.Background(), 10, 0)
	if err != nil {
		t.Fatalf("ListNetworkDiscoveryScanReports: %v", err)
	}
	if len(reports) != 1 {
		t.Fatalf("expected 1 report, got %d", len(reports))
	}
}

func TestSQLiteHostPortTlsFindingOsGuessRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	if err := store.CreateHost(context.Background(), scanID, "192.168.1.1", map[string]any{"os": "linux"}); err != nil {
		t.Fatalf("CreateHost: %v", err)
	}
	if err := store.CreatePort(context.Background(), scanID, "192.168.1.1", 22, "tcp", "ssh", 0.9, true, map[string]any{}); err != nil {
		t.Fatalf("CreatePort: %v", err)
	}
	if err := store.CreateTlsFinding(context.Background(), scanID, "example.com", 443, "TLSv1.3", "AES", "example.com", map[string]any{}); err != nil {
		t.Fatalf("CreateTlsFinding: %v", err)
	}
	if err := store.CreateOsGuess(context.Background(), scanID, "192.168.1.1", "Ubuntu", 90); err != nil {
		t.Fatalf("CreateOsGuess: %v", err)
	}
}

func TestSQLiteCryptoAssetAndQuantumFindingRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	asset := models.CryptoAsset{
		ID:        uuid.Must(uuid.FromString("99999999-9999-9999-9999-999999999999")),
		ScanID:    scanID,
		AssetType: "certificate-signature",
		Name:      "RSA-2048",
		Evidence:  []models.Evidence{{File: "cert.pem"}},
	}
	if err := store.CreateCryptoAsset(context.Background(), asset); err != nil {
		t.Fatalf("CreateCryptoAsset: %v", err)
	}
	assets, err := store.ListCryptoAssets(context.Background(), scanID, 10, 0)
	if err != nil {
		t.Fatalf("ListCryptoAssets: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(assets))
	}

	finding := models.QuantumFinding{
		ID:              uuid.Must(uuid.FromString("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")),
		ScanID:          scanID,
		AssetID:         asset.ID,
		Vulnerable:      true,
		Reason:          "quantum-unsafe",
		PolicyRefs:      []string{"POL1", "POL2"},
		DerivedMetadata: map[string]any{"bits": 2048},
	}
	if err := store.CreateQuantumFinding(context.Background(), finding); err != nil {
		t.Fatalf("CreateQuantumFinding: %v", err)
	}
	findings, err := store.ListQuantumFindings(context.Background(), scanID, 10, 0)
	if err != nil {
		t.Fatalf("ListQuantumFindings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}
	if len(findings[0].PolicyRefs) != 2 {
		t.Fatalf("expected 2 policy refs, got %d", len(findings[0].PolicyRefs))
	}
}

func TestSQLiteTLSVulnerabilityRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	scanID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	vuln := models.TLSVulnerability{
		ID:          uuid.Must(uuid.FromString("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")),
		ScanID:      scanID,
		Endpoint:    "example.com:443",
		Port:        443,
		CVE:         "CVE-2024-0001",
		Name:        "test",
		Severity:    "HIGH",
		Detected:    true,
		Description: "test vuln",
		Remediation: "patch",
		Evidence:    map[string]any{"source": "scanner"},
	}
	if err := store.CreateTLSVulnerability(context.Background(), vuln); err != nil {
		t.Fatalf("CreateTLSVulnerability: %v", err)
	}
	vulns, err := store.ListTLSVulnerabilities(context.Background(), scanID, 10, 0)
	if err != nil {
		t.Fatalf("ListTLSVulnerabilities: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 vuln, got %d", len(vulns))
	}
}

func TestSQLiteSignatureRoundTrip(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	sig := Signature{
		ID:           "sig-1",
		Language:     "go",
		Version:      "1.0",
		Description:  "test",
		Tags:         []string{"crypto"},
		Priority:     5.0,
		Metadata:     map[string]any{"source": "test"},
		RuleJSON:     `{"pattern": "md5"}`,
		PatternsJSON: `["import md5"]`,
	}
	if err := store.CreateSignature(context.Background(), sig); err != nil {
		t.Fatalf("CreateSignature: %v", err)
	}
	got, err := store.GetSignature(context.Background(), "sig-1")
	if err != nil {
		t.Fatalf("GetSignature: %v", err)
	}
	if got == nil || got.Language != "go" {
		t.Fatalf("GetSignature returned wrong signature")
	}
	sig.Priority = 6.0
	if err := store.UpdateSignature(context.Background(), sig); err != nil {
		t.Fatalf("UpdateSignature: %v", err)
	}
	got, err = store.GetSignature(context.Background(), "sig-1")
	if err != nil {
		t.Fatalf("GetSignature after update: %v", err)
	}
	if got.Priority != 6.0 {
		t.Fatalf("expected Priority 6.0, got %v", got.Priority)
	}
	if err := store.DeleteSignature(context.Background(), "sig-1"); err != nil {
		t.Fatalf("DeleteSignature: %v", err)
	}
	got, err = store.GetSignature(context.Background(), "sig-1")
	if err != nil {
		t.Fatalf("GetSignature after delete: %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil after delete")
	}
	sigs, err := store.ListSignatures(context.Background(), "go", 10, 0)
	if err != nil {
		t.Fatalf("ListSignatures: %v", err)
	}
	_ = sigs
	_, err = store.SearchSignatures(context.Background(), "go", "crypto", nil, 10)
	if err != nil {
		t.Fatalf("SearchSignatures: %v", err)
	}
}

func TestSQLiteListScanJobs(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	store, err := NewSQLiteStore(config.SQLiteConfig{Path: dbPath})
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	defer func() { _ = store.Close() }()

	for i := 0; i < 3; i++ {
		job := models.ScanJob{
			ID:                uuid.Must(uuid.FromString(fmt.Sprintf("11111111-1111-1111-1111-11111111111%d", i))),
			GitURL:            "https://example.com/repo",
			ProjectIdentifier: "proj",
			Status:            models.ScanStatusCompleted,
			CreatedAt:         time.Now().UTC(),
			Metadata:          map[string]any{},
		}
		if err := store.CreateScanJob(context.Background(), job); err != nil {
			t.Fatalf("CreateScanJob: %v", err)
		}
	}
	jobs, err := store.ListScanJobs(context.Background(), 10, 0)
	if err != nil {
		t.Fatalf("ListScanJobs: %v", err)
	}
	if len(jobs) != 3 {
		t.Fatalf("expected 3 jobs, got %d", len(jobs))
	}
}

func TestFailStaleInlineJobs(t *testing.T) {
	st, err := NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	if err := st.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	mk := func(id string, meta map[string]any) uuid.UUID {
		u := uuid.Must(uuid.FromString(id))
		if err := st.CreateScanJob(ctx, models.ScanJob{ID: u, ProjectIdentifier: "p", Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: meta}); err != nil {
			t.Fatal(err)
		}
		return u
	}
	inline := mk("cccccccc-cccc-cccc-cccc-cccccccccccc", map[string]any{"executor": "inline"})
	queued := mk("dddddddd-dddd-dddd-dddd-dddddddddddd", map[string]any{"scanType": "sourcecode"})
	hourAgo := time.Now().UTC().Add(-time.Hour)
	for _, id := range []uuid.UUID{inline, queued} {
		if err := st.UpdateScanStatus(ctx, id, models.ScanStatusRunning, &hourAgo, nil); err != nil {
			t.Fatal(err)
		}
	}
	n, err := st.FailStaleInlineJobs(ctx, time.Now().UTC().Add(-time.Minute), "interrupted")
	if err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	got, _ := st.GetScanJob(ctx, inline)
	if got.Status != models.ScanStatusFailed || got.Metadata["error"] != "interrupted" {
		t.Fatalf("inline job: status=%q meta=%v", got.Status, got.Metadata)
	}
	other, _ := st.GetScanJob(ctx, queued)
	if other.Status != models.ScanStatusRunning {
		t.Fatalf("queued job touched: %q", other.Status)
	}
	// requeue must leave inline jobs alone and requeue queue jobs
	n, err = st.RequeueStaleRunningScanJobs(ctx, time.Now().UTC().Add(-time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("requeue n=%d err=%v", n, err)
	}
}

func newJobStore(t *testing.T) *sqliteStore {
	t.Helper()
	st, err := NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "test.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

func mkJob(t *testing.T, st Store, name string, created time.Time, status string, meta map[string]any) uuid.UUID {
	t.Helper()
	id := uuid.NewV5(models.NamespaceUUID, name)
	if err := st.CreateScanJob(context.Background(), models.ScanJob{ID: id, ProjectIdentifier: "p", Status: status, CreatedAt: created, Metadata: meta}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestHeartbeat_KeepsJobsFromStaleHandling(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	hourAgo := time.Now().UTC().Add(-time.Hour)
	queued := mkJob(t, st, "q", hourAgo, models.ScanStatusPending, map[string]any{"scanType": "sourcecode"})
	inline := mkJob(t, st, "i", hourAgo, models.ScanStatusPending, map[string]any{"executor": "inline"})
	for _, id := range []uuid.UUID{queued, inline} {
		if err := st.UpdateScanStatus(ctx, id, models.ScanStatusRunning, &hourAgo, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := st.HeartbeatScanJob(ctx, id, "", time.Now().UTC()); err != nil {
			t.Fatalf("HeartbeatScanJob: %v", err)
		}
	}
	cutoff := time.Now().UTC().Add(-time.Minute)
	if n, err := st.RequeueStaleRunningScanJobs(ctx, cutoff); err != nil || n != 0 {
		t.Fatalf("requeue n=%d err=%v, want 0", n, err)
	}
	if n, err := st.FailStaleInlineJobs(ctx, cutoff, "interrupted"); err != nil || n != 0 {
		t.Fatalf("fail inline n=%d err=%v, want 0", n, err)
	}
}

func TestFinishScanJob_OnlyWhenRunning(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	id := mkJob(t, st, "f", time.Now().UTC(), models.ScanStatusPending, nil)
	now := time.Now().UTC()
	ok, err := st.FinishScanJob(ctx, id, "", models.ScanStatusCompleted, "", now)
	if err != nil || ok {
		t.Fatalf("pending job finished: ok=%v err=%v", ok, err)
	}
	if err := st.UpdateScanStatus(ctx, id, models.ScanStatusRunning, &now, nil); err != nil {
		t.Fatal(err)
	}
	ok, err = st.FinishScanJob(ctx, id, "", models.ScanStatusCompleted, "", now)
	if err != nil || !ok {
		t.Fatalf("running job not finished: ok=%v err=%v", ok, err)
	}
	if j, _ := st.GetScanJob(ctx, id); j.Status != models.ScanStatusCompleted || j.FinishedAt == nil {
		t.Fatalf("job %+v", j)
	}
}

func TestClaim_InlineRowsDoNotStarveQueueJob(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour)
	const limit = 3
	for i := 0; i < limit+1; i++ {
		mkJob(t, st, fmt.Sprintf("inl%d", i), base.Add(time.Duration(i)*time.Second), models.ScanStatusPending, map[string]any{"executor": "inline"})
	}
	q := mkJob(t, st, "queue", base.Add(time.Minute), models.ScanStatusPending, map[string]any{"scanType": "sourcecode"})
	job, ok, err := st.ClaimPendingScanJob(ctx, time.Now().UTC(), limit)
	if err != nil || !ok || job.ID != q {
		t.Fatalf("claim: job=%v ok=%v err=%v", job, ok, err)
	}
}

func TestEnsureSchema_ToleratesConcurrentHeartbeatColumn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	createLegacyDB(t, path)
	st, err := NewSQLiteStore(config.SQLiteConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	// Simulate a second process adding the column between our check and ALTER.
	afterHeartbeatCheck = func() {
		if _, err := st.db.Exec("ALTER TABLE scan_jobs ADD COLUMN heartbeat_at TEXT"); err != nil {
			t.Errorf("simulated peer alter: %v", err)
		}
	}
	defer func() { afterHeartbeatCheck = nil }()
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatalf("EnsureSchema must tolerate duplicate column: %v", err)
	}
}

func createLegacyDB(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", sqliteFileURI(path, runtime.GOOS))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`CREATE TABLE scan_jobs (
		scan_id TEXT PRIMARY KEY, git_url TEXT, project_identifier TEXT, branch TEXT, revision TEXT,
		status TEXT NOT NULL DEFAULT 'pending', requested_by TEXT, created_at TEXT NOT NULL,
		started_at TEXT, finished_at TEXT, metadata_json TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestLegacyDB_RunningRowRequeuedByStartedAt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	createLegacyDB(t, path)
	raw, err := sql.Open("sqlite", sqliteFileURI(path, runtime.GOOS))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	id := "22222222-2222-2222-2222-222222222222"
	if _, err := raw.Exec(`INSERT INTO scan_jobs (scan_id, status, created_at, started_at, metadata_json) VALUES (?, 'RUNNING', ?, ?, '{}')`, id, old, old); err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()

	st, err := NewSQLiteStore(config.SQLiteConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	for i := 0; i < 2; i++ {
		if err := st.EnsureSchema(context.Background()); err != nil {
			t.Fatalf("EnsureSchema #%d: %v", i+1, err)
		}
	}
	n, err := st.RequeueStaleRunningScanJobs(context.Background(), time.Now().UTC().Add(-time.Minute))
	if err != nil || n != 1 {
		t.Fatalf("requeued %d, err %v; want 1", n, err)
	}
	j, _ := st.GetScanJob(context.Background(), uuid.Must(uuid.FromString(id)))
	if j == nil || j.Status != models.ScanStatusPending {
		t.Fatalf("job after requeue: %+v", j)
	}
}

func TestSQLiteUpdateScanMetadata_MergesIntoExisting(t *testing.T) {
	st, err := NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	ctx := context.Background()
	if err := st.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	id := uuid.Must(uuid.NewV4())
	if err := st.CreateScanJob(ctx, models.ScanJob{ID: id, Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(),
		Metadata: map[string]any{"scanType": "sourcecode", "executor": "inline"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateScanMetadata(ctx, id, map[string]any{"cbomId": "c1", "executor": "inline"}); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetScanJob(ctx, id)
	if got.Metadata["scanType"] != "sourcecode" || got.Metadata["cbomId"] != "c1" || got.Metadata["executor"] != "inline" {
		t.Fatalf("metadata not merged: %v", got.Metadata)
	}
}

// TestClaimToken_StaleOwnerIsRejected: worker A claims, its lease expires, the
// job is requeued and worker B claims it. A's heartbeat and finish are
// rejected; B's succeed.
func TestClaimToken_StaleOwnerIsRejected(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	id := mkJob(t, st, "tok", time.Now().UTC().Add(-time.Hour), models.ScanStatusPending, map[string]any{"scanType": "sourcecode"})

	a, ok, err := st.ClaimPendingScanJob(ctx, time.Now().UTC().Add(-time.Hour), 1)
	if err != nil || !ok || a.ClaimToken == "" {
		t.Fatalf("claim A: ok=%v err=%v job=%+v", ok, err, a)
	}
	if n, err := st.RequeueStaleRunningScanJobs(ctx, time.Now().UTC().Add(-time.Minute)); err != nil || n != 1 {
		t.Fatalf("requeue n=%d err=%v", n, err)
	}
	b, ok, err := st.ClaimPendingScanJob(ctx, time.Now().UTC(), 1)
	if err != nil || !ok || b.ID != id {
		t.Fatalf("claim B: ok=%v err=%v", ok, err)
	}
	if b.ClaimToken == "" || b.ClaimToken == a.ClaimToken {
		t.Fatalf("tokens must differ: a=%q b=%q", a.ClaimToken, b.ClaimToken)
	}

	if applied, err := st.HeartbeatScanJob(ctx, id, a.ClaimToken, time.Now().UTC()); err != nil || applied {
		t.Fatalf("stale heartbeat applied=%v err=%v", applied, err)
	}
	if applied, err := st.FinishScanJob(ctx, id, a.ClaimToken, models.ScanStatusFailed, "stale boom", time.Now().UTC()); err != nil || applied {
		t.Fatalf("stale finish applied=%v err=%v", applied, err)
	}
	if j, _ := st.GetScanJob(ctx, id); j.Status != models.ScanStatusRunning {
		t.Fatalf("stale finish changed status to %q", j.Status)
	}
	if applied, err := st.HeartbeatScanJob(ctx, id, b.ClaimToken, time.Now().UTC()); err != nil || !applied {
		t.Fatalf("owner heartbeat applied=%v err=%v", applied, err)
	}
	if applied, err := st.FinishScanJob(ctx, id, b.ClaimToken, models.ScanStatusCompleted, "", time.Now().UTC()); err != nil || !applied {
		t.Fatalf("owner finish applied=%v err=%v", applied, err)
	}
}

func TestClaimToken_RequeueClearsAndJSONHidesToken(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	if err := st.EnsureSchema(ctx); err != nil { // idempotent migration
		t.Fatal(err)
	}
	mkJob(t, st, "tok2", time.Now().UTC(), models.ScanStatusPending, map[string]any{"scanType": "sourcecode"})
	a, _, _ := st.ClaimPendingScanJob(ctx, time.Now().UTC().Add(-time.Hour), 1)
	if b, _ := json.Marshal(a); strings.Contains(string(b), a.ClaimToken) {
		t.Fatalf("token leaked in JSON: %s", b)
	}
	if _, err := st.RequeueStaleRunningScanJobs(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var tok sql.NullString
	if err := st.db.QueryRowContext(ctx, "SELECT claim_token FROM scan_jobs WHERE scan_id = ?", a.ID.String()).Scan(&tok); err != nil || tok.Valid {
		t.Fatalf("token after requeue: %+v err=%v", tok, err)
	}
}

func TestFinishScanJob_ErrorFencedByTokenAndClearsToken(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	id := mkJob(t, st, "fe", time.Now().UTC().Add(-time.Hour), models.ScanStatusPending, map[string]any{"scanType": "sourcecode", "keep": "me"})
	a, _, _ := st.ClaimPendingScanJob(ctx, time.Now().UTC().Add(-time.Hour), 1)
	if _, err := st.RequeueStaleRunningScanJobs(ctx, time.Now().UTC().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	b, _, _ := st.ClaimPendingScanJob(ctx, time.Now().UTC(), 1)
	if ok, err := st.FinishScanJob(ctx, id, a.ClaimToken, models.ScanStatusFailed, "stale boom", time.Now().UTC()); err != nil || ok {
		t.Fatalf("stale finish ok=%v err=%v", ok, err)
	}
	if j, _ := st.GetScanJob(ctx, id); j.Metadata["error"] != nil {
		t.Fatalf("stale worker wrote error: %+v", j.Metadata)
	}
	if ok, err := st.FinishScanJob(ctx, id, b.ClaimToken, models.ScanStatusFailed, "real boom", time.Now().UTC()); err != nil || !ok {
		t.Fatalf("owner finish ok=%v err=%v", ok, err)
	}
	j, _ := st.GetScanJob(ctx, id)
	if j.Metadata["error"] != "real boom" || j.Metadata["keep"] != "me" || j.Status != models.ScanStatusFailed {
		t.Fatalf("job %+v", j)
	}
	var tok sql.NullString
	if err := st.db.QueryRowContext(ctx, "SELECT claim_token FROM scan_jobs WHERE scan_id = ?", id.String()).Scan(&tok); err != nil || tok.Valid {
		t.Fatalf("token after finish: %+v err=%v", tok, err)
	}
}

func TestClaimToken_IsRandomV4(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	mkJob(t, st, "v4", time.Now().UTC(), models.ScanStatusPending, map[string]any{"scanType": "sourcecode"})
	a, _, _ := st.ClaimPendingScanJob(ctx, time.Now().UTC(), 1)
	if u, err := uuid.FromString(a.ClaimToken); err != nil || u.Version() != 4 {
		t.Fatalf("token %q version=%v err=%v", a.ClaimToken, u.Version(), err)
	}
}

func TestFinishScanJob_ErrorKeptWhenMetadataIsNull(t *testing.T) {
	st := newJobStore(t)
	ctx := context.Background()
	// "null": a typed-nil map is marshalled as JSON null; "": SQL NULL.
	for i, stored := range []string{"null", ""} {
		id := mkJob(t, st, fmt.Sprintf("nullmeta-%d", i), time.Now().UTC().Add(-time.Hour), models.ScanStatusPending, map[string]any(nil))
		if stored == "" {
			if _, err := st.db.ExecContext(ctx, "UPDATE scan_jobs SET metadata_json = NULL WHERE scan_id = ?", id.String()); err != nil {
				t.Fatal(err)
			}
		}
		j, ok, err := st.ClaimPendingScanJob(ctx, time.Now().UTC(), 1)
		if err != nil || !ok || j.ID != id {
			t.Fatalf("%q: claim ok=%v err=%v", stored, ok, err)
		}
		if ok, err := st.FinishScanJob(ctx, id, j.ClaimToken, models.ScanStatusFailed, "boom", time.Now().UTC()); err != nil || !ok {
			t.Fatalf("%q: finish ok=%v err=%v", stored, ok, err)
		}
		got, err := st.GetScanJob(ctx, id)
		if err != nil || got.Status != models.ScanStatusFailed || got.Metadata["error"] != "boom" {
			t.Fatalf("%q: error dropped: %+v err=%v", stored, got, err)
		}
	}
}
