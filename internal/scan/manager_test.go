package scan

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/bus"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

type fakeEngine struct{ calls atomic.Int32 }

func (f *fakeEngine) Name() string                    { return "fake" }
func (f *fakeEngine) Start(ctx context.Context) error { return nil }
func (f *fakeEngine) Stop(ctx context.Context) error  { return nil }
func (f *fakeEngine) ProcessScan(ctx context.Context, input any) (string, error) {
	f.calls.Add(1)
	return "ok", nil
}

func newSQLite(t *testing.T) interface {
	store.Store
	store.ScanJobQueue
} {
	t.Helper()
	st, err := store.NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func waitStatus(t *testing.T, st store.Store, id uuid.UUID, want string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if j, _ := st.GetScanJob(context.Background(), id); j != nil && j.Status == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	j, _ := st.GetScanJob(context.Background(), id)
	t.Fatalf("job never reached %s: %+v", want, j)
}

func TestProcessManager_InlineRunsAndPublishes(t *testing.T) {
	st := newSQLite(t)
	b := bus.New(st.AppendEvent, 0)
	eng := &fakeEngine{}
	pm := NewProcessManager(eng, st, b, DispatchInline)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := b.Subscribe(ctx, uuid.Nil)

	id, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for len(seen) < 2 {
		select {
		case ev := <-ch:
			if ev.Type != "scan.status" {
				t.Fatalf("type %q", ev.Type)
			}
			seen = append(seen, ev.Payload["status"].(string))
		case <-time.After(3 * time.Second):
			t.Fatalf("timeout, saw %v", seen)
		}
	}
	if seen[0] != models.ScanStatusRunning || seen[1] != models.ScanStatusCompleted {
		t.Fatalf("statuses %v", seen)
	}
	waitStatus(t, st, id, models.ScanStatusCompleted)
	job, _ := st.GetScanJob(ctx, id)
	if job.Metadata["executor"] != "inline" {
		t.Fatalf("executor not marked inline: %v", job.Metadata)
	}
	evs, _ := st.ListEvents(ctx, id, 10)
	if len(evs) != 2 {
		t.Fatalf("persisted %d events, want 2", len(evs))
	}
	_ = pm.Stop(ctx)
}

func TestProcessManager_QueueLeavesPending(t *testing.T) {
	st := newSQLite(t)
	eng := &fakeEngine{}
	pm := NewProcessManager(eng, st, bus.New(st.AppendEvent, 0), DispatchQueue)
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	job, _ := st.GetScanJob(context.Background(), id)
	if job.Status != models.ScanStatusPending {
		t.Fatalf("status %q, want pending", job.Status)
	}
	if eng.calls.Load() != 0 {
		t.Fatal("engine must not run for queued dispatch")
	}
	if _, has := job.Metadata["executor"]; has {
		t.Fatalf("queued job must not be marked inline: %v", job.Metadata)
	}
}
