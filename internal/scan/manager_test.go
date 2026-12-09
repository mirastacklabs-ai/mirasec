package scan

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestProcessManager_StopMidJobLeavesJobFailed(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, bus.New(st.AppendEvent, 0), DispatchInline)
	started := make(chan struct{})
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	_ = pm.Stop(context.Background())
	j, _ := st.GetScanJob(context.Background(), id)
	if j.Status != models.ScanStatusFailed || j.FinishedAt == nil {
		t.Fatalf("job after Stop: %+v", j)
	}
}

func TestProcessManager_QueueModeStripsCallerExecutor(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchQueue)
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git", Metadata: map[string]any{"executor": "inline"}})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := st.GetScanJob(context.Background(), id)
	if _, has := j.Metadata["executor"]; has {
		t.Fatalf("executor survived in queue mode: %v", j.Metadata)
	}
	eid, _, err := pm.RequestEndpointScan(context.Background(), "example.com:443", "", false, "")
	if err != nil {
		t.Fatal(err)
	}
	if j, _ := st.GetScanJob(context.Background(), eid); j.Metadata["executor"] != nil {
		t.Fatalf("endpoint job executor: %v", j.Metadata)
	}
}

func TestProcessManager_LaunchAfterStopErrors(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchInline)
	_ = pm.Stop(context.Background())
	if _, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"}); err == nil {
		t.Fatal("RequestScan after Stop must error")
	}
	if _, _, err := pm.RequestEndpointScan(context.Background(), "example.com:443", "", false, ""); err == nil {
		t.Fatal("RequestEndpointScan after Stop must error")
	}
}

func TestRequestScan_DefaultsProjectIdentifierFromRepoName(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchQueue)
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{GitURL: "https://example.com/org/repo.git"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	job, _ := st.GetScanJob(context.Background(), id)
	if job.ProjectIdentifier != "repo" {
		t.Fatalf("projectIdentifier = %q, want repo", job.ProjectIdentifier)
	}
}

func TestRequestScan_RequiresExactlyOneSource(t *testing.T) {
	pm := NewProcessManager(&fakeEngine{}, newSQLite(t), nil, DispatchQueue)
	ctx := context.Background()
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", GitURL: "https://x/y.git", Path: "/tmp/y"}); err == nil || err.Error() != "exactly one of gitUrl or path is required" {
		t.Fatalf("both set: err = %v", err)
	}
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p"}); err == nil || err.Error() != "exactly one of gitUrl or path is required" {
		t.Fatalf("neither set: err = %v", err)
	}
}

func TestRequestScan_RejectsFileAndMissingPaths(t *testing.T) {
	pm := NewProcessManager(&fakeEngine{}, newSQLite(t), nil, DispatchQueue)
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", Path: file}); err == nil {
		t.Fatal("a regular file must be rejected")
	}
	if _, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", Path: filepath.Join(t.TempDir(), "nope")}); err == nil {
		t.Fatal("a missing path must be rejected")
	}
}

func TestRequestScan_CallerMetadataCannotSetLocalPath(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchQueue)
	meta := map[string]any{"path": "/etc", localPathKey: "/etc"}
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{GitURL: "https://example.com/org/repo.git", Metadata: meta})
	if err != nil {
		t.Fatal(err)
	}
	lastJob, _ := st.GetScanJob(context.Background(), id)
	if _, ok := lastJob.Metadata[localPathKey]; ok {
		t.Fatalf("caller-supplied local path survived: %v", lastJob.Metadata)
	}
	if in := pm.engineInput(*lastJob); in["path"] != nil || in["repo"] != "https://example.com/org/repo.git" {
		t.Fatalf("engine input = %v", in)
	}
	dir := t.TempDir()
	id, _, err = pm.RequestScan(context.Background(), ScanRequest{Path: dir, Metadata: map[string]any{localPathKey: "/etc"}})
	if err != nil {
		t.Fatal(err)
	}
	lastJob, _ = st.GetScanJob(context.Background(), id)
	if lastJob.Metadata[localPathKey] != dir {
		t.Fatalf("metadata local path = %v, want %s", lastJob.Metadata[localPathKey], dir)
	}
	if got := pm.engineInput(*lastJob)["path"]; got != dir {
		t.Fatalf("engine path = %v, want %s", got, dir)
	}
}

func TestScanRequest_PathIsNotDecodedFromJSON(t *testing.T) {
	var req ScanRequest
	if err := json.Unmarshal([]byte(`{"gitUrl":"https://x/y.git","path":"/etc"}`), &req); err != nil {
		t.Fatal(err)
	}
	if req.Path != "" {
		t.Fatalf("Path decoded from JSON: %q", req.Path)
	}
}

// beatStore counts heartbeats on top of a real SQLite store.
type queueStore interface {
	store.Store
	store.ScanJobQueue
}

type beatStore struct {
	queueStore
	beats atomic.Int32
}

func (b *beatStore) HeartbeatScanJob(ctx context.Context, id uuid.UUID, token string, at time.Time) (bool, error) {
	b.beats.Add(1)
	return b.queueStore.HeartbeatScanJob(ctx, id, token, at)
}

func TestHeartbeat_SetLeaseAfterStartTakesEffect(t *testing.T) {
	bs := &beatStore{queueStore: newSQLite(t)}
	pm := NewProcessManager(&fakeEngine{}, bs, nil, DispatchInline) // default lease 300s
	release := make(chan struct{})
	started := make(chan struct{})
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		close(started)
		<-release
		return nil
	})
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	pm.SetLease(90 * time.Millisecond) // interval 30ms, set after the job started
	deadline := time.Now().Add(5 * time.Second)
	for bs.beats.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	close(release)
	if bs.beats.Load() < 2 {
		t.Fatalf("only %d heartbeats after SetLease", bs.beats.Load())
	}
	waitStatus(t, bs, id, models.ScanStatusCompleted)
	_ = pm.Stop(context.Background())
}

func TestStop_QueueModeJobEndsFailedNotRunning(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, bus.New(st.AppendEvent, 0), DispatchQueue)
	started := make(chan struct{})
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	job, ok, err := st.ClaimPendingScanJob(context.Background(), time.Now().UTC(), 1)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	done := make(chan struct{})
	go func() {
		_ = pm.RunClaimedJob(context.Background(), *job) // caller ctx never ends: Stop must cancel it
		close(done)
	}()
	<-started
	_ = pm.Stop(context.Background()) // must wait for the claimed job
	// Stop returns when the job's wg slot is released, which happens just before
	// RunClaimedJob returns to the goroutine above, so the guarantee to assert is
	// the terminal write, not that goroutine's close(done).
	j, _ := st.GetScanJob(context.Background(), id)
	if j.Status != models.ScanStatusFailed {
		t.Fatalf("Stop returned before the claimed job finished: status %q, want FAILED", j.Status)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunClaimedJob did not return")
	}
}

func TestRunClaimedJob_AfterStopErrors(t *testing.T) {
	pm := NewProcessManager(&fakeEngine{}, newSQLite(t), nil, DispatchQueue)
	_ = pm.Stop(context.Background())
	if err := pm.RunClaimedJob(context.Background(), models.ScanJob{ID: uuid.Must(uuid.NewV4())}); err == nil {
		t.Fatal("RunClaimedJob after Stop must error")
	}
}

func TestCancelScan_MarksFailedCancelled(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchInline)
	started := make(chan struct{})
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	id, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	if !pm.CancelScan(id) {
		t.Fatal("CancelScan returned false for a running job")
	}
	waitStatus(t, st, id, models.ScanStatusFailed)
	j, _ := st.GetScanJob(context.Background(), id)
	if j.Metadata["error"] != "cancelled" {
		t.Fatalf("metadata.error = %v, want cancelled", j.Metadata["error"])
	}
	if pm.CancelScan(id) {
		t.Fatal("CancelScan must return false once the job is done")
	}
	_ = pm.Stop(context.Background())
}

func TestRunJob_FailureRecordsErrorInMetadata(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchInline)
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error { return errors.New("boom") })
	id, _, _ := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	waitStatus(t, st, id, models.ScanStatusFailed)
	j, _ := st.GetScanJob(context.Background(), id)
	if j.Metadata["error"] != "boom" || j.Metadata["executor"] != "inline" {
		t.Fatalf("metadata = %v", j.Metadata)
	}
	_ = pm.Stop(context.Background())
}

func TestStop_HonoursContextDeadline(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchInline)
	started := make(chan struct{})
	release := make(chan struct{})
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		close(started)
		<-release // ignores cancellation: a stuck job
		return nil
	})
	if _, _, err := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"}); err != nil {
		t.Fatal(err)
	}
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	res := make(chan error, 1)
	go func() { res <- pm.Stop(ctx) }()
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("Stop should report the deadline")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Stop ignored its context")
	}
	close(release)
}

func TestRunJob_PanicMarksFailedWithoutStack(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, nil, DispatchInline)
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error { panic("parser exploded") })
	id, _, _ := pm.RequestScan(context.Background(), ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	waitStatus(t, st, id, models.ScanStatusFailed)
	j, _ := st.GetScanJob(context.Background(), id)
	msg, _ := j.Metadata["error"].(string)
	if !strings.Contains(msg, "parser exploded") || strings.Contains(msg, "goroutine") || strings.Contains(msg, ".go:") {
		t.Fatalf("error = %q, want panic message without stack", msg)
	}
	_ = pm.Stop(context.Background())
}

// A worker whose claim was lost (lease expired, job requeued and reclaimed)
// stops, writes nothing terminal and leaves the job to its new owner.
func TestRunClaimedJob_LostClaimStopsWithoutTerminalWrite(t *testing.T) {
	st := newSQLite(t)
	pm := NewProcessManager(&fakeEngine{}, st, bus.New(st.AppendEvent, 0), DispatchQueue)
	t.Cleanup(func() { _ = pm.Stop(context.Background()) })
	pm.SetLease(90 * time.Millisecond) // heartbeat every 30ms
	started := make(chan struct{})
	runnerDone := make(chan struct{})
	pm.SetRunner(ScanTypeSourceCode, func(ctx context.Context, job models.ScanJob) error {
		close(started)
		<-ctx.Done() // returns only when the heartbeat cancels it
		close(runnerDone)
		return ctx.Err()
	})
	ctx := context.Background()
	id, _, err := pm.RequestScan(ctx, ScanRequest{ProjectIdentifier: "p", GitURL: "https://example.com/r.git"})
	if err != nil {
		t.Fatal(err)
	}
	a, ok, err := st.ClaimPendingScanJob(ctx, time.Now().UTC(), 1)
	if err != nil || !ok {
		t.Fatalf("claim A: %v %v", ok, err)
	}
	done := make(chan error, 1)
	go func() { done <- pm.RunClaimedJob(ctx, *a) }()
	<-started
	// Take the job away: requeue everything and let worker B claim it.
	if n, err := st.RequeueStaleRunningScanJobs(ctx, time.Now().UTC().Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("requeue n=%d err=%v", n, err)
	}
	b, ok, err := st.ClaimPendingScanJob(ctx, time.Now().UTC(), 1)
	if err != nil || !ok {
		t.Fatalf("claim B: %v %v", ok, err)
	}
	select {
	case <-runnerDone:
	case <-time.After(5 * time.Second):
		t.Fatal("worker A kept running after losing its claim")
	}
	select {
	case <-done: //nolint:errcheck // the stale worker's error (cancellation) is not under test
	case <-time.After(5 * time.Second):
		t.Fatal("RunClaimedJob A did not return")
	}
	j, _ := st.GetScanJob(ctx, id)
	if j.Status != models.ScanStatusRunning || j.FinishedAt != nil {
		t.Fatalf("stale worker wrote terminal state: %+v", j)
	}
	if _, has := j.Metadata["error"]; has {
		t.Fatalf("stale worker recorded an error: %+v", j.Metadata)
	}
	if applied, err := st.FinishScanJob(ctx, id, b.ClaimToken, models.ScanStatusCompleted, "", time.Now().UTC()); err != nil || !applied {
		t.Fatalf("owner finish applied=%v err=%v", applied, err)
	}
}
