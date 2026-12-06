package app

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

const fixture = "../../testdata/fixtures/cryptoapp"

func newTestApp(t *testing.T, dir string) *App {
	t.Helper()
	a, err := New(context.Background(), Options{DataDir: dir})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func TestNew_ZeroConfig(t *testing.T) {
	cwd := t.TempDir()
	t.Chdir(cwd)
	dir := t.TempDir()
	a := newTestApp(t, dir)
	if _, err := os.Stat(filepath.Join(dir, "mirasec.db")); err != nil {
		t.Fatalf("mirasec.db not in data dir: %v", err)
	}
	sigs, err := a.ListSignatures(context.Background(), "go")
	if err != nil || len(sigs) == 0 {
		t.Fatalf("signatures seeded: %d, err %v", len(sigs), err)
	}
	if ents, _ := os.ReadDir(cwd); len(ents) != 0 {
		t.Fatalf("New created files in cwd: %v", ents)
	}
}

func TestNew_EnvDataDirAloneDrivesSQLitePath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MIRASEC_DATA_DIR", dir)
	a, err := New(context.Background(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	if _, err := os.Stat(filepath.Join(dir, "mirasec.db")); err != nil {
		t.Fatalf("db not under MIRASEC_DATA_DIR: %v", err)
	}
}

func TestNew_ExplicitSQLitePathWins(t *testing.T) {
	dir := t.TempDir()
	explicit := filepath.Join(t.TempDir(), "x.db")
	t.Setenv("MIRASEC_SQLITE_PATH", explicit)
	a := newTestApp(t, dir)
	_ = a
	if _, err := os.Stat(explicit); err != nil {
		t.Fatalf("explicit path unused: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "mirasec.db")); err == nil {
		t.Fatal("db also created in data dir")
	}
}

func TestNew_ConfigInDataDirAndLeaseWiring(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("storage:\n  job_queue:\n    claim_lease_seconds: 42\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newTestApp(t, dir)
	if got := a.PM.Lease(); got != 42*time.Second {
		t.Fatalf("PM lease %v, want 42s (N01: SetLease in every mode)", got)
	}
}

func TestNew_ExplicitMissingConfigIsError(t *testing.T) {
	_, err := New(context.Background(), Options{DataDir: t.TempDir(), ConfigPath: filepath.Join(t.TempDir(), "nope.yaml")})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestNew_SignaturesDirOverridesEmbedded(t *testing.T) {
	a, err := New(context.Background(), Options{DataDir: t.TempDir(), SignaturesDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	sigs, _ := a.ListSignatures(context.Background(), "go")
	if len(sigs) != 0 {
		t.Fatalf("empty override dir still seeded %d embedded signatures", len(sigs))
	}
}

func TestApp_ScanSourceAndSummary(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	ctx := context.Background()
	id, err := a.ScanSource(ctx, SourceScanRequest{Path: fixture})
	if err != nil {
		t.Fatal(err)
	}
	job, err := a.Wait(ctx, id, 60*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if job.Status != models.ScanStatusCompleted {
		t.Fatalf("status %s: %v", job.Status, job.Metadata)
	}
	s, err := a.Summary(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if s.Vulnerable < 1 || len(s.Top) < 1 {
		t.Fatalf("summary: %+v", s)
	}
	if !regexp.MustCompile(`^[^:]+:\d+$`).MatchString(s.Top[0].Location) {
		t.Fatalf("location %q", s.Top[0].Location)
	}
	if s.CBOMID == uuid.Nil {
		t.Fatal("no CBOM id")
	}
	if env, err := a.CBOMForScan(ctx, id); err != nil || env.ID != s.CBOMID {
		t.Fatalf("CBOMForScan: %v %+v", err, env)
	}
	if env, err := a.CBOMByID(ctx, s.CBOMID); err != nil || env.ScanID != id {
		t.Fatalf("CBOMByID: %v", err)
	}
	list, err := a.ListScans(ctx, 10, "sourcecode")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListScans: %d %v", len(list), err)
	}
	if l, _ := a.ListScans(ctx, 10, "endpoint"); len(l) != 0 {
		t.Fatalf("endpoint filter returned %d", len(l))
	}
}

func TestApp_TwoInstancesSameDataDir(t *testing.T) {
	dir := t.TempDir()
	a1 := newTestApp(t, dir)
	a2 := newTestApp(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch1 := a1.Bus.Subscribe(ctx, uuid.Nil)
	ch2 := a2.Bus.Subscribe(ctx, uuid.Nil)

	type res struct {
		id  uuid.UUID
		job *models.ScanJob
		err error
	}
	run := func(a *App) <-chan res {
		out := make(chan res, 1)
		go func() {
			id, err := a.ScanSource(ctx, SourceScanRequest{Path: fixture})
			if err != nil {
				out <- res{err: err}
				return
			}
			j, err := a.Wait(ctx, id, 90*time.Second, nil)
			out <- res{id, j, err}
		}()
		return out
	}
	r1c, r2c := run(a1), run(a2)
	r1, r2 := <-r1c, <-r2c
	for i, r := range []res{r1, r2} {
		if r.err != nil {
			t.Fatalf("instance %d: %v", i+1, r.err)
		}
		if r.job.Status != models.ScanStatusCompleted {
			t.Fatalf("instance %d: status %s err %v", i+1, r.job.Status, r.job.Metadata["error"])
		}
		if e, _ := r.job.Metadata["error"].(string); strings.Contains(e, "locked") {
			t.Fatalf("instance %d: %s", i+1, e)
		}
	}
	sawRunning := func(ch <-chan models.ProgressEvent, own, other uuid.UUID) {
		t.Helper()
		var ok bool
		for {
			select {
			case ev := <-ch:
				if ev.ScanID == other {
					t.Fatalf("bus saw the other instance's event %v", ev.Type)
				}
				if ev.ScanID == own && ev.Type == "scan.status" && ev.Payload["status"] == models.ScanStatusRunning {
					ok = true
				}
			default:
				if !ok {
					t.Fatal("instance never saw its own running event")
				}
				return
			}
		}
	}
	sawRunning(ch1, r1.id, r2.id)
	sawRunning(ch2, r2.id, r1.id)
}

func slowRunner(started chan<- struct{}) scan.Runner {
	return func(ctx context.Context, job models.ScanJob) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}
}

func TestWait_TimeoutReturnsRunning(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	started := make(chan struct{}, 1)
	a.PM.SetRunner(scan.ScanTypeSourceCode, slowRunner(started))
	id, err := a.ScanSource(context.Background(), SourceScanRequest{Path: fixture})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	job, err := a.Wait(context.Background(), id, 200*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("timeout must not be an error: %v", err)
	}
	if job.Status != models.ScanStatusRunning {
		t.Fatalf("status %s, want RUNNING", job.Status)
	}
}

func TestWait_ContextCancelIsError(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	started := make(chan struct{}, 1)
	a.PM.SetRunner(scan.ScanTypeSourceCode, slowRunner(started))
	id, _ := a.ScanSource(context.Background(), SourceScanRequest{Path: fixture})
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := a.Wait(ctx, id, time.Minute, nil); err == nil {
		t.Fatal("expected context error")
	}
}

func TestCancel_MarksFailedCancelled(t *testing.T) {
	a := newTestApp(t, t.TempDir())
	started := make(chan struct{}, 1)
	a.PM.SetRunner(scan.ScanTypeSourceCode, slowRunner(started))
	id, _ := a.ScanSource(context.Background(), SourceScanRequest{Path: fixture})
	<-started
	if !a.Cancel(id) {
		t.Fatal("Cancel returned false")
	}
	var events int
	job, err := a.Wait(context.Background(), id, 10*time.Second, func(models.ProgressEvent) { events++ })
	if err != nil {
		t.Fatal(err)
	}
	if job.Status != models.ScanStatusFailed || job.Metadata["error"] != "cancelled" {
		t.Fatalf("job: %s %v", job.Status, job.Metadata)
	}
	if a.Cancel(uuid.Must(uuid.NewV4())) {
		t.Fatal("Cancel of unknown scan must be false")
	}
}

func TestNew_FailsStaleInlineJobs(t *testing.T) {
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(config.SQLiteConfig{Path: filepath.Join(dir, "mirasec.db"), WALMode: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().Add(-time.Hour)
	id := uuid.Must(uuid.NewV4())
	if err := st.CreateScanJob(context.Background(), models.ScanJob{ID: id, ProjectIdentifier: "p", Status: models.ScanStatusRunning,
		CreatedAt: old, StartedAt: &old, Metadata: map[string]any{"executor": "inline"}}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	a := newTestApp(t, dir)
	j, err := a.Status(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if j.Status != models.ScanStatusFailed || j.Metadata["error"] != "interrupted" {
		t.Fatalf("stale job: %s %v", j.Status, j.Metadata)
	}
}
