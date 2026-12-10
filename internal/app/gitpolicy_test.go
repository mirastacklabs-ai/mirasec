package app

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	gitscan "github.com/mirastacklabs-ai/mirasec/internal/scan/git"
	"github.com/mirastacklabs-ai/mirasec/internal/store"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

// keepGitTransports restores go-git's process-global protocol table once the
// test (and every App it closed) is done. Register it before the App.
func keepGitTransports(t *testing.T) {
	t.Helper()
	saved := maps.Clone(client.Protocols)
	t.Cleanup(func() {
		for k := range client.Protocols {
			delete(client.Protocols, k)
		}
		maps.Copy(client.Protocols, saved)
	})
}

// netCounter is a resolver and dialer that never touch the network.
type netCounter struct {
	resolves, dials atomic.Int32
	answers         map[string]string
	dial            func(ctx context.Context) (net.Conn, error)
}

func (n *netCounter) policy(restrict bool) func(config.Config) gitscan.Policy {
	return func(config.Config) gitscan.Policy {
		return gitscan.Policy{
			Restrict: restrict,
			Resolve: func(_ context.Context, h string) ([]netip.Addr, error) {
				n.resolves.Add(1)
				if a, ok := n.answers[h]; ok {
					return []netip.Addr{netip.MustParseAddr(a)}, nil
				}
				return nil, errors.New("no such host")
			},
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				n.dials.Add(1)
				if n.dial != nil {
					return n.dial(ctx)
				}
				return nil, errors.New("test dialer: no network")
			},
		}
	}
}

// queueBeforeStart writes pending queue jobs into the data dir's store before
// any App (and so any scan worker) exists, as another instance sharing the
// database or an earlier run would have.
func queueBeforeStart(t *testing.T, dir string, jobs map[string]map[string]any) map[string]uuid.UUID {
	t.Helper()
	st, err := store.NewStore(config.StorageConfig{Driver: "sqlite", SQLite: config.SQLiteConfig{Path: filepath.Join(dir, "mirasec.db")}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.(interface{ Close() error }).Close() }()
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	ids := map[string]uuid.UUID{}
	for name, meta := range jobs {
		gitURL, _ := meta["gitUrl"].(string)
		delete(meta, "gitUrl")
		meta["scanType"] = scan.ScanTypeSourceCode
		id := uuid.NewV5(models.NamespaceUUID, "queued:"+name)
		job := models.ScanJob{ID: id, GitURL: gitURL, ProjectIdentifier: name, Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: meta}
		if err := st.CreateScanJob(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	return ids
}

func waitTerminal(t *testing.T, a *App, id uuid.UUID) *models.ScanJob {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		j, err := a.Store.GetScanJob(context.Background(), id)
		if err == nil && j != nil && isTerminal(j.Status) {
			return j
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("job %s not terminal", id)
	return nil
}

// bareRepo makes a local bare repository with one commit.
func bareRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	r, err := gg.PlainInit(work, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w, _ := r.Worktree()
	if _, err := w.Add("main.go"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit("init", &gg.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	bare := filepath.Join(root, "remote.git")
	if _, err := gg.PlainClone(bare, true, &gg.CloneOptions{URL: work}); err != nil {
		t.Fatal(err)
	}
	return bare
}

// TestRestrictiveApp_RefusesJobsQueuedBeforeStart: jobs written to the queue
// before the instance starts are vetted by the instance that clones them, with
// no network access at all.
func TestRestrictiveApp_RefusesJobsQueuedBeforeStart(t *testing.T) {
	keepGitTransports(t)
	t.Setenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS", "20")
	dir := t.TempDir()
	bare := bareRepo(t)
	ids := queueBeforeStart(t, dir, map[string]map[string]any{
		"ssh":     {"gitUrl": "ssh://git@git.example.com/a/b.git"},
		"private": {"gitUrl": "https://git.internal.example/a/b.git"},
		"file":    {"gitUrl": fileURL(bare)},
		"path":    {"sourcePath": bare},
	})
	nc := &netCounter{answers: map[string]string{"git.internal.example": "10.0.0.5"}}
	a, err := New(context.Background(), Options{DataDir: dir, Dispatch: scan.DispatchQueue, GitPolicy: nc.policy(true)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if !a.GitPolicy().Restrict {
		t.Fatal("policy not recorded")
	}
	for name, id := range ids {
		j := waitTerminal(t, a, id)
		msg, _ := j.Metadata["error"].(string)
		if j.Status != models.ScanStatusFailed || !strings.Contains(msg, "allow-private-git-hosts") {
			t.Errorf("%s: status %s error %q, want a policy refusal", name, j.Status, msg)
		}
	}
	if nc.dials.Load() != 0 {
		t.Fatalf("%d dials attempted", nc.dials.Load())
	}
	if nc.resolves.Load() != 1 { // only git.internal.example is looked up, and refused
		t.Fatalf("resolver ran %d times, want 1", nc.resolves.Load())
	}
}

// TestLoopbackApp_StillClones: an unrestricted (loopback) instance keeps
// today's behaviour: ssh reaches go-git's ssh transport and file clones work.
func TestLoopbackApp_StillClones(t *testing.T) {
	keepGitTransports(t)
	t.Setenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS", "20")
	t.Setenv("SSH_AUTH_SOCK", "")
	sshDefault, httpsDefault := client.Protocols["ssh"], client.Protocols["https"]
	dir := t.TempDir()
	bare := bareRepo(t)
	ids := queueBeforeStart(t, dir, map[string]map[string]any{
		"ssh":  {"gitUrl": "ssh://git@127.0.0.1:1/a/b.git"},
		"file": {"gitUrl": fileURL(bare)},
	})
	nc := &netCounter{}
	a, err := New(context.Background(), Options{DataDir: dir, Dispatch: scan.DispatchQueue, GitPolicy: nc.policy(false)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if client.Protocols["ssh"] != sshDefault || client.Protocols["https"] != httpsDefault {
		t.Fatal("an unrestricted App replaced go-git transports")
	}
	j := waitTerminal(t, a, ids["ssh"])
	if msg, _ := j.Metadata["error"].(string); strings.Contains(msg, "allow-private-git-hosts") || strings.Contains(msg, "refused on this server") {
		t.Fatalf("loopback ssh job refused by policy: %q", msg)
	}
	if j := waitTerminal(t, a, ids["file"]); j.Status != models.ScanStatusCompleted {
		t.Fatalf("loopback file job: %s %v", j.Status, j.Metadata["error"])
	}
}

// TestRestrictiveApp_ShutdownKeepsTransports: closing an App with a clone in
// flight never swaps the restricted transports back (no restore race).
func TestRestrictiveApp_ShutdownKeepsTransports(t *testing.T) {
	keepGitTransports(t)
	t.Setenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS", "20")
	sshDefault := client.Protocols["ssh"]
	dir := t.TempDir()
	ids := queueBeforeStart(t, dir, map[string]map[string]any{"slow": {"gitUrl": "https://slow.example/a/b.git"}})
	inDial := make(chan struct{}, 1)
	nc := &netCounter{answers: map[string]string{"slow.example": "93.184.216.34"}, dial: func(ctx context.Context) (net.Conn, error) {
		select {
		case inDial <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	a, err := New(context.Background(), Options{DataDir: dir, Dispatch: scan.DispatchQueue, GitPolicy: nc.policy(true)})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-inDial:
	case <-time.After(30 * time.Second):
		t.Fatal("clone never dialled")
	}
	if client.Protocols["https"] == githttp.DefaultClient {
		t.Fatal("guarded https not installed while a clone runs")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if client.Protocols["https"] == githttp.DefaultClient || client.Protocols["ssh"] == sshDefault {
		t.Fatal("restricted transports were restored at shutdown")
	}
	if len(ids) != 1 {
		t.Fatal("job not queued")
	}
}

// fileURL builds a well-formed file URL from a local path; on Windows the drive
// letter gets a leading slash (file:///C:/dir), which go-git's file transport accepts.
func fileURL(p string) string {
	p = filepath.ToSlash(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}
