package main

import (
	"bytes"
	"context"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	uuid "github.com/gofrs/uuid/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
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

func openStore(t *testing.T, dir string) store.Store {
	t.Helper()
	st, err := store.NewStore(config.StorageConfig{Driver: "sqlite", SQLite: config.SQLiteConfig{Path: filepath.Join(dir, "mirasec.db")}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.(interface{ Close() error }).Close() })
	if err := st.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestRunServe_NonLoopbackRefusesJobsQueuedBeforeStart: jobs already in the
// queue when a restrictive serve starts (another instance sharing the
// database, or an earlier run with --allow-private-git-hosts) are refused at
// clone time, with no window before the policy is in force.
func TestRunServe_NonLoopbackRefusesJobsQueuedBeforeStart(t *testing.T) {
	keepGitTransports(t)
	t.Setenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS", "20")
	t.Setenv("SSH_AUTH_SOCK", "")
	dir := t.TempDir()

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

	st := openStore(t, dir)
	jobs := map[string]string{"file": fileURL(bare), "ssh": "ssh://git@127.0.0.1:1/a/b.git", "scp": "git@127.0.0.1:a/b.git"}
	ids := map[string]uuid.UUID{}
	for name, u := range jobs {
		id := uuid.NewV5(models.NamespaceUUID, "serve-queued:"+name)
		if err := st.CreateScanJob(context.Background(), models.ScanJob{ID: id, GitURL: u, ProjectIdentifier: name,
			Status: models.ScanStatusPending, CreatedAt: time.Now().UTC(), Metadata: map[string]any{"scanType": scan.ScanTypeSourceCode}}); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}

	ctx, cancel := context.WithCancel(context.Background())
	var errb bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- runServe(ctx, []string{"--data-dir", dir, "--addr", "0.0.0.0:0"}, &bytes.Buffer{}, &errb)
	}()
	defer func() {
		cancel()
		if code := <-done; code != 0 {
			t.Errorf("serve exit %d", code)
		}
		if client.Protocols["https"] == githttp.DefaultClient {
			t.Error("restricted transports restored at shutdown")
		}
	}()
	for name, id := range ids {
		deadline := time.Now().Add(30 * time.Second)
		var j *models.ScanJob
		for time.Now().Before(deadline) {
			if j, _ = st.GetScanJob(context.Background(), id); j != nil && (j.Status == models.ScanStatusFailed || j.Status == models.ScanStatusCompleted) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if j == nil {
			t.Fatalf("%s: job vanished", name)
		}
		msg, _ := j.Metadata["error"].(string)
		if j.Status != models.ScanStatusFailed || !strings.Contains(msg, "allow-private-git-hosts") {
			t.Errorf("%s: status %s error %q, want a policy refusal", name, j.Status, msg)
		}
	}
}

func TestServeGitPolicy_FlagAndConfig(t *testing.T) {
	var cfg config.Config
	if !serveGitPolicy("0.0.0.0:8020", false, cfg).Restrict {
		t.Error("non-loopback not restricted")
	}
	if serveGitPolicy("0.0.0.0:8020", true, cfg).Restrict {
		t.Error("flag ignored")
	}
	if serveGitPolicy("", false, cfg).Restrict {
		t.Error("default loopback restricted")
	}
	cfg.Server.AllowPrivateGitHosts = true
	if serveGitPolicy("0.0.0.0:8020", false, cfg).Restrict {
		t.Error("config key ignored")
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
