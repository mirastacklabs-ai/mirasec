package git

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func commitFile(t *testing.T, r *gg.Repository, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	w, _ := r.Worktree()
	if _, err := w.Add(name); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Commit("add "+name, &gg.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Now()}}); err != nil {
		t.Fatal(err)
	}
}

// fixtureBare builds a bare repo with default branch "trunk" (3 commits) and
// a "feature" branch holding feature.txt.
func fixtureBare(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	r, err := gg.PlainInit(work, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Storer.SetReference(plumbing.NewSymbolicReference(plumbing.HEAD, plumbing.NewBranchReferenceName("trunk"))); err != nil {
		t.Fatal(err)
	}
	commitFile(t, r, work, "a.txt", "1")
	commitFile(t, r, work, "b.txt", "2")
	commitFile(t, r, work, "c.txt", "3")
	w, _ := r.Worktree()
	if err := w.Checkout(&gg.CheckoutOptions{Branch: plumbing.NewBranchReferenceName("feature"), Create: true}); err != nil {
		t.Fatal(err)
	}
	commitFile(t, r, work, "feature.txt", "f")
	if err := w.Checkout(&gg.CheckoutOptions{Branch: plumbing.NewBranchReferenceName("trunk")}); err != nil {
		t.Fatal(err)
	}
	bare := filepath.Join(root, "remote.git")
	// A mirror clone copies refs/heads/* as is (a plain bare clone would only
	// keep the checked-out branch under refs/heads and file the rest under
	// refs/remotes/origin), so the remote serves both branches.
	if _, err := gg.PlainClone(bare, true, &gg.CloneOptions{URL: work, Mirror: true}); err != nil {
		t.Fatal(err)
	}
	br, err := gg.PlainOpen(bare)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []string{"trunk", "feature"} {
		if _, err := br.Reference(plumbing.NewBranchReferenceName(b), true); err != nil {
			t.Fatalf("fixture lacks branch %s in the bare repo: %v", b, err)
		}
	}
	return bare
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestClone_RequestedBranchIsCheckedOut(t *testing.T) {
	bare := fixtureBare(t)
	dest := filepath.Join(t.TempDir(), "c")
	res, err := New().Clone(context.Background(), bare, nil, dest, CloneOptions{Branch: "feature"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Branch != "feature" || !exists(filepath.Join(dest, "feature.txt")) {
		t.Fatalf("branch=%q feature.txt=%v", res.Branch, exists(filepath.Join(dest, "feature.txt")))
	}
}

func TestClone_NoBranchUsesDefaultAndRecordsIt(t *testing.T) {
	bare := fixtureBare(t)
	dest := filepath.Join(t.TempDir(), "c")
	res, err := New().Clone(context.Background(), bare, nil, dest, CloneOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Branch != "trunk" {
		t.Fatalf("recorded branch %q, want trunk", res.Branch)
	}
	if exists(filepath.Join(dest, "feature.txt")) || !exists(filepath.Join(dest, "c.txt")) {
		t.Fatal("expected default branch content")
	}
}

func TestClone_IsShallowSingleBranch(t *testing.T) {
	bare := fixtureBare(t)
	dest := filepath.Join(t.TempDir(), "c")
	if _, err := New().Clone(context.Background(), bare, nil, dest, CloneOptions{}); err != nil {
		t.Fatal(err)
	}
	r, err := gg.PlainOpen(dest)
	if err != nil {
		t.Fatal(err)
	}
	it, _ := r.Log(&gg.LogOptions{})
	n := 0
	_ = it.ForEach(func(*object.Commit) error { n++; return nil })
	if n != 1 {
		t.Fatalf("clone has %d commits, want depth 1", n)
	}
	refs, _ := r.References()
	_ = refs.ForEach(func(ref *plumbing.Reference) error {
		if strings.Contains(ref.Name().String(), "feature") {
			t.Errorf("single-branch clone fetched %s", ref.Name())
		}
		return nil
	})
}

func TestClone_UnknownBranchFails(t *testing.T) {
	bare := fixtureBare(t)
	dest := filepath.Join(t.TempDir(), "c")
	if _, err := New().Clone(context.Background(), bare, nil, dest, CloneOptions{Branch: "nope"}); err == nil {
		t.Fatal("expected error for missing branch")
	}
}

func TestClone_TimeoutAndSizeCap(t *testing.T) {
	bare := fixtureBare(t)
	dest := filepath.Join(t.TempDir(), "c")
	if _, err := New().Clone(context.Background(), bare, nil, dest, CloneOptions{Timeout: time.Nanosecond}); err == nil {
		t.Fatal("expected timeout error")
	}
	dest2 := filepath.Join(t.TempDir(), "c")
	_, err := New().Clone(context.Background(), bare, nil, dest2, CloneOptions{MaxBytes: 1})
	if err == nil || !strings.Contains(err.Error(), "size") {
		t.Fatalf("expected size cap error, got %v", err)
	}
	if exists(dest2) {
		t.Fatal("oversized clone must be removed")
	}
}
