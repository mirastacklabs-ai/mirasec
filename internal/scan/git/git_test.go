package git

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func TestGitService_CloneAndListFiles(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatalf("mkdir src failed: %v", err)
	}

	// init a repo in src
	r, err := gg.PlainInit(src, false)
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
	// create a file and commit
	fpath := filepath.Join(src, "README.md")
	if err := os.WriteFile(fpath, []byte("hello"), 0o644); err != nil {
		t.Fatalf("write file failed: %v", err)
	}
	w, err := r.Worktree()
	if err != nil {
		t.Fatalf("worktree failed: %v", err)
	}
	if _, err := w.Add("README.md"); err != nil {
		t.Fatalf("git add failed: %v", err)
	}
	_, err = w.Commit("initial", &gg.CommitOptions{Author: &object.Signature{Name: "tester", Email: "t@example.com", When: time.Now()}})
	if err != nil {
		t.Fatalf("commit failed: %v", err)
	}

	// create a bare clone URL by making the src into a local path (go-git supports filesystem paths)
	// optionally set a dummy branch so clones behave predictably
	_ = r.CreateBranch(&config.Branch{Name: "main"})

	// perform clone
	dest := filepath.Join(tmp, "clone")
	gs := New()
	if _, err := gs.Clone(context.Background(), src, nil, dest, CloneOptions{}); err != nil {
		t.Fatalf("clone failed: %v", err)
	}

	// verify file exists in clone
	got := filepath.Join(dest, "README.md")
	if _, err := os.Stat(got); err != nil {
		t.Fatalf("expected file in clone: %v", err)
	}

	files, err := gs.ListFiles(context.Background(), dest)
	if err != nil {
		t.Fatalf("ListFiles failed: %v", err)
	}
	found := false
	for _, f := range files {
		if f == "README.md" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("README.md not found in ListFiles: %v", files)
	}
}
