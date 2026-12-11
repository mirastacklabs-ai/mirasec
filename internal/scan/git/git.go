package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
)

// Credentials holds optional auth data for cloning private repos.
type Credentials struct {
	Username string
	Password string
}

// DefaultCloneTimeout bounds a clone when CloneOptions.Timeout is zero.
const DefaultCloneTimeout = 5 * time.Minute

// DefaultMaxCloneBytes bounds the on-disk size of a clone when CloneOptions.MaxBytes is zero.
const DefaultMaxCloneBytes int64 = 1 << 30 // 1 GiB

// CloneOptions tunes a clone. The zero value clones the remote default branch.
type CloneOptions struct {
	// Branch to clone (single branch). Empty means the remote default branch.
	Branch string
	// Timeout caps the whole clone; DefaultCloneTimeout when zero.
	Timeout time.Duration
	// MaxBytes caps the clone's size on disk; DefaultMaxCloneBytes when zero.
	MaxBytes int64
	// Policy is the process's git host policy, checked before any network
	// access. The zero value (CLI, MCP, loopback serve) allows every URL.
	Policy Policy
}

// CloneResult reports what was actually cloned.
type CloneResult struct {
	// Branch is the branch that was checked out (the real default when none was requested).
	Branch string
}

// GitService defines a very small subset of git operations we need for scans.
type GitService interface {
	Clone(ctx context.Context, repoURL string, creds *Credentials, dest string, opts CloneOptions) (CloneResult, error)
	ListFiles(ctx context.Context, path string) ([]string, error)
}

type gitService struct{}

// New returns a basic GitService implementation backed by go-git.
func New() GitService { return &gitService{} }

var errCloneTooLarge = errors.New("clone exceeds size cap")

func dirSize(root string) int64 {
	var n int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil {
			n += info.Size()
		}
		return nil
	})
	return n
}

// Clone makes a shallow (depth 1), single-branch clone without submodules or
// tags, bounded by a timeout and a size cap. The checked-out branch is returned.
//
// opts.Policy is enforced first, before the destination is touched or any
// network is used: a restrictive policy refuses everything but https to
// public hosts, whatever path the URL took to reach this clone (the API, the
// queue, another instance sharing the database).
func (g *gitService) Clone(ctx context.Context, repoURL string, creds *Credentials, dest string, opts CloneOptions) (CloneResult, error) {
	if err := opts.Policy.Check(ctx, repoURL); err != nil {
		logging.Logger.Warnw("git clone refused by host policy", "repo", repoURL, "error", err)
		return CloneResult{}, err
	}
	// Ensure destination directory exists (go-git requires non-existing dest or empty).
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return CloneResult{}, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultCloneTimeout
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxCloneBytes
	}
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, errors.New("clone timed out"))
	defer cancel()

	// Watch the clone's size while it runs so a huge repo cannot fill the disk.
	var tooLarge atomic.Bool
	watchDone := make(chan struct{})
	go func() {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-watchDone:
				return
			case <-t.C:
				if dirSize(dest) > maxBytes {
					tooLarge.Store(true)
					cancel()
					return
				}
			}
		}
	}()
	defer close(watchDone)

	// Provide an in-memory progress buffer to capture clone output for logging.
	var progress bytes.Buffer
	logging.Logger.Infow("git clone started", "repo", repoURL, "dest", dest, "branch", opts.Branch)
	// Credentials are not implemented yet (placeholder).
	co := &gg.CloneOptions{URL: repoURL, Progress: &progress, SingleBranch: true, Depth: 1,
		RecurseSubmodules: gg.NoRecurseSubmodules, Tags: gg.NoTags}
	if opts.Branch != "" {
		co.ReferenceName = plumbing.NewBranchReferenceName(opts.Branch)
	}
	repo, err := gg.PlainCloneContext(ctx, dest, false, co)
	if err == nil && dirSize(dest) > maxBytes {
		tooLarge.Store(true)
	}
	if tooLarge.Load() {
		_ = os.RemoveAll(dest)
		return CloneResult{}, fmt.Errorf("%w (%d bytes)", errCloneTooLarge, maxBytes)
	}
	if err != nil {
		if cause := context.Cause(ctx); cause != nil && errors.Is(err, context.DeadlineExceeded) {
			err = cause
		}
		logging.Logger.Errorw("git clone failed", "repo", repoURL, "dest", dest, "error", err)
		if p := progress.String(); p != "" {
			logging.Logger.Debugw("git clone progress (partial)", "repo", repoURL, "output", p)
		}
		_ = os.RemoveAll(dest)
		return CloneResult{}, err
	}
	res := CloneResult{Branch: opts.Branch}
	if head, herr := repo.Head(); herr == nil && head.Name().IsBranch() {
		res.Branch = head.Name().Short()
	}
	logging.Logger.Infow("git clone completed", "repo", repoURL, "dest", dest, "branch", res.Branch)
	if p := progress.String(); p != "" {
		logging.Logger.Infow("git clone progress", "repo", repoURL, "output", p)
	}
	return res, nil
}

func (g *gitService) ListFiles(ctx context.Context, path string) ([]string, error) {
	var out []string
	err := filepath.Walk(path, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(path, p)
		if err != nil {
			return err
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
