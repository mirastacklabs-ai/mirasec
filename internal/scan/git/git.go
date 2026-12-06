package git

import (
	"bytes"
	"context"
	"os"
	"path/filepath"

	gg "github.com/go-git/go-git/v5"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
)

// Credentials holds optional auth data for cloning private repos.
type Credentials struct {
	Username string
	Password string
}

// GitService defines a very small subset of git operations we need for scans.
type GitService interface {
	Clone(ctx context.Context, repoURL string, creds *Credentials, dest string) error
	ListFiles(ctx context.Context, path string) ([]string, error)
}

type gitService struct{}

// New returns a basic GitService implementation backed by go-git.
func New() GitService { return &gitService{} }

func (g *gitService) Clone(ctx context.Context, repoURL string, creds *Credentials, dest string) error {
	// Ensure destination directory exists (go-git requires non-existing dest or empty).
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	// Provide an in-memory progress buffer to capture clone output for logging.
	var progress bytes.Buffer
	logging.Logger.Infow("git clone started", "repo", repoURL, "dest", dest)
	// Use a simple PlainClone; credentials are not implemented yet (placeholder).
	_, err := gg.PlainCloneContext(ctx, dest, false, &gg.CloneOptions{URL: repoURL, Progress: &progress})
	if err != nil {
		logging.Logger.Errorw("git clone failed", "repo", repoURL, "dest", dest, "error", err)
		if p := progress.String(); p != "" {
			logging.Logger.Debugw("git clone progress (partial)", "repo", repoURL, "output", p)
		}
		return err
	}
	logging.Logger.Infow("git clone completed", "repo", repoURL, "dest", dest)
	if p := progress.String(); p != "" {
		logging.Logger.Infow("git clone progress", "repo", repoURL, "output", p)
	}
	return nil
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
