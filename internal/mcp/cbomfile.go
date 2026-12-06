package mcp

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// expandPath expands a leading ~ and resolves relative paths against the
// server's working directory (the harness's project dir).
func expandPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot expand ~: %w", err)
		}
		p = filepath.Join(home, p[1:])
	}
	return filepath.Abs(p)
}

// WriteCBOMFile writes data to path (mode 0644) and returns the absolute
// path. It never replaces an existing file unless overwrite is true, and
// refuses directories and missing parent directories.
func WriteCBOMFile(path string, overwrite bool, data []byte) (string, error) {
	abs, err := expandPath(path)
	if err != nil {
		return "", err
	}
	if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
		return "", fmt.Errorf("path is a directory, not a file: %s", abs)
	}
	dir := filepath.Dir(abs)
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("parent directory does not exist: %s", dir)
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(abs, flags, 0o644) // #nosec G304 -- caller-chosen output path is the feature
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("file exists: %s (pass overwrite: true to replace it)", abs)
		}
		return "", fmt.Errorf("write %s: %w", abs, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write %s: %w", abs, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("write %s: %w", abs, err)
	}
	return abs, nil
}
