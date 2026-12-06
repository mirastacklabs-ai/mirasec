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
// path. The path must end in .json (.cdx.json included). It never replaces an
// existing file unless overwrite is true, and then only a regular file (no
// symlinks), atomically through a temp file in the same directory. It refuses
// directories and missing parent directories.
func WriteCBOMFile(path string, overwrite bool, data []byte) (string, error) {
	abs, err := expandPath(path)
	if err != nil {
		return "", err
	}
	fi, lerr := os.Lstat(abs)
	if lerr == nil && fi.IsDir() {
		return "", fmt.Errorf("path is a directory, not a file: %s", abs)
	}
	if !strings.HasSuffix(strings.ToLower(abs), ".json") {
		return "", fmt.Errorf("outputPath must end in .json or .cdx.json: %s", abs)
	}
	dir := filepath.Dir(abs)
	if di, err := os.Stat(dir); err != nil || !di.IsDir() {
		return "", fmt.Errorf("parent directory does not exist: %s", dir)
	}
	if lerr == nil {
		if !overwrite {
			return "", fmt.Errorf("file exists: %s (pass overwrite: true to replace it)", abs)
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("refusing to overwrite %s: not a regular file (symlink or special file)", abs)
		}
		return abs, writeAtomic(dir, abs, data)
	}
	f, err := os.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) // #nosec G304 -- caller-chosen output path is the feature
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("file exists: %s (pass overwrite: true to replace it)", abs)
		}
		return "", fmt.Errorf("write %s: %w", abs, err)
	}
	_, werr := f.Write(data)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(abs)
		return "", fmt.Errorf("write %s: %w", abs, werr)
	}
	return abs, nil
}

// writeAtomic writes data to a temp file beside dst and renames it over dst,
// so a failure leaves the old file intact.
func writeAtomic(dir, dst string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".mirasec-*.tmp")
	if err != nil {
		return fmt.Errorf("write %s: %w", dst, err)
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(name, 0o644)
	}
	if werr == nil {
		werr = os.Rename(name, dst)
	}
	if werr != nil {
		_ = os.Remove(name)
		return fmt.Errorf("write %s: %w", dst, werr)
	}
	return nil
}
