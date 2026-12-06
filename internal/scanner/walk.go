package scanner

import (
	"io/fs"
	"os"
	"path/filepath"
)

// maxWalkFileSize is the largest file WalkSource hands to the callback.
const maxWalkFileSize = 2 << 20 // 2 MiB

// walkSkipDirs are directory names that never hold first-party source.
var walkSkipDirs = map[string]bool{
	".git": true, "node_modules": true, "dist": true, "build": true,
	"target": true, ".venv": true, "venv": true, "__pycache__": true, ".gradle": true, ".idea": true,
}

// WalkStats counts what WalkSource visited and what it left out.
type WalkStats struct {
	Files             int `json:"files"`
	SkippedDirs       int `json:"skippedDirs"`
	SkippedLarge      int `json:"skippedLarge"`
	SkippedUnreadable int `json:"skippedUnreadable"`
	SkippedSymlinks   int `json:"skippedSymlinks"`
	// DroppedMatches counts matches the detector dropped at the per-file
	// per-pattern cap or the per-scan cap (set by the detector).
	DroppedMatches int `json:"droppedMatches"`
}

// WalkSource walks root and calls fn for every regular, readable file of at
// most 2 MiB, with rel as the OS path relative to root. It skips
// install and build directories (vendor/ is scanned and tagged by Scope), never follows symlinks, and counts entries
// it cannot read instead of failing. It never writes to root.
func WalkSource(root string, fn func(rel string, d fs.DirEntry) error) (WalkStats, error) {
	var st WalkStats
	// WalkDir does not descend into a symlinked root; resolve it first.
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return st, err
	}
	root = resolved
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if path == root {
				return walkErr
			}
			st.SkippedUnreadable++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if path == root {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			st.SkippedSymlinks++
			return nil
		}
		if d.IsDir() {
			if walkSkipDirs[d.Name()] {
				st.SkippedDirs++
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			st.SkippedUnreadable++
			return nil
		}
		if info.Size() > maxWalkFileSize {
			st.SkippedLarge++
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			st.SkippedUnreadable++
			return nil
		}
		_ = f.Close()
		rel, err := filepath.Rel(root, path)
		if err != nil {
			rel = path
		}
		st.Files++
		return fn(rel, d)
	})
	return st, err
}
