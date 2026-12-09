package scanner

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// maxWalkFileSize is the largest file WalkSource hands to the callback.
const maxWalkFileSize = 2 << 20 // 2 MiB

// builtinSkipDirs are directory names that never hold first-party source. It
// is the one source of truth for the walk and the detector.
var builtinSkipDirs = map[string]bool{
	".git": true, ".github": true, ".gitlab": true, "node_modules": true, "dist": true, "build": true,
	"target": true, ".venv": true, "venv": true, "__pycache__": true, ".gradle": true, ".idea": true,
}

// builtinSkipExts are file suffixes that are documentation, never source.
var builtinSkipExts = []string{".md", ".markdown", ".rst"}

// WalkOptions extend the built-in skips. They come from mirasec's own config
// and flags, never from the scanned tree.
type WalkOptions struct {
	// ExcludeDirs are directory names skipped at any depth.
	ExcludeDirs []string
	// ExcludeExts are case-insensitive file name suffixes (".txt", ".pb.go");
	// a missing leading dot is added.
	ExcludeExts []string
}

// WalkStats counts what WalkSource visited and what it left out.
type WalkStats struct {
	Files             int `json:"files"`
	SkippedDirs       int `json:"skippedDirs"`
	SkippedLarge      int `json:"skippedLarge"`
	SkippedUnreadable int `json:"skippedUnreadable"`
	SkippedSymlinks   int `json:"skippedSymlinks"`
	// SkippedExcluded counts files left out by an excluded extension (built-in
	// documentation suffixes or --exclude-ext); they are not in Files.
	SkippedExcluded int `json:"skippedExcluded"`
	// DroppedMatches counts matches the detector dropped at the per-file
	// per-pattern cap or the per-scan cap (set by the detector).
	DroppedMatches int `json:"droppedMatches"`
	// TruncatedPatterns counts (pattern, file) pairs that hit the per-file cap;
	// TruncatedFiles counts the distinct files among them (set by the detector).
	TruncatedPatterns int `json:"truncatedPatterns"`
	TruncatedFiles    int `json:"truncatedFiles"`
}

// WalkSource walks root and calls fn for every regular, readable file of at
// most 2 MiB, with rel as the OS path relative to root. It skips
// install and build directories (vendor/ is scanned and tagged by Scope), never follows symlinks, and counts entries
// it cannot read instead of failing. It never writes to root.
func WalkSource(root string, fn func(rel string, d fs.DirEntry) error) (WalkStats, error) {
	return WalkSourceWith(root, WalkOptions{}, fn)
}

// WalkSourceWith is WalkSource with extra excluded directories and extensions.
// Excluded files never reach fn and are not counted in Files.
func WalkSourceWith(root string, opts WalkOptions, fn func(rel string, d fs.DirEntry) error) (WalkStats, error) {
	var st WalkStats
	skipDirs := make(map[string]bool, len(builtinSkipDirs)+len(opts.ExcludeDirs))
	for d := range builtinSkipDirs {
		skipDirs[d] = true
	}
	for _, d := range opts.ExcludeDirs {
		if d = strings.TrimSpace(d); d != "" {
			skipDirs[d] = true
		}
	}
	skipExts := append([]string(nil), builtinSkipExts...)
	for _, e := range opts.ExcludeExts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || e == "." {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		skipExts = append(skipExts, e)
	}
	excludedExt := func(name string) bool {
		name = strings.ToLower(name)
		for _, e := range skipExts {
			if strings.HasSuffix(name, e) {
				return true
			}
		}
		return false
	}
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
			if skipDirs[d.Name()] {
				st.SkippedDirs++
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if excludedExt(d.Name()) {
			st.SkippedExcluded++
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
