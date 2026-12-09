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
	// SkippedExcluded counts files that user exclusions (--exclude-dir,
	// --exclude-ext, scan.excludeDirs/excludeExts) left out, including the files
	// under an excluded directory; they are not in Files. SkippedBuiltin counts
	// files left out by the built-in documentation suffixes (.md, .rst ...).
	SkippedExcluded int `json:"skippedExcluded"`
	SkippedBuiltin  int `json:"skippedBuiltin"`
	// UnmatchedExcludes names the user exclusions that matched nothing
	// ("dir gen", "ext .pb.go"), usually a typo.
	UnmatchedExcludes []string `json:"excludeUnmatched,omitempty"`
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
	var userDirs, userExts []string
	matched := map[string]bool{}
	for _, d := range opts.ExcludeDirs {
		if d = strings.TrimSpace(d); d != "" {
			userDirs = append(userDirs, d)
		}
	}
	for _, e := range opts.ExcludeExts {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || e == "." {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		userExts = append(userExts, e)
	}
	// extClass reports whether name is a built-in or a user-excluded file, and
	// marks the user entries that matched it.
	extClass := func(name string) (builtin, user bool) {
		name = strings.ToLower(name)
		for _, e := range builtinSkipExts {
			if strings.HasSuffix(name, e) {
				builtin = true
			}
		}
		for _, e := range userExts {
			if strings.HasSuffix(name, e) {
				matched["ext "+e], user = true, true
			}
		}
		return builtin, user
	}
	recordUnmatched := func() {
		for _, d := range userDirs {
			if !matched["dir "+d] {
				st.UnmatchedExcludes = append(st.UnmatchedExcludes, "dir "+d)
			}
		}
		for _, e := range userExts {
			if !matched["ext "+e] {
				st.UnmatchedExcludes = append(st.UnmatchedExcludes, "ext "+e)
			}
		}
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
				for _, u := range userDirs {
					if u == d.Name() {
						matched["dir "+u] = true
						if !builtinSkipDirs[u] {
							st.SkippedExcluded += countFiles(path)
						}
					}
				}
				return fs.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if builtin, user := extClass(d.Name()); builtin || user {
			if builtin {
				st.SkippedBuiltin++
			} else {
				st.SkippedExcluded++
			}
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
	recordUnmatched()
	return st, err
}

// countFiles counts the non-symlink files under dir (best effort).
func countFiles(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			n++
		}
		return nil
	})
	return n
}
