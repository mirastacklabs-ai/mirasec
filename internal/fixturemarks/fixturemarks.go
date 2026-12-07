// Package fixturemarks reads the expectation markers of the regression
// fixtures: a line ending in "mirasec:expect NAME [scope=test|vendored]
// [heuristic]" must be reported once as a vulnerable site; "mirasec:safe NAME
// ..." is reported once but is not vulnerable. NAME may be a comma-separated
// list when one line holds several sites (no spaces around the commas).
package fixturemarks

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Mark is one expected finding site.
type Mark struct {
	Path string // slash-separated, relative to the fixture root
	Line int    // 1-based
	Name string // the algorithm as written in the marker
	Safe bool   // reported as an asset but not quantum-vulnerable
	// Scope is the expected scope (main, test, vendored); "" = not asserted.
	Scope string
	// Heuristic is true when the finding must carry the heuristic tag.
	Heuristic bool
}

const (
	marker     = "mirasec:expect "
	safeMarker = "mirasec:safe "
)

// Vulnerable returns the marks that must be reported as vulnerable.
func Vulnerable(marks []Mark) []Mark {
	var out []Mark
	for _, m := range marks {
		if !m.Safe {
			out = append(out, m)
		}
	}
	return out
}

// Load returns every marker under root, ordered by walk order.
func Load(root string) ([]Mark, error) {
	var marks []Mark
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		for line := 1; sc.Scan(); line++ {
			text := sc.Text()
			if i := strings.Index(text, marker); i >= 0 {
				marks = append(marks, parse(filepath.ToSlash(rel), line, text[i+len(marker):], false)...)
			} else if i := strings.Index(text, safeMarker); i >= 0 {
				marks = append(marks, parse(filepath.ToSlash(rel), line, text[i+len(safeMarker):], true)...)
			}
		}
		return sc.Err()
	})
	return marks, err
}

// parse reads "NAME[,NAME] [scope=X] [heuristic]"; unknown trailing tokens
// (such as a comment terminator) are ignored.
func parse(path string, line int, rest string, safe bool) []Mark {
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return nil
	}
	var scope string
	var heuristic bool
	for _, f := range fields[1:] {
		switch {
		case strings.HasPrefix(f, "scope="):
			scope = strings.TrimPrefix(f, "scope=")
		case f == "heuristic":
			heuristic = true
		}
	}
	var out []Mark
	for _, n := range strings.Split(fields[0], ",") {
		if n != "" {
			out = append(out, Mark{Path: path, Line: line, Name: n, Safe: safe, Scope: scope, Heuristic: heuristic})
		}
	}
	return out
}
