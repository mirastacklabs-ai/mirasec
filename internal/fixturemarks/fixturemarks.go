// Package fixturemarks reads the expectation markers of the regression
// fixtures: a line ending in "mirasec:expect NAME" must be reported once as a
// vulnerable site; "mirasec:safe NAME" is reported once but is not vulnerable.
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
				marks = append(marks, Mark{Path: filepath.ToSlash(rel), Line: line, Name: strings.TrimSpace(text[i+len(marker):])})
			} else if i := strings.Index(text, safeMarker); i >= 0 {
				marks = append(marks, Mark{Path: filepath.ToSlash(rel), Line: line, Name: strings.TrimSpace(text[i+len(safeMarker):]), Safe: true})
			}
		}
		return sc.Err()
	})
	return marks, err
}
