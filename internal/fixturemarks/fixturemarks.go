// Package fixturemarks reads the expectation markers of the regression
// fixtures: a line ending in "mirasec:expect NAME" must be reported once.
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
}

const marker = "mirasec:expect "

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
			if i := strings.Index(sc.Text(), marker); i >= 0 {
				marks = append(marks, Mark{Path: filepath.ToSlash(rel), Line: line, Name: strings.TrimSpace(sc.Text()[i+len(marker):])})
			}
		}
		return sc.Err()
	})
	return marks, err
}
