package benchmark

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// BaselineEntry is one v0.1.1 vulnerable finding that must not be lost.
type BaselineEntry struct {
	Path     string
	Line     int
	Asset    string
	Priority string
}

// LoadBaseline reads a TSV of `path\tline\tasset\tpriority`.
func LoadBaseline(file string) ([]BaselineEntry, error) {
	f, err := os.Open(file) //nolint:gosec // path chosen by the caller
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var out []BaselineEntry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.Split(line, "\t")
		if len(p) != 4 {
			return nil, fmt.Errorf("%s:%d: want 4 tab-separated fields, got %d", file, n, len(p))
		}
		l, err := strconv.Atoi(p[1])
		if err != nil || l < 1 {
			return nil, fmt.Errorf("%s:%d: bad line number %q", file, n, p[1])
		}
		if prioRank(p[3]) < 0 {
			return nil, fmt.Errorf("%s:%d: bad priority %q", file, n, p[3])
		}
		out = append(out, BaselineEntry{Path: p[0], Line: l, Asset: p[2], Priority: p[3]})
	}
	return out, sc.Err()
}

// prioRank maps P0..P3 to 0..3; anything else is -1.
func prioRank(p string) int {
	if len(p) == 2 && p[0] == 'P' && p[1] >= '0' && p[1] <= '9' {
		return int(p[1] - '0')
	}
	return -1
}
