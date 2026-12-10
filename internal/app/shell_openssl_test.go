package app

import (
	"os"
	"path/filepath"
	"testing"
)

// A call split with trailing backslashes is one site, at the openssl line; the
// continuation lines are never sites. The fixture markers cannot express this
// (a marker after a backslash breaks the continuation).
func TestApp_ScanSource_ShellOpensslMultiLine(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\n" + // 1
		"openssl genpkey \\\n" + // 2
		"  -out h.key \\\n" + // 3
		"  -algorithm EC\n" + // 4
		"openssl req -new -nodes \\\n" + // 5
		"  -newkey rsa:2048 \\\n" + // 6
		"  -keyout k4.key -out k4.csr\n" + // 7
		"openssl req -new -nodes \\\n" + // 8
		"  -key k4.key -out k5.csr\n" + // 9: existing key, not a site
		"openssl genrsa -out a.key 2048 | openssl req -newkey rsa:1024\n" // 10: genrsa only; the pipe ends the first command
	if err := os.WriteFile(filepath.Join(dir, "mk.sh"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	sites := scanFixtureSites(t, dir)
	for _, want := range []string{"EC mk.sh:2", "RSA mk.sh:5", "RSA mk.sh:10"} {
		if s, ok := sites[want]; !ok || !s.vulnerable {
			t.Errorf("missing vulnerable site %s; got %v", want, sites)
		}
	}
	if len(sites) < 3 {
		t.Fatalf("sites: %v", sites)
	}
	for k := range sites {
		switch k {
		case "EC mk.sh:2", "RSA mk.sh:5", "RSA mk.sh:10":
		default:
			t.Errorf("unexpected site %s", k)
		}
	}
}
