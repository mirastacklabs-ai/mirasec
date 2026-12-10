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

// CRLF files and continuation lines without indentation are one site at the first line.
func TestApp_ScanSource_ShellOpensslCRLFAndFlush(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\r\n" +
		"openssl genpkey \\\r\n" + // 2
		"-out h.key \\\r\n" +
		"-algorithm EC\r\n" +
		"openssl req -x509 -new \\\r\n" + // 5
		"-key ca.key -out ca.pem\r\n" +
		"ssh-keygen -N '' \\\r\n" + // 7: default type, heuristic
		"  -f id\r\n"
	if err := os.WriteFile(filepath.Join(dir, "crlf.sh"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	sites := scanFixtureSites(t, dir)
	for _, want := range []string{"EC crlf.sh:2", "PRIVATE-KEY crlf.sh:5"} {
		if s, ok := sites[want]; !ok || !s.vulnerable {
			t.Errorf("missing vulnerable site %s; got %v", want, sites)
		}
	}
}

// ssh-keygen -N without -t is the default-type heuristic, but not when a
// continuation line carries -t (then only the typed pattern fires).
func TestApp_ScanSource_ShellSSHKeygenContinuation(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\n" +
		"ssh-keygen -N '' \\\n" + // 2
		"  -t rsa -f id\n" +
		"ssh-keygen -N '' \\\n" + // 4
		"  -f id2\n" +
		"ssh-keygen -N '' -f id3 \\\n" + // 6
		"  -t ed25519\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh.sh"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	sites := scanFixtureSites(t, dir)
	want := map[string]bool{"RSA ssh.sh:2": true, "PUBLIC-KEY ssh.sh:4": true, "ED25519 ssh.sh:6": true}
	for k := range want {
		if _, ok := sites[k]; !ok {
			t.Errorf("missing %s; got %v", k, sites)
		}
	}
	for k := range sites {
		if !want[k] {
			t.Errorf("unexpected %s", k)
		}
	}
}
