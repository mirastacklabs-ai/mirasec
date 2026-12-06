package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func setupHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	t.Setenv("COPILOT_HOME", "")
	return home
}

func runSetup(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var o, e bytes.Buffer
	code := run(context.Background(), append([]string{"setup"}, args...), &o, &e)
	return code, o.String(), e.String()
}

func TestSetup_ListDryRunApplyIdempotent(t *testing.T) {
	home := setupHome(t)
	if code, out, _ := runSetup(t, "list"); code != 0 || !strings.Contains(out, "codex") {
		t.Fatalf("list: %d %s", code, out)
	}
	if code, out, _ := runSetup(t, "codex", "--dry-run"); code != 0 || !strings.Contains(out, "mcp_servers.mirasec") {
		t.Fatalf("dry-run: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex")); err == nil {
		t.Fatal("dry-run wrote")
	}
	if code, _, e := runSetup(t, "--no-skills", "codex"); code != 0 {
		t.Fatalf("apply: %d %s", code, e)
	}
	if code, out, _ := runSetup(t, "codex", "--no-skills"); code != 0 || !strings.Contains(out, "already configured") {
		t.Fatalf("second: %d %s", code, out)
	}
}

func TestSetup_Usage(t *testing.T) {
	setupHome(t)
	if code, _, _ := runSetup(t); code != 2 {
		t.Errorf("no args: %d", code)
	}
	if code, _, _ := runSetup(t, "nope"); code != 1 && code != 2 {
		t.Errorf("unknown harness: %d", code)
	}
	if code, _, _ := runSetup(t, "codex", "--scope", "weird"); code != 2 {
		t.Errorf("bad scope: %d", code)
	}
}
