package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/mirastacklabs-ai/mirasec/internal/scan"
)

func runArgs(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRun_NoArgsPrintsUsage(t *testing.T) {
	code, _, errs := runArgs()
	if code != 2 || !strings.Contains(errs, "usage: mirasec") || !strings.Contains(errs, "version") {
		t.Fatalf("code=%d stderr=%q", code, errs)
	}
}

func TestRun_UnknownCommand(t *testing.T) {
	code, out, errs := runArgs("bogus")
	if code != 2 || out != "" || !strings.Contains(errs, `unknown command "bogus"`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestRun_HelpGoesToStdout(t *testing.T) {
	code, out, _ := runArgs("--help")
	if code != 0 || !strings.Contains(out, "commands:") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestRun_DispatchesRegisteredCommand(t *testing.T) {
	var got []string
	register("zz-test", command{Summary: "test", Run: func(_ context.Context, args []string, stdout, _ io.Writer) int {
		got = args
		_, _ = io.WriteString(stdout, "hi")
		return 7
	}})
	defer delete(commands, "zz-test")
	code, out, _ := runArgs("zz-test", "a", "--b")
	if code != 7 || out != "hi" || strings.Join(got, ",") != "a,--b" {
		t.Fatalf("code=%d out=%q args=%v", code, out, got)
	}
}

func TestRegister_DuplicatePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	register("version", command{})
}

func TestVersion_PrintsBuildVars(t *testing.T) {
	old := [3]string{version, commit, date}
	defer func() { version, commit, date = old[0], old[1], old[2] }()
	version, commit, date = "1.2.3", "abc", "2026-12-06"
	for _, args := range [][]string{{"version"}, {"--version"}} {
		code, out, _ := runArgs(args...)
		if code != 0 || out != "mirasec 1.2.3 (commit abc, built 2026-12-06)\n" {
			t.Fatalf("%v: code=%d out=%q", args, code, out)
		}
	}
}

func TestCommonFlags_NewAppZeroConfig(t *testing.T) {
	var c commonFlags
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	c.bind(fs)
	if err := fs.Parse([]string{"--data-dir", t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	a, err := c.newApp(context.Background(), scan.DispatchInline)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	if a.PM == nil || a.Store == nil || a.Bus == nil {
		t.Fatal("app not wired")
	}
}
