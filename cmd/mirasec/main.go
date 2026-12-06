// Command mirasec is a cryptography bill-of-materials scanner. This file only
// dispatches: every subcommand lives in its own file and registers itself.
//
// Registering a subcommand (from an init func in the subcommand's file):
//
//	func init() {
//		register("scan", command{
//			Summary: "scan source code or a TLS endpoint",
//			Run: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
//				// parse args with a flag.FlagSet; return the process exit code
//			},
//		})
//	}
//
// ctx is cancelled on SIGINT/SIGTERM. Build an App from the shared
// --data-dir/--config flags with commonFlags (see common.go). Subcommands that
// speak a protocol on stdout (mcp) must write only that protocol to stdout and
// diagnostics to stderr.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"syscall"
)

// command is one mirasec subcommand.
type command struct {
	Summary string // one line shown in the usage text
	Run     func(ctx context.Context, args []string, stdout, stderr io.Writer) int
}

// commands maps subcommand names to their implementation; see register.
var commands = map[string]command{}

// register adds a subcommand. It panics on a duplicate name (a programming error).
func register(name string, c command) {
	if _, dup := commands[name]; dup {
		panic("mirasec: duplicate subcommand " + name)
	}
	commands[name] = c
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run dispatches args to a registered subcommand and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	case "--version", "-version":
		args = []string{"version"}
	}
	c, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "mirasec: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
	return c.Run(ctx, args[1:], stdout, stderr)
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: mirasec <command> [flags]\n\ncommands:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		_, _ = fmt.Fprintf(w, "  %-10s %s\n", n, commands[n].Summary)
	}
	_, _ = fmt.Fprintln(w, "\nRun 'mirasec <command> -h' for a command's flags.")
}
