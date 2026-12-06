package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"

	"github.com/mirastacklabs-ai/mirasec"
	"github.com/mirastacklabs-ai/mirasec/internal/setup"
)

const setupUsage = `usage: mirasec setup list [--scope user|project]
       mirasec setup <harness|all> [--scope user|project] [--dry-run] [--no-skills] [--force] [--launcher npx|binary]

Registers the mirasec MCP server in an AI coding harness's config and installs the
mirasec Agent Skills. Existing config is backed up (<file>.mirasec.bak); values and key
order are preserved (formatting is normalised to 2-space indentation); files with comments (JSONC) or YAML are not edited: the snippet is printed.
Run 'mirasec setup list' for the harness ids.
`

func init() {
	register("setup", command{
		Summary: "configure the MCP server and skills for an AI harness (codex, cursor, ...)",
		Run:     setupCmd,
	})
}

func setupCmd(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs_ := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs_.SetOutput(stderr)
	fs_.Usage = func() { _, _ = fmt.Fprint(stderr, setupUsage); fs_.PrintDefaults() }
	scope := fs_.String("scope", "user", "user (home directory) or project (current directory)")
	dry := fs_.Bool("dry-run", false, "print the changes without writing anything")
	noSkills := fs_.Bool("no-skills", false, "do not install the Agent Skills")
	force := fs_.Bool("force", false, "replace an existing mirasec entry and locally modified skills")
	launcher := fs_.String("launcher", "npx", "npx (npx -y mirasec mcp) or binary (this executable's absolute path)")

	var positional []string
	for len(args) > 0 {
		if err := fs_.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		args = fs_.Args()
		if len(args) > 0 {
			positional = append(positional, args[0])
			args = args[1:]
		}
	}
	if len(positional) != 1 {
		_, _ = fmt.Fprint(stderr, setupUsage)
		return 2
	}
	if *scope != "user" && *scope != "project" {
		_, _ = fmt.Fprintf(stderr, "mirasec setup: --scope must be user or project, got %q\n", *scope)
		return 2
	}
	if *launcher != "npx" && *launcher != "binary" {
		_, _ = fmt.Fprintf(stderr, "mirasec setup: --launcher must be npx or binary, got %q\n", *launcher)
		return 2
	}
	env, err := setup.NewEnv()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec setup: %v\n", err)
		return 1
	}
	opt := setup.Options{Scope: setup.Scope(*scope), DryRun: *dry, NoSkills: *noSkills, Force: *force, Launcher: setup.Launcher(*launcher)}
	if positional[0] == "list" {
		if err := setup.List(env, opt, stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "mirasec setup: %v\n", err)
			return 1
		}
		return 0
	}
	skills, err := fs.Sub(mirasec.AgentSkills, ".agents/skills")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec setup: %v\n", err)
		return 1
	}
	if err := setup.Apply(env, skills, positional[0], opt, stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "mirasec setup: %v\n", err)
		if errors.Is(err, setup.ErrUnknownHarness) {
			return 2
		}
		return 1
	}
	return 0
}
