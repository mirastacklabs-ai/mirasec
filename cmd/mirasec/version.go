package main

import (
	"context"
	"fmt"
	"io"
)

// Set at build time: -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func init() {
	register("version", command{
		Summary: "print the version",
		Run: func(_ context.Context, _ []string, stdout, _ io.Writer) int {
			_, _ = fmt.Fprintf(stdout, "mirasec %s (commit %s, built %s)\n", version, commit, date)
			return 0
		},
	})
}
