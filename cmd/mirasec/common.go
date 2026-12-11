package main

import (
	"context"
	"flag"

	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
)

// commonFlags are the flags every App-backed subcommand shares.
type commonFlags struct {
	DataDir    string
	ConfigPath string
	// ExcludeDirs and ExcludeExts are scan source's --exclude-dir/--exclude-ext.
	ExcludeDirs, ExcludeExts []string
}

// bind registers --data-dir and --config on fs.
func (c *commonFlags) bind(fs *flag.FlagSet) {
	fs.StringVar(&c.DataDir, "data-dir", "", "directory for the database (default: $MIRASEC_DATA_DIR, $CLAUDE_PLUGIN_DATA, then the user cache dir)")
	fs.StringVar(&c.ConfigPath, "config", "", "config file (default: <data-dir>/config.yaml if present)")
}

// newApp builds the shared App from the parsed flags. Use scan.DispatchInline
// for mcp and scan, scan.DispatchQueue for serve. Callers must Close it.
func (c *commonFlags) newApp(ctx context.Context, d scan.Dispatch) (*app.App, error) {
	return app.New(ctx, c.options(d))
}

// options returns the app.Options for these flags.
func (c *commonFlags) options(d scan.Dispatch) app.Options {
	return app.Options{DataDir: c.DataDir, ConfigPath: c.ConfigPath, ExcludeDirs: c.ExcludeDirs, ExcludeExts: c.ExcludeExts, Dispatch: d}
}
