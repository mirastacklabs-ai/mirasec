package app

import (
	"fmt"
	"os"
	"path/filepath"
)

// ResolveDataDir picks and creates (mode 0700) the directory that holds the
// SQLite database and optional config.yaml. Precedence: the flag value, then
// MIRASEC_DATA_DIR, then CLAUDE_PLUGIN_DATA, then <user cache dir>/mirasec.
func ResolveDataDir(flagValue string) (string, error) {
	dir := flagValue
	if dir == "" {
		dir = os.Getenv("MIRASEC_DATA_DIR")
	}
	if dir == "" {
		dir = os.Getenv("CLAUDE_PLUGIN_DATA")
	}
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", fmt.Errorf("no data dir: set --data-dir or MIRASEC_DATA_DIR (%w)", err)
		}
		dir = filepath.Join(base, "mirasec")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("data dir: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create data dir: %w", err)
	}
	return dir, nil
}
