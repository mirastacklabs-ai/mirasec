package api

import (
	"net/url"
	"regexp"
	"strings"

	gitscan "github.com/mirastacklabs-ai/mirasec/internal/scan/git"
)

// scpForm matches the scp-like git syntax user@host:path (not a local path).
var scpForm = regexp.MustCompile(`^git@[A-Za-z0-9._-]+:[^\s]+$`)

// validGitURL reports whether s is a remote git URL the HTTP API may clone:
// https://, ssh:// or git@host:path. Local paths, file://, git:// and plain
// http:// are rejected, so the API can never read the server's filesystem.
// (Local scans are only possible through the CLI and MCP, which set the path in Go.)
func validGitURL(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\r\n\\") {
		return false
	}
	if scpForm.MatchString(s) {
		return true
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return false
	}
	if u.User != nil { // user:token@host would be logged, stored and listed
		if _, hasPW := u.User.Password(); hasPW || u.Scheme == "https" {
			return false
		}
	}
	return u.Scheme == "https" || u.Scheme == "ssh"
}

// GitPolicy is the git host policy applied after validGitURL. It is the same
// type, and the same Check, that the clone runs right before any network
// access (internal/scan/git), so the request-time 400 and the clone-time
// refusal share one implementation. The zero value allows everything
// validGitURL allows (loopback serve).
type GitPolicy = gitscan.Policy
