package api

import (
	"net/url"
	"regexp"
	"strings"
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
