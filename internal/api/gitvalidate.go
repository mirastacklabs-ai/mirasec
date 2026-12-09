package api

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/logging"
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

// GitPolicy is the extra host policy applied to git URLs after validGitURL.
// The zero value allows everything validGitURL allows (loopback serve).
type GitPolicy struct {
	// Restrict rejects ssh:// and scp-form URLs and any host that is, or
	// resolves to, a private, loopback, link-local or other special-use address.
	Restrict bool
	// Resolve looks a host name up; nil uses the system resolver. Tests inject it.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// ResolveTimeout bounds one lookup (default 5 s).
	ResolveTimeout time.Duration
}

// maxConcurrentResolves bounds in-flight lookups so slow DNS cannot pin
// unbounded request goroutines.
const maxConcurrentResolves = 8

var resolveSem = make(chan struct{}, maxConcurrentResolves)

// errGitHostRefused is the one client-facing reason for every host refusal
// (unresolvable, private, special-use); the detail goes to the log only.
var errGitHostRefused = errors.New("git host is not allowed on this server (see --allow-private-git-hosts)")

// Check applies the policy to a git URL that already passed validGitURL.
func (p GitPolicy) Check(ctx context.Context, raw string) error {
	if !p.Restrict {
		return nil
	}
	raw = strings.TrimSpace(raw)
	if scpForm.MatchString(raw) {
		return errors.New("ssh git URLs are not accepted on a non-loopback serve (see --allow-private-git-hosts)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return errors.New("invalid git URL")
	}
	if u.Scheme != "https" {
		return errors.New("only https git URLs are accepted on a non-loopback serve (see --allow-private-git-hosts)")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if gitscan.BlockedIP(ip) {
			logging.Logger.Infow("git url refused: special-use address", "host", host)
			return errGitHostRefused
		}
		return nil
	}
	resolve := p.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	timeout := p.ResolveTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case resolveSem <- struct{}{}:
		defer func() { <-resolveSem }()
	case <-rctx.Done():
		return errGitHostRefused
	}
	ips, err := resolve(rctx, host)
	if err != nil || len(ips) == 0 {
		logging.Logger.Infow("git url refused: host does not resolve", "host", host, "error", err)
		return errGitHostRefused
	}
	for _, ip := range ips {
		if gitscan.BlockedIP(ip) {
			logging.Logger.Infow("git url refused: host resolves to a special-use address", "host", host)
			return errGitHostRefused
		}
	}
	return nil
}
