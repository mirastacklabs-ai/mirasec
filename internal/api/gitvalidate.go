package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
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
}

// specialGitPrefixes are non-routable ranges netip's helpers do not cover.
var specialGitPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

func blockedGitIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, p := range specialGitPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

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
		if blockedGitIP(ip) {
			return errors.New("git host is a private or special-use address (see --allow-private-git-hosts)")
		}
		return nil
	}
	resolve := p.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := resolve(rctx, host)
	if err != nil || len(ips) == 0 {
		return errors.New("git host does not resolve")
	}
	for _, ip := range ips {
		if blockedGitIP(ip) {
			return fmt.Errorf("git host resolves to a private or special-use address (see --allow-private-git-hosts)")
		}
	}
	return nil
}
