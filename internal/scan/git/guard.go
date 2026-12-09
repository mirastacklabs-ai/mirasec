package git

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

// specialPrefixes are non-routable ranges netip's helpers do not cover.
var specialPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), // 6to4 relay anycast
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/96"),          // IPv4-compatible
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2001::/32"),      // Teredo
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4
	netip.MustParsePrefix("fec0::/10"), // site-local (deprecated)
}

// BlockedIP reports whether ip is a destination a restricted git clone must
// never reach: loopback, private, link-local (incl. cloud metadata),
// unspecified, multicast and special-purpose addresses. IPv4-mapped forms are
// unmapped first and zones are ignored.
func BlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, p := range specialPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// errBlockedDest is returned by the guarded dialer and redirect hook.
var errBlockedDest = errors.New("git host refused: private or special-use address")

// Guard configures the dial-time git host policy. Zero fields use defaults.
type Guard struct {
	// Resolve looks a host up (default: system resolver).
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Blocked reports blocked addresses (default: BlockedIP).
	Blocked func(netip.Addr) bool
	// Dial opens the connection to a vetted ip:port (default: net.Dialer).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (g Guard) blocked(ip netip.Addr) bool {
	if g.Blocked != nil {
		return g.Blocked(ip)
	}
	return BlockedIP(ip)
}

// DialContext resolves addr once, refuses it when any address is blocked and
// dials the vetted address, so a DNS answer that changes between the check and
// the connect (rebinding) cannot reach an internal host.
func (g Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, perr := netip.ParseAddr(host); perr == nil {
		ips = []netip.Addr{ip}
	} else {
		resolve := g.Resolve
		if resolve == nil {
			resolve = func(ctx context.Context, h string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			}
		}
		if ips, err = resolve(ctx, host); err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("git host does not resolve")
		}
	}
	for _, ip := range ips {
		if g.blocked(ip) {
			return nil, errBlockedDest
		}
	}
	dial := g.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 30 * time.Second}).DialContext
	}
	var lastErr error
	for _, ip := range ips {
		c, derr := dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return c, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

// HTTPClient returns an https-only client for go-git: no proxy, every
// connection vetted by DialContext, redirects limited to https.
func (g Guard) HTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: nil, DialContext: g.DialContext, ForceAttemptHTTP2: true,
			TLSHandshakeTimeout: 30 * time.Second},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 10 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirect to non-https git URL refused")
			}
			if ip, err := netip.ParseAddr(req.URL.Hostname()); err == nil && g.blocked(ip) {
				return errBlockedDest
			}
			return nil
		},
	}
}

// InstallGuardedHTTPS makes every https clone in this process (go-git's
// protocol table is process-global; go-git has no per-clone client) go through
// g. serve calls it only on a restrictive non-loopback bind. It returns a func
// that restores the previous transport. http:// and git:// are already refused
// by the API's URL validation.
func InstallGuardedHTTPS(g Guard) (restore func()) {
	prev := client.Protocols["https"]
	client.InstallProtocol("https", githttp.NewClient(g.HTTPClient()))
	return func() { client.InstallProtocol("https", prev) }
}
