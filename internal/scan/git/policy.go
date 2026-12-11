package git

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	"github.com/mirastacklabs-ai/mirasec/internal/logging"
)

// Policy is the git host policy of a process. It is decided once at startup
// (serve on a non-loopback bind without --allow-private-git-hosts is
// restrictive) and applied twice: by the HTTP API when a scan is requested and
// by Clone right before any network access, so a job queued by another
// instance, or before a restart, is vetted by the instance that clones it.
// The zero value allows everything (CLI, MCP, loopback serve).
type Policy struct {
	// Restrict accepts only https URLs whose host is, and resolves only to,
	// public addresses; ssh, scp-form, git, file and http are refused.
	Restrict bool
	// Resolve looks a host name up; nil uses the system resolver. Tests inject it.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// ResolveTimeout bounds one lookup (default 5 s).
	ResolveTimeout time.Duration
	// Dial opens a connection to a vetted ip:port for the guarded https
	// transport; nil uses net.Dialer. Tests inject it.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// MaxConcurrentResolves bounds in-flight policy lookups so slow DNS cannot pin
// unbounded goroutines.
const MaxConcurrentResolves = 8

var resolveSem = make(chan struct{}, MaxConcurrentResolves)

// ErrHostRefused is the one client-facing reason for every host refusal
// (unresolvable, private, special-use); the detail goes to the log only.
var ErrHostRefused = errors.New("git host is not allowed on this server (see --allow-private-git-hosts)")

// scpForm matches the scp-like git syntax user@host:path.
var scpForm = regexp.MustCompile(`^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+:[^\s]*$`)

// Check applies the policy to a git URL. Unrestricted, it accepts anything.
// Restricted, it accepts only https://host/... where host is a public literal
// address or a name whose every address is public, and refuses everything else
// (ssh, scp-form, git, file, http, local paths, userinfo) before any network.
func (p Policy) Check(ctx context.Context, raw string) error {
	if !p.Restrict {
		return nil
	}
	raw = strings.TrimSpace(raw)
	if scpForm.MatchString(raw) {
		return errors.New("ssh git URLs are not accepted on a non-loopback serve (see --allow-private-git-hosts)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("only https git URLs are accepted on a non-loopback serve (see --allow-private-git-hosts)")
	}
	if u.User != nil {
		return errors.New("git URLs with credentials are not accepted")
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if BlockedIP(ip) {
			logging.Logger.Infow("git url refused: special-use address", "host", host)
			return ErrHostRefused
		}
		return nil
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
		return ErrHostRefused
	}
	ips, err := p.resolver()(rctx, host)
	if err != nil || len(ips) == 0 {
		logging.Logger.Infow("git url refused: host does not resolve", "host", host, "error", err)
		return ErrHostRefused
	}
	for _, ip := range ips {
		if BlockedIP(ip) {
			logging.Logger.Infow("git url refused: host resolves to a special-use address", "host", host)
			return ErrHostRefused
		}
	}
	return nil
}

func (p Policy) resolver() func(ctx context.Context, host string) ([]netip.Addr, error) {
	if p.Resolve != nil {
		return p.Resolve
	}
	return func(ctx context.Context, h string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
	}
}

// Guard returns the dial-time guard for this policy's resolver and dialer.
func (p Policy) Guard() Guard {
	return Guard{Resolve: p.Resolve, Dial: p.Dial}
}

// errTransportRefused is returned by the refusing transports.
var errTransportRefused = errors.New("git transport refused on this server: only https to public hosts is allowed (see --allow-private-git-hosts)")

// refusingTransport replaces a go-git protocol a restrictive process must never use.
type refusingTransport struct{}

func (refusingTransport) NewUploadPackSession(*transport.Endpoint, transport.AuthMethod) (transport.UploadPackSession, error) {
	return nil, errTransportRefused
}

func (refusingTransport) NewReceivePackSession(*transport.Endpoint, transport.AuthMethod) (transport.ReceivePackSession, error) {
	return nil, errTransportRefused
}

// refusedProtocols are go-git's built-in protocols other than https.
var refusedProtocols = []string{"http", "ssh", "git", "file"}

// InstallRestrictedTransports makes go-git's process-global protocol table
// safe for a restrictive policy: https goes through the dial-time Guard (no
// proxy, https-only redirects, every connection vetted), and http, ssh, git
// and file are replaced by transports that refuse every session, so a clone
// that somehow skipped Check still cannot reach them. It does nothing when p
// is not restrictive.
//
// go-git has no per-clone client, so this must run once, before any clone can
// start: app.New calls it before the scan workers start and never undoes it
// (serve exits with the process). The returned func restores the previous
// table; it exists for tests only and must not run while a clone may be in
// flight.
func InstallRestrictedTransports(p Policy) (restore func()) {
	if !p.Restrict {
		return func() {}
	}
	prev := map[string]transport.Transport{}
	for k, v := range client.Protocols {
		prev[k] = v
	}
	client.InstallProtocol("https", githttp.NewClient(p.Guard().HTTPClient()))
	for _, s := range refusedProtocols {
		client.InstallProtocol(s, refusingTransport{})
	}
	return func() {
		for k := range client.Protocols {
			if _, ok := prev[k]; !ok {
				delete(client.Protocols, k)
			}
		}
		for k, v := range prev {
			client.InstallProtocol(k, v)
		}
	}
}
