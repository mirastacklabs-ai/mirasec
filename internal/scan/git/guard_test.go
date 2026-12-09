package git

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	gg "github.com/go-git/go-git/v5"
)

func trustServer(c *http.Client, ts *httptest.Server) {
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
}

func TestBlockedIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "0.0.0.0", "100.64.0.1",
		"192.88.99.1", "224.0.0.1", "::1", "fd00::1", "fe80::1", "fec0::1", "::ffff:10.0.0.1", "::2", "64:ff9b:1::1", "64:ff9b::a00:1", "2002::1", "fe80::1%eth0"} {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatal(s, err)
		}
		if !BlockedIP(ip) {
			t.Errorf("%s not blocked", s)
		}
	}
	for _, s := range []string{"93.184.216.34", "8.8.8.8", "2606:4700::1"} {
		if BlockedIP(netip.MustParseAddr(s)) {
			t.Errorf("%s blocked", s)
		}
	}
}

func TestGuard_DefaultRefusesLoopbackServer(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	c := Guard{}.HTTPClient()
	trustServer(c, ts)
	if _, err := c.Get(ts.URL); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v, want refusal", err)
	}
}

func TestGuard_AllowedDestinationWorks(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer ts.Close()
	c := Guard{Blocked: func(netip.Addr) bool { return false }}.HTTPClient()
	trustServer(c, ts)
	resp, err := c.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
}

func TestGuard_RedirectToBlockedAddressRefused(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	defer ts.Close()
	var dialed atomic.Int32
	g := Guard{
		Blocked: func(ip netip.Addr) bool { return ip.IsLinkLocalUnicast() }, // loopback test server stays reachable
		Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
			dialed.Add(1)
			return (&net.Dialer{}).DialContext(ctx, n, a)
		},
	}
	c := g.HTTPClient()
	trustServer(c, ts)
	_, err := c.Get(ts.URL)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v, want refusal", err)
	}
	if dialed.Load() != 1 {
		t.Fatalf("dialed %d times, want only the first hop", dialed.Load())
	}
}

func TestGuard_RedirectToHTTPRefused(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/x", http.StatusFound)
	}))
	defer ts.Close()
	c := Guard{Blocked: func(netip.Addr) bool { return false }}.HTTPClient()
	trustServer(c, ts)
	if _, err := c.Get(ts.URL); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("err = %v", err)
	}
}

func TestGuard_RebindingAtDialTimeRefused(t *testing.T) {
	var answers atomic.Int32
	var dialed atomic.Int32
	g := Guard{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			if answers.Add(1) == 1 { // the API's early check saw a public address
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil // rebinds at clone time
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			dialed.Add(1)
			return nil, errors.New("unreachable")
		},
	}
	_, _ = g.DialContext(context.Background(), "tcp", "git.example:443") // first answer: public
	dialed.Store(0)
	if _, err := g.DialContext(context.Background(), "tcp", "git.example:443"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("err = %v, want refusal", err)
	}
	if dialed.Load() != 0 {
		t.Fatal("dialed a blocked address")
	}
}

func TestGuard_DialsTheVettedIPNotTheName(t *testing.T) {
	var got string
	g := Guard{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		Dial: func(_ context.Context, _, a string) (net.Conn, error) { got = a; return nil, errors.New("stop") },
	}
	_, _ = g.DialContext(context.Background(), "tcp", "git.example:443")
	if got != "93.184.216.34:443" {
		t.Fatalf("dialed %q", got)
	}
}

func TestInstallGuardedHTTPS_CloneRefusesLoopbackAndRestores(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	restore := InstallGuardedHTTPS(Guard{})
	_, err := gg.PlainCloneContext(context.Background(), t.TempDir(), false, &gg.CloneOptions{URL: ts.URL + "/r.git"})
	restore()
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("clone err = %v, want refusal", err)
	}
	// Restored: the default client is back, so the failure is a TLS/404 one, not our refusal.
	_, err = gg.PlainCloneContext(context.Background(), t.TempDir(), false, &gg.CloneOptions{URL: ts.URL + "/r.git"})
	if err != nil && strings.Contains(err.Error(), "private or special-use") {
		t.Fatalf("guard still installed: %v", err)
	}
}
