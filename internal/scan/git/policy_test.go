package git

import (
	"context"
	"crypto/tls"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	gg "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"github.com/go-git/go-git/v5/plumbing/transport/client"
)

// keepTransports restores go-git's protocol table after the test.
func keepTransports(t *testing.T) {
	t.Helper()
	saved := maps.Clone(client.Protocols)
	t.Cleanup(func() {
		for k := range client.Protocols {
			delete(client.Protocols, k)
		}
		maps.Copy(client.Protocols, saved)
	})
}

// simpleBare makes a bare repository with one commit on its default branch.
func simpleBare(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	r, err := gg.PlainInit(work, false)
	if err != nil {
		t.Fatal(err)
	}
	commitFile(t, r, work, "a.txt", "1")
	bare := filepath.Join(root, "remote.git")
	if _, err := gg.PlainClone(bare, true, &gg.CloneOptions{URL: work}); err != nil {
		t.Fatal(err)
	}
	return bare
}

// countingPolicy is a restrictive policy whose resolver and dialer count calls
// and never touch the network.
type countingPolicy struct {
	resolves, dials atomic.Int32
	answers         map[string][]netip.Addr
}

func (c *countingPolicy) policy() Policy {
	return Policy{
		Restrict: true,
		Resolve: func(_ context.Context, h string) ([]netip.Addr, error) {
			c.resolves.Add(1)
			if a, ok := c.answers[h]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		},
		Dial: func(context.Context, string, string) (net.Conn, error) {
			c.dials.Add(1)
			return nil, errors.New("test dialer: no network")
		},
	}
}

func TestClone_RestrictivePolicyRefusesBeforeAnyNetwork(t *testing.T) {
	bare := simpleBare(t)
	ssh, _ := net.Listen("tcp", "127.0.0.1:0")
	defer func() { _ = ssh.Close() }()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ssh.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	cp := &countingPolicy{answers: map[string][]netip.Addr{"git.internal.example": {netip.MustParseAddr("10.0.0.5")}}}
	pol := cp.policy()
	for _, u := range []string{
		"ssh://git@" + ssh.Addr().String() + "/r.git",
		"git@" + ssh.Addr().(*net.TCPAddr).IP.String() + ":r.git",
		fileURL(bare),
		bare,
		"git://" + ssh.Addr().String() + "/r.git",
		"http://" + ssh.Addr().String() + "/r.git",
		"https://" + ssh.Addr().String() + "/r.git",
		"https://169.254.169.254/r.git",
		"https://git.internal.example/r.git",
	} {
		dest := t.TempDir() + "/c"
		_, err := New().Clone(context.Background(), u, nil, dest, CloneOptions{Policy: pol})
		if err == nil || !strings.Contains(err.Error(), "allow-private-git-hosts") {
			t.Errorf("%s: err = %v, want a policy refusal", u, err)
		}
	}
	if accepted.Load() != 0 || cp.dials.Load() != 0 {
		t.Fatalf("network reached: %d accepts, %d dials", accepted.Load(), cp.dials.Load())
	}
	if cp.resolves.Load() != 1 { // only the private name is looked up
		t.Fatalf("resolver ran %d times, want 1", cp.resolves.Load())
	}
}

func TestClone_ZeroPolicyKeepsTodaysBehaviour(t *testing.T) {
	bare := simpleBare(t)
	if _, err := New().Clone(context.Background(), fileURL(bare), nil, t.TempDir()+"/c", CloneOptions{}); err != nil {
		t.Fatalf("unrestricted file clone: %v", err)
	}
}

func TestInstallRestrictedTransports_RefusesEveryOtherProtocolAndRestores(t *testing.T) {
	keepTransports(t)
	bare := simpleBare(t)
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	cp := &countingPolicy{}
	restore := InstallRestrictedTransports(cp.policy())
	// Plain go-git clones (no Check): the transports alone must refuse.
	for _, u := range []string{fileURL(bare), bare, "ssh://git@127.0.0.1:1/r.git", "git://127.0.0.1:1/r.git", "http://127.0.0.1:1/r.git"} {
		_, err := gg.PlainCloneContext(context.Background(), t.TempDir(), false, &gg.CloneOptions{URL: u})
		if !errors.Is(err, errTransportRefused) {
			t.Errorf("%s: err = %v, want transport refusal", u, err)
		}
	}
	_, err := gg.PlainCloneContext(context.Background(), t.TempDir(), false, &gg.CloneOptions{URL: ts.URL + "/r.git"})
	if err == nil || !strings.Contains(err.Error(), "private or special-use") {
		t.Fatalf("https clone of a loopback server: err = %v, want guard refusal", err)
	}
	if cp.dials.Load() != 0 {
		t.Fatal("guard dialled a blocked address")
	}
	restore()
	if _, err := gg.PlainCloneContext(context.Background(), t.TempDir(), false, &gg.CloneOptions{URL: fileURL(bare)}); err != nil {
		t.Fatalf("file clone after restore: %v", err)
	}
}

func TestInstallRestrictedTransports_NoopWhenUnrestricted(t *testing.T) {
	keepTransports(t)
	before := maps.Clone(client.Protocols)
	InstallRestrictedTransports(Policy{})()
	for k, v := range before {
		if client.Protocols[k] != v {
			t.Fatalf("protocol %q replaced by an unrestricted policy", k)
		}
	}
	var _ transport.Transport = refusingTransport{}
}

// TestGuard_IgnoresProxyEnv proves HTTPS_PROXY/HTTP_PROXY cannot route a
// guarded request through a proxy (which would bypass the dial-time vetting).
func TestGuard_IgnoresProxyEnv(t *testing.T) {
	var proxied atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("direct")) }))
	defer ts.Close()
	target, _ := url.Parse(ts.URL)
	var dialed []string
	g := Guard{
		Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
			dialed = append(dialed, a)
			return (&net.Dialer{}).DialContext(ctx, n, target.Host) // the "public" host is the local test server
		},
	}
	c := g.HTTPClient()
	if tr := c.Transport.(*http.Transport); tr.Proxy != nil {
		t.Fatal("guarded transport has a proxy func")
	}
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: ts.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com"}
	resp, err := c.Get("https://git.example.com:443/r.git/info/refs")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if proxied.Load() != 0 {
		t.Fatalf("request went through the env proxy (%d hits)", proxied.Load())
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("dialed %v, want only the vetted target", dialed)
	}
}

// fileURL builds a well-formed file URL from a local path; on Windows the drive
// letter gets a leading slash (file:///C:/dir), which go-git's file transport accepts.
func fileURL(p string) string {
	p = filepath.ToSlash(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}
