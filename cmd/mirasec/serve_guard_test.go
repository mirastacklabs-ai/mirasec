package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mirastacklabs-ai/mirasec/internal/app"
	"github.com/mirastacklabs-ai/mirasec/internal/config"
	"github.com/mirastacklabs-ai/mirasec/internal/scan"
	gitscan "github.com/mirastacklabs-ai/mirasec/internal/scan/git"
	"github.com/mirastacklabs-ai/mirasec/pkg/models"
)

func guardedHandler(t *testing.T, addr string, extra ...string) http.Handler {
	t.Helper()
	_, h := guardedApp(t, addr, extra...)
	return h
}

// guardedApp builds a serve App for addr whose queue workers never claim a job
// (one poll per hour), so a git URL the API accepts is never cloned: these
// tests stay off the network.
func guardedApp(t *testing.T, addr string, extra ...string) (*app.App, http.Handler) {
	t.Helper()
	t.Setenv("MIRASEC_JOB_QUEUE_POLL_INTERVAL_MS", noClaimPollMS)
	keepGitTransports(t)
	c := commonFlags{DataDir: t.TempDir()}
	o := c.options(scan.DispatchQueue)
	o.GitPolicy = func(cfg config.Config) gitscan.Policy { return serveGitPolicy(addr, false, cfg) }
	a, err := app.New(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, newGuardedHandler(a, addr, extra)
}

// assertNothingCloned fails unless every job in a's queue is still pending
// (never claimed, so never cloned) and there are want of them.
func assertNothingCloned(t *testing.T, a *app.App, want int) {
	t.Helper()
	jobs, err := a.Store.ListScanJobs(context.Background(), 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != want {
		t.Fatalf("%d jobs queued, want %d", len(jobs), want)
	}
	for _, j := range jobs {
		if j.Status != models.ScanStatusPending {
			t.Fatalf("job %s (%s) was claimed: %s", j.ID, j.GitURL, j.Status)
		}
	}
}

func do(h http.Handler, method, path, host string, hdr map[string]string, body string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr.Code
}

func TestGuard_CSRFTextPlainPostRejected(t *testing.T) {
	h := guardedHandler(t, "127.0.0.1:8020")
	hdr := map[string]string{"Origin": "http://evil.example", "Content-Type": "text/plain"}
	if c := do(h, "POST", "/api/v1/scan", "127.0.0.1:8020", hdr, `{"gitUrl":"https://evil/x.git"}`); c != 403 {
		t.Errorf("cross-origin POST = %d, want 403", c)
	}
	// same-origin-looking but wrong content type
	if c := do(h, "POST", "/api/v1/scan", "127.0.0.1:8020", map[string]string{"Content-Type": "text/plain"}, `{}`); c != 415 {
		t.Errorf("text/plain POST = %d, want 415", c)
	}
	if c := do(h, "POST", "/api/v1/scan", "127.0.0.1:8020", nil, `{}`); c != 415 {
		t.Errorf("no content-type POST = %d, want 415", c)
	}
	if c := do(h, "DELETE", "/api/v1/signatures/codescan/x", "127.0.0.1:8020", map[string]string{"Content-Type": "text/plain"}, ``); c != 415 {
		t.Errorf("text/plain DELETE = %d, want 415", c)
	}
}

func TestGuard_DNSRebindingHostRejected(t *testing.T) {
	h := guardedHandler(t, "127.0.0.1:8020")
	for _, host := range []string{"evil.example", "evil.example:8020", "127.0.0.1.evil.example"} {
		if c := do(h, "GET", "/api/v1/scan/list", host, nil, ""); c != 421 {
			t.Errorf("Host %q = %d, want 421", host, c)
		}
	}
}

func TestGuard_LegitimateRequestsAccepted(t *testing.T) {
	h := guardedHandler(t, "127.0.0.1:8020")
	for _, host := range []string{"127.0.0.1:8020", "localhost:8020", "localhost", "[::1]:8020", "LOCALHOST:1"} {
		if c := do(h, "GET", "/api/v1/scan/list", host, nil, ""); c != 200 {
			t.Errorf("curl-style GET Host %q = %d", host, c)
		}
	}
	// curl-style JSON POST (no Origin)
	if c := do(h, "POST", "/api/v1/scan", "127.0.0.1:8020", map[string]string{"Content-Type": "application/json; charset=utf-8"}, `{}`); c == 403 || c == 415 || c == 421 {
		t.Errorf("curl-style JSON POST = %d", c)
	}
	// same-origin browser request
	if c := do(h, "GET", "/api/v1/scan/list", "127.0.0.1:8020", map[string]string{"Origin": "http://127.0.0.1:8020"}, ""); c != 200 {
		t.Errorf("same-origin GET = %d", c)
	}
	// SSE GET route reaches the handler (400 = bad id, not a guard rejection)
	if c := do(h, "GET", "/api/v1/scan/not-a-uuid/events", "localhost:8020", nil, ""); c != 400 {
		t.Errorf("SSE GET = %d", c)
	}
}

func TestGuard_CrossOriginGetRejected(t *testing.T) {
	h := guardedHandler(t, "127.0.0.1:8020")
	if c := do(h, "GET", "/api/v1/scan/list", "127.0.0.1:8020", map[string]string{"Origin": "http://evil.example"}, ""); c != 403 {
		t.Errorf("cross-origin GET = %d, want 403", c)
	}
	if c := do(h, "GET", "/api/v1/scan/list", "127.0.0.1:8020", map[string]string{"Origin": "null"}, ""); c != 403 {
		t.Errorf("null origin GET = %d, want 403", c)
	}
}

func TestGuard_NonLoopbackUsesAllowedHosts(t *testing.T) {
	h := guardedHandler(t, "0.0.0.0:8020", "mirasec.internal", "10.0.0.5")
	if c := do(h, "GET", "/api/v1/scan/list", "mirasec.internal:8020", nil, ""); c != 200 {
		t.Errorf("allowed host = %d", c)
	}
	if c := do(h, "GET", "/api/v1/scan/list", "10.0.0.5:8020", nil, ""); c != 200 {
		t.Errorf("allowed ip host = %d", c)
	}
	if c := do(h, "GET", "/api/v1/scan/list", "localhost:8020", nil, ""); c != 421 {
		t.Errorf("localhost on non-loopback bind = %d, want 421", c)
	}
	if c := do(h, "GET", "/api/v1/scan/list", "evil.example", nil, ""); c != 421 {
		t.Errorf("evil host = %d, want 421", c)
	}
}

func TestAllowedHostSet_NormalisesExtra(t *testing.T) {
	set := allowedHostSet("0.0.0.0:8020", []string{"LocalHost:8020", "localhost.", "[::1]:8020", "[::1]", "Example.COM.:443", " 127.0.0.1 "})
	for _, h := range []string{"localhost", "::1", "example.com", "127.0.0.1"} {
		if !set[h] {
			t.Errorf("%q missing from %v", h, set)
		}
	}
	for h := range set {
		if strings.ContainsAny(h, "[]") || strings.HasSuffix(h, ".") || h != strings.ToLower(h) || (strings.Contains(h, ":") && h != "::1") {
			t.Errorf("unnormalised entry %q", h)
		}
	}
	if code := do(guardedHandler(t, "0.0.0.0:8020", "localhost:8020"), "GET", "/api", "localhost:8020", nil, ""); code == 421 {
		t.Errorf("host:port allowed-host never matched (421)")
	}
}

func TestServe_GitPolicyEndToEnd(t *testing.T) {
	hdr := map[string]string{"Content-Type": "application/json"}
	body := func(u string) string { return `{"gitUrl":"` + u + `","projectIdentifier":"p"}` }
	// Non-loopback bind: ssh and private literal hosts are refused before any DNS.
	a, h := guardedApp(t, "0.0.0.0:8020", "svc")
	for _, u := range []string{"ssh://git@github.com/a/b.git", "git@github.com:a/b.git", "https://10.0.0.5/a/b.git", "https://127.0.0.1/a/b.git"} {
		if c := do(h, "POST", "/api/v1/scan", "svc:8020", hdr, body(u)); c != 400 {
			t.Errorf("non-loopback %s = %d, want 400", u, c)
		}
	}
	assertNothingCloned(t, a, 0)
	// Loopback bind keeps today's behaviour: the same URLs are accepted (and
	// queued, but no worker claims them, so nothing dials out).
	la, lh := guardedApp(t, "127.0.0.1:8020")
	for _, u := range []string{"ssh://git@github.com/a/b.git", "https://10.0.0.5/a/b.git"} {
		if c := do(lh, "POST", "/api/v1/scan", "127.0.0.1:8020", hdr, body(u)); c != 200 {
			t.Errorf("loopback %s = %d, want 200", u, c)
		}
	}
	time.Sleep(600 * time.Millisecond) // longer than the default 500 ms poll
	assertNothingCloned(t, la, 2)
}
